using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Reflection;
using System.Runtime;
using System.Runtime.InteropServices;
using System.Threading;

namespace FocusGate.LeakRepair
{
    internal enum EdgeKind : byte
    {
        StaticFieldDelegate,
        InstanceFieldDelegate,
        EventHandlerListDelegate,
        DictionaryDelegateValue,
        PropertyDescriptorDelegate,
        CollectionRemoveItem,
        SystemEventsRemoveItem,
        DictionaryRemoveKey,
        FrameworkArraySlot,
        FrameworkInstanceField,
        FrameworkStaticField,
        TimerStopAndClean,
    }

    internal sealed class CandidateEdge
    {
        public EdgeKind Kind;
        public object Holder;
        public object AuxOwner;
        public FieldInfo Field;
        public object Target;
        public object Key;
        public Delegate DeadDelegate;
        public int Index;
        public bool StopTimer;
    }

    internal sealed class RepairReport
    {
        public uint FrameworkFlags;
        public uint ClosedWindowsFound;
        public long WalkedObjects;
        public long EdgesCut;
        public long EdgesSkipped;
        public long HeapBeforeBytes;
        public long HeapAfterBytes;
        public long ElapsedMs;
        public long MaxUiSliceMs;
        public bool Aborted;
        /// Windows was asked to drop its references on this process's accessibility providers.
        public bool AccessibilityReleased;
    }

    internal sealed class GraphRepairEngine
    {
        private const int MaxWalkObjects = 20_000_000;
        private const int UiSliceBudgetMs = 4;
        private const int YieldMask = 0x1FFF;
        private const long CompactSurvivingThresholdBytes = 64L * 1024 * 1024;

        private readonly FrameworkEnvironment _env;
        private readonly FastTypeAccessor _accessor;
        private readonly Func<bool> _shouldAbort;
        private readonly Action<uint> _setStatus;

        public GraphRepairEngine(FrameworkEnvironment env, Func<bool> shouldAbort, Action<uint> setStatus)
        {
            _env = env;
            _accessor = new FastTypeAccessor(env);
            _shouldAbort = shouldAbort;
            _setStatus = setStatus;
        }

        [DllImport("UIAutomationCore.dll")]
        private static extern int UiaDisconnectAllProviders();

        /// Windows UI Automation holds a counted reference on every accessibility provider an app
        /// has handed out, and a provider keeps its window's whole object tree alive. A framework
        /// that does not hand them back when a window closes leaks that window for good (measured:
        /// 181 closed capture overlays, 965 MB, in an Avalonia app). This asks Windows to drop all
        /// of them; it asks the app for a provider again the next time something needs one, so
        /// windows that are still open lose nothing. Runs on the UI thread, takes under 1 ms.
        private bool ReleaseAccessibilityReferences()
        {
            bool released = false;
            RunOnUiSync(() =>
            {
                try { released = UiaDisconnectAllProviders() == 0; } catch { }
            }, 2000);
            return released;
        }

        public RepairReport RunPass()
        {
            var report = new RepairReport
            {
                FrameworkFlags = _env.Flags,
                HeapBeforeBytes = GC.GetTotalMemory(false),
            };
            Stopwatch totalSw = Stopwatch.StartNew();

            if (_shouldAbort())
            {
                report.Aborted = true;
                report.ElapsedMs = totalSw.ElapsedMilliseconds;
                return report;
            }

            var liveWindows = new HashSet<object>(ReferenceEqualityComparerCompat.Instance);
            var liveRoots = new List<object>(32);
            var frameworkTlsRoots = new List<object>(8);
            long snapshotUiMs = 0;
            bool snapOk = RunOnUiSync(() =>
            {
                Stopwatch sw = Stopwatch.StartNew();
                _env.SnapshotLiveWindowsAndRoots(liveWindows, liveRoots, frameworkTlsRoots);
                snapshotUiMs = sw.ElapsedMilliseconds;
            }, 5000);
            report.MaxUiSliceMs = Math.Max(report.MaxUiSliceMs, snapshotUiMs);

            if (!snapOk || _shouldAbort())
            {
                report.Aborted = true;
                report.ElapsedMs = totalSw.ElapsedMilliseconds;
                return report;
            }

            Stopwatch uiaSw = Stopwatch.StartNew();
            report.AccessibilityReleased = ReleaseAccessibilityReferences();
            Trace("accessibility release: " + report.AccessibilityReleased + " in " + uiaSw.ElapsedMilliseconds + " ms");

            _setStatus(RepairStatus.Walking);

            var seenDirect = new HashSet<object>(ReferenceEqualityComparerCompat.Instance);
            var directQueue = new Queue<object>(4096);
            var deadMemo = new Dictionary<object, bool>(ReferenceEqualityComparerCompat.Instance);
            var liveUiMemo = new Dictionary<object, bool>(ReferenceEqualityComparerCompat.Instance);
            var closedWindows = new HashSet<object>(ReferenceEqualityComparerCompat.Instance);
            var edges = new List<CandidateEdge>(64);

            var deferredDelegates = new List<DeferredDelegate>(256);
            var deferredEventLists = new List<object>(64);
            var deferredTimers = new List<object>(64);
            var deferredIndirectObjects = new List<object>(256);
            var deferredDictDelegates = new List<DeferredDictDelegate>(64);
            var deferredContainerItems = new List<DeferredContainerItem>(128);
            var arrayOwners = new Dictionary<object, ArrayOwnerInfo>(ReferenceEqualityComparerCompat.Instance);
            var dictOwners = new Dictionary<object, object>(ReferenceEqualityComparerCompat.Instance);

            long walked = 0;

            void EnqueueDirect(object o)
            {
                if (o == null) return;
                TypePlan p = _accessor.GetPlan(o.GetType());
                if (p.Kind == TypeKind.Leaf) return;
                if (seenDirect.Add(o))
                    directQueue.Enqueue(o);
            }

            for (int i = 0; i < liveRoots.Count; i++)
                EnqueueDirect(liveRoots[i]);

            for (int i = 0; i < frameworkTlsRoots.Count; i++)
            {
                object tlsObj = frameworkTlsRoots[i];
                if (tlsObj == null) continue;
                if (tlsObj is Array arr && !arrayOwners.ContainsKey(arr))
                {
                    arrayOwners[arr] = new ArrayOwnerInfo { Owner = null, Field = null, OwnerIsFramework = true };
                }
                deferredIndirectObjects.Add(tlsObj);
            }

            _env.CollectActiveWinFormsTimers(deferredTimers);
            _env.CollectActiveThreadingTimers(deferredTimers);
            CollectStaticRoots(
                liveWindows,
                deadMemo,
                closedWindows,
                arrayOwners,
                EnqueueDirect,
                deferredDelegates,
                deferredTimers,
                deferredIndirectObjects,
                edges);

            var collector = new RefCollector();
            var scannedFwStaticTypes = new HashSet<Type>();

            while (directQueue.Count > 0 && walked < MaxWalkObjects)
            {
                if ((walked & YieldMask) == 0)
                {
                    if (_shouldAbort())
                    {
                        report.Aborted = true;
                        report.WalkedObjects = walked;
                        report.ElapsedMs = totalSw.ElapsedMilliseconds;
                        return report;
                    }
                    if ((walked & 0xFFFF) == 0 && walked > 0)
                        Thread.Yield();
                }

                object cur = directQueue.Dequeue();
                walked++;

                Type curType = cur.GetType();
                TypePlan plan = _accessor.GetPlan(curType);
                if (plan.IsUiCandidate && _env.IsDeadOwnedUiObject(cur, _accessor, liveWindows, deadMemo, closedWindows))
                    continue;

                if (plan.IsFrameworkType && !plan.IsUiCandidate)
                {
                    for (Type bt = curType; bt != null && bt != typeof(object); bt = bt.BaseType)
                    {
                        if (!_env.IsFrameworkNamespace(bt)) break;
                        if (scannedFwStaticTypes.Add(bt))
                        {
                            ScanTypeStaticFields(
                                bt,
                                isFrameworkStatic: true,
                                liveWindows,
                                deadMemo,
                                closedWindows,
                                arrayOwners,
                                EnqueueDirect,
                                deferredDelegates,
                                deferredTimers,
                                deferredIndirectObjects,
                                edges);
                        }
                    }
                }

                if (plan.IsTimerType)
                {
                    deferredTimers.Add(cur);
                    continue;
                }

                WalkObjectNode(
                    cur,
                    plan,
                    collector,
                    liveWindows,
                    deadMemo,
                    closedWindows,
                    arrayOwners,
                    dictOwners,
                    EnqueueDirect,
                    deferredDelegates,
                    deferredEventLists,
                    deferredTimers,
                    deferredIndirectObjects,
                    deferredDictDelegates,
                    deferredContainerItems,
                    edges);
            }

            var closedDataContexts = new HashSet<object>(ReferenceEqualityComparerCompat.Instance);
            if (closedWindows.Count > 0 && !_shouldAbort())
            {
                CollectClosedWindowDataContexts(closedWindows, seenDirect, closedDataContexts);
            }

            var seenIndirect = new HashSet<object>(ReferenceEqualityComparerCompat.Instance);
            var indirectQueue = new Queue<object>(512);
            void EnqueueIndirect(object o)
            {
                if (o == null) return;
                TypePlan p = _accessor.GetPlan(o.GetType());
                if (p.Kind == TypeKind.Leaf) return;
                if (!seenDirect.Contains(o) && seenIndirect.Add(o))
                    indirectQueue.Enqueue(o);
            }

            for (int i = 0; i < deferredIndirectObjects.Count; i++)
                EnqueueIndirect(deferredIndirectObjects[i]);

            int indirectBudget = 500_000;
            while (indirectQueue.Count > 0 && indirectBudget-- > 0)
            {
                if ((indirectBudget & 0xFFF) == 0 && _shouldAbort())
                {
                    report.Aborted = true;
                    report.WalkedObjects = walked;
                    report.ElapsedMs = totalSw.ElapsedMilliseconds;
                    return report;
                }

                object cur = indirectQueue.Dequeue();
                walked++;

                TypePlan plan = _accessor.GetPlan(cur.GetType());
                if (plan.IsUiCandidate && _env.IsDeadOwnedUiObject(cur, _accessor, liveWindows, deadMemo, closedWindows))
                    continue;

                if (plan.IsTimerType)
                {
                    deferredTimers.Add(cur);
                    continue;
                }

                WalkObjectNode(
                    cur,
                    plan,
                    collector,
                    liveWindows,
                    deadMemo,
                    closedWindows,
                    arrayOwners,
                    dictOwners,
                    EnqueueIndirect,
                    deferredDelegates,
                    deferredEventLists,
                    deferredTimers,
                    deferredIndirectObjects,
                    deferredDictDelegates,
                    deferredContainerItems,
                    edges);
            }

            var indirectDeadMemo = new Dictionary<object, bool>(ReferenceEqualityComparerCompat.Instance);
            var seenCutDelegates = new HashSet<Delegate>(ReferenceEqualityComparerCompat.Instance);
            var seenRemovedItems = new HashSet<object>(ReferenceEqualityComparerCompat.Instance);

            var uniqueTimers = new HashSet<object>(ReferenceEqualityComparerCompat.Instance);
            for (int i = 0; i < deferredTimers.Count; i++)
                if (deferredTimers[i] != null) uniqueTimers.Add(deferredTimers[i]);

            foreach (object timer in uniqueTimers)
            {
                if (_shouldAbort()) break;
                AnalyzeTimer(timer, seenDirect, liveWindows, deadMemo, liveUiMemo, indirectDeadMemo, closedWindows, closedDataContexts, seenCutDelegates, edges);
            }

            for (int i = 0; i < deferredDelegates.Count; i++)
            {
                if ((i & 0xFF) == 0 && _shouldAbort()) break;
                DeferredDelegate dd = deferredDelegates[i];
                if (dd.Value == null) continue;
                Delegate[] list;
                try { list = dd.Value.GetInvocationList(); } catch { continue; }
                for (int j = 0; j < list.Length; j++)
                {
                    Delegate leaf = list[j];
                    if (leaf == null || leaf.Target == null) continue;
                    if (IsIndirectTargetDead(leaf.Target, seenDirect, liveWindows, deadMemo, liveUiMemo, indirectDeadMemo, closedWindows, closedDataContexts))
                    {
                        if (seenCutDelegates.Add(leaf))
                        {
                            edges.Add(new CandidateEdge
                            {
                                Kind = dd.Holder == null ? EdgeKind.StaticFieldDelegate : EdgeKind.InstanceFieldDelegate,
                                Holder = dd.Holder,
                                Field = dd.Field,
                                DeadDelegate = leaf,
                                Target = leaf.Target,
                            });
                        }
                    }
                }
            }

            for (int i = 0; i < deferredEventLists.Count; i++)
            {
                if ((i & 0x3F) == 0 && _shouldAbort()) break;
                AnalyzeEventHandlerList(deferredEventLists[i], seenDirect, liveWindows, deadMemo, liveUiMemo, indirectDeadMemo, closedWindows, closedDataContexts, edges);
            }

            for (int i = 0; i < deferredDictDelegates.Count; i++)
            {
                if ((i & 0x3F) == 0 && _shouldAbort()) break;
                DeferredDictDelegate ddd = deferredDictDelegates[i];
                if (ddd.Value == null) continue;
                Delegate[] list;
                try { list = ddd.Value.GetInvocationList(); } catch { continue; }
                dictOwners.TryGetValue(ddd.Dictionary, out object pdOwner);
                bool isPropDesc = pdOwner != null && _env.PropertyDescriptorType != null && _env.PropertyDescriptorType.IsInstanceOfType(pdOwner);

                for (int j = 0; j < list.Length; j++)
                {
                    Delegate leaf = list[j];
                    if (leaf == null || leaf.Target == null) continue;
                    if (IsIndirectTargetDead(leaf.Target, seenDirect, liveWindows, deadMemo, liveUiMemo, indirectDeadMemo, closedWindows, closedDataContexts))
                    {
                        if (seenCutDelegates.Add(leaf))
                        {
                            edges.Add(new CandidateEdge
                            {
                                Kind = isPropDesc ? EdgeKind.PropertyDescriptorDelegate : EdgeKind.DictionaryDelegateValue,
                                Holder = ddd.Dictionary,
                                AuxOwner = pdOwner,
                                Key = ddd.Key,
                                DeadDelegate = leaf,
                                Target = leaf.Target,
                            });
                        }
                    }
                }
            }

            for (int i = 0; i < deferredContainerItems.Count; i++)
            {
                if ((i & 0x3F) == 0 && _shouldAbort()) break;
                DeferredContainerItem dci = deferredContainerItems[i];
                if (dci.Item == null) continue;
                if (dci.IsSystemEventInvokeInfo)
                {
                    if (dci.DelegateTarget != null && IsIndirectTargetDead(dci.DelegateTarget, seenDirect, liveWindows, deadMemo, liveUiMemo, indirectDeadMemo, closedWindows, closedDataContexts))
                    {
                        if (seenRemovedItems.Add(dci.Item))
                        {
                            edges.Add(new CandidateEdge
                            {
                                Kind = EdgeKind.SystemEventsRemoveItem,
                                Holder = dci.Container,
                                Target = dci.Item,
                            });
                        }
                    }
                    continue;
                }

                if (dci.Item is Delegate del)
                {
                    Delegate[] inv = null;
                    try { inv = del.GetInvocationList(); } catch { }
                    if (inv == null || inv.Length == 0) continue;
                    bool allDead = true;
                    for (int k = 0; k < inv.Length; k++)
                    {
                        if (inv[k]?.Target == null || !IsIndirectTargetDead(inv[k].Target, seenDirect, liveWindows, deadMemo, liveUiMemo, indirectDeadMemo, closedWindows, closedDataContexts))
                        {
                            allDead = false;
                            break;
                        }
                    }
                    if (allDead && seenRemovedItems.Add(dci.Item))
                    {
                        AddContainerItemCutEdge(dci, edges);
                    }
                    continue;
                }

                if (IsIndirectTargetDead(dci.Item, seenDirect, liveWindows, deadMemo, liveUiMemo, indirectDeadMemo, closedWindows, closedDataContexts))
                {
                    if (seenRemovedItems.Add(dci.Item))
                        AddContainerItemCutEdge(dci, edges);
                }
            }

            if (closedWindows.Count > 0 && !_shouldAbort())
            {
                int prevCount = closedDataContexts.Count;
                CollectClosedWindowDataContexts(closedWindows, seenDirect, closedDataContexts);
                if (closedDataContexts.Count > prevCount)
                {
                    for (int i = 0; i < deferredDelegates.Count; i++)
                    {
                        DeferredDelegate dd = deferredDelegates[i];
                        if (dd.Value == null) continue;
                        Delegate[] list;
                        try { list = dd.Value.GetInvocationList(); } catch { continue; }
                        for (int j = 0; j < list.Length; j++)
                        {
                            Delegate leaf = list[j];
                            if (leaf == null || leaf.Target == null) continue;
                            if (closedDataContexts.Contains(leaf.Target) && seenCutDelegates.Add(leaf))
                            {
                                edges.Add(new CandidateEdge
                                {
                                    Kind = dd.Holder == null ? EdgeKind.StaticFieldDelegate : EdgeKind.InstanceFieldDelegate,
                                    Holder = dd.Holder,
                                    Field = dd.Field,
                                    DeadDelegate = leaf,
                                    Target = leaf.Target,
                                });
                            }
                        }
                    }
                }
            }

            report.WalkedObjects = walked;
            report.ClosedWindowsFound = (uint)closedWindows.Count;

            seenDirect.Clear();
            seenIndirect.Clear();
            directQueue.Clear();
            indirectQueue.Clear();
            arrayOwners.Clear();
            dictOwners.Clear();
            deferredDelegates.Clear();
            deferredEventLists.Clear();
            deferredTimers.Clear();
            deferredIndirectObjects.Clear();
            deferredDictDelegates.Clear();
            deferredContainerItems.Clear();
            indirectDeadMemo.Clear();
            deadMemo.Clear();
            liveUiMemo.Clear();
            seenCutDelegates.Clear();
            seenRemovedItems.Clear();

            if (_shouldAbort())
            {
                report.Aborted = true;
                report.ElapsedMs = totalSw.ElapsedMilliseconds;
                return report;
            }

            if (edges.Count > 0)
            {
                _setStatus(RepairStatus.Cutting);
                ExecuteCutsSliced(edges, report);
            }

            edges.Clear();
            closedWindows.Clear();
            closedDataContexts.Clear();
            liveWindows.Clear();
            liveRoots.Clear();
            frameworkTlsRoots.Clear();
            collector.Clear();
            _accessor.Clear();

            if (_shouldAbort())
            {
                report.Aborted = true;
            }

            report.ElapsedMs = totalSw.ElapsedMilliseconds;
            return report;
        }

        private static void AddContainerItemCutEdge(DeferredContainerItem dci, List<CandidateEdge> edges)
        {
            if (dci.IsArraySlot)
            {
                edges.Add(new CandidateEdge
                {
                    Kind = EdgeKind.FrameworkArraySlot,
                    Holder = dci.Container,
                    Index = dci.ArrayIndex,
                    Target = dci.Item,
                });
            }
            else if (dci.IsDictEntry)
            {
                edges.Add(new CandidateEdge
                {
                    Kind = EdgeKind.DictionaryRemoveKey,
                    Holder = dci.Container,
                    Key = dci.DictKey,
                    Target = dci.Item,
                });
            }
            else
            {
                edges.Add(new CandidateEdge
                {
                    Kind = EdgeKind.CollectionRemoveItem,
                    Holder = dci.Container,
                    Target = dci.Item,
                });
            }
        }

        private void WalkObjectNode(
            object cur,
            TypePlan plan,
            RefCollector collector,
            HashSet<object> liveWindows,
            Dictionary<object, bool> deadMemo,
            HashSet<object> closedWindows,
            Dictionary<object, ArrayOwnerInfo> arrayOwners,
            Dictionary<object, object> dictOwners,
            Action<object> enqueue,
            List<DeferredDelegate> deferredDelegates,
            List<object> deferredEventLists,
            List<object> deferredTimers,
            List<object> deferredIndirectObjects,
            List<DeferredDictDelegate> deferredDictDelegates,
            List<DeferredContainerItem> deferredContainerItems,
            List<CandidateEdge> edges)
        {
            switch (plan.Kind)
            {
                case TypeKind.Leaf:
                case TypeKind.Delegate:
                    break;

                case TypeKind.EventHandlerList:
                    deferredEventLists.Add(cur);
                    break;

                case TypeKind.ObjectArray:
                    WalkObjectArray((object[])cur, liveWindows, deadMemo, closedWindows, arrayOwners, enqueue, deferredContainerItems, edges);
                    break;

                case TypeKind.TypedRefArray:
                    WalkTypedRefArray((Array)cur, liveWindows, deadMemo, closedWindows, arrayOwners, enqueue, deferredContainerItems, edges);
                    break;

                case TypeKind.StructArray:
                    WalkStructArray((Array)cur, liveWindows, deadMemo, closedWindows, enqueue);
                    break;

                case TypeKind.ListLike:
                    WalkList(cur, liveWindows, deadMemo, closedWindows, enqueue, deferredContainerItems, edges);
                    break;

                case TypeKind.HashSetLike:
                    WalkHashSet(cur, plan, liveWindows, deadMemo, closedWindows, enqueue, deferredContainerItems, edges);
                    break;

                case TypeKind.DictionaryLike:
                case TypeKind.ConcurrentDict:
                    WalkGenericDict(cur, plan, liveWindows, deadMemo, closedWindows, enqueue, deferredDictDelegates, deferredContainerItems, edges);
                    break;

                case TypeKind.Hashtable:
                    WalkHashtable((Hashtable)cur, liveWindows, deadMemo, closedWindows, enqueue, deferredDictDelegates, deferredContainerItems, edges);
                    break;

                case TypeKind.PlainObject:
                    WalkPlainObject(cur, plan, collector, liveWindows, deadMemo, closedWindows, arrayOwners, dictOwners, enqueue, deferredDelegates, deferredEventLists, deferredTimers, deferredIndirectObjects, edges);
                    break;
            }
        }

        private static long GetBackgroundGcIndex()
        {
            try
            {
                Type gcKindType = typeof(GC).Assembly.GetType("System.GCKind", false);
                if (gcKindType == null) return -1;
                MethodInfo mi = typeof(GC).GetMethod("GetGCMemoryInfo", BindingFlags.Public | BindingFlags.Static, null, new[] { gcKindType }, null);
                if (mi == null) return -1;
                object bgKind = Enum.Parse(gcKindType, "Background");
                object info = mi.Invoke(null, new[] { bgKind });
                PropertyInfo idxProp = info?.GetType().GetProperty("Index", BindingFlags.Public | BindingFlags.Instance);
                if (idxProp != null)
                    return Convert.ToInt64(idxProp.GetValue(info));
            }
            catch { }
            return -1;
        }

        private static GCCollectionMode GetDecommitCollectionMode()
        {
            // GCCollectionMode.Aggressive (3, .NET 7+) instructs the CLR to decommit freed GC
            // regions back to the OS so real RAM (Private Bytes) drops, not just managed heap.
            if (Enum.IsDefined(typeof(GCCollectionMode), 3))
                return (GCCollectionMode)3;
            return GCCollectionMode.Forced;
        }

        public static void RunStallFreeGc(Func<bool> shouldAbort)
        {
            try
            {
                int gen2 = GC.MaxGeneration;
                Stopwatch stage = Stopwatch.StartNew(); string trace = "";
                long beforeMem = GC.GetTotalMemory(false);
                int beforeCount = GC.CollectionCount(gen2);
                long beforeBgIdx = GetBackgroundGcIndex();

                // Pass 1: Concurrent Background GC sweeps dead non-finalizable objects and queues finalizers without stalling UI.
                GC.Collect(gen2, GCCollectionMode.Forced, blocking: false, compacting: false);
                WaitForBackgroundGcComplete(beforeCount, beforeBgIdx, beforeMem, 8000, shouldAbort);
                trace += "gc1 " + stage.ElapsedMilliseconds + " ms; "; stage.Restart();
                if (shouldAbort()) return;

                // Drain finalizers on this background thread (never blocks UI thread).
                GC.WaitForPendingFinalizers();
                trace += "finalizers " + stage.ElapsedMilliseconds + " ms; "; stage.Restart();
                if (shouldAbort()) return;

                // Pass 2: Concurrent Background GC sweeps newly finalized objects (even 10M / 900 MB) without stalling UI.
                long memAfterFin = GC.GetTotalMemory(false);
                int c2 = GC.CollectionCount(gen2);
                long bg2 = GetBackgroundGcIndex();
                GC.Collect(gen2, GCCollectionMode.Forced, blocking: false, compacting: false);
                WaitForBackgroundGcComplete(c2, bg2, memAfterFin, 8000, shouldAbort);
                trace += "gc2 " + stage.ElapsedMilliseconds + " ms; "; stage.Restart();
                if (shouldAbort()) return;

                // If the surviving live heap is now small (<= 64 MB), compact & decommit empty OS regions in a few ms.
                long surviving = GC.GetTotalMemory(false);
                if (surviving <= CompactSurvivingThresholdBytes)
                {
                    GCCollectionMode mode = GetDecommitCollectionMode();
                    GCSettings.LargeObjectHeapCompactionMode = GCLargeObjectHeapCompactionMode.CompactOnce;
                    GC.Collect(gen2, mode, blocking: true, compacting: true);
                    trace += "compact " + stage.ElapsedMilliseconds + " ms; ";
                }
                Trace("collect: " + trace + "surviving " + (surviving >> 20) + " MB");
            }
            catch { }
        }

        /// Appends a line to %TEMP%\fg_repair_trace.txt, only when that file already exists.
        internal static void Trace(string line)
        {
            try
            {
                string path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "fg_repair_trace.txt");
                if (System.IO.File.Exists(path))
                    System.IO.File.AppendAllText(path, DateTime.Now.ToString("HH:mm:ss.fff") + " pid " + Process.GetCurrentProcess().Id + " " + line + Environment.NewLine);
            }
            catch { }
        }

        private static void WaitForBackgroundGcComplete(int countBefore, long bgIdxBefore, long memBefore, int maxWaitMs, Func<bool> shouldAbort)
        {
            Stopwatch sw = Stopwatch.StartNew();
            if (bgIdxBefore >= 0)
            {
                while (sw.ElapsedMilliseconds < maxWaitMs)
                {
                    if (shouldAbort()) return;
                    long curIdx = GetBackgroundGcIndex();
                    if (curIdx > bgIdxBefore)
                    {
                        // Also allow concurrent sweep to finish returning segments before returning
                        long prev = GC.GetTotalMemory(false);
                        int stable = 0;
                        while (sw.ElapsedMilliseconds < maxWaitMs && stable < 2)
                        {
                            if (shouldAbort()) return;
                            Thread.Sleep(35);
                            long nowMem = GC.GetTotalMemory(false);
                            if (nowMem < prev) { prev = nowMem; stable = 0; }
                            else stable++;
                        }
                        return;
                    }
                    if (GC.CollectionCount(GC.MaxGeneration) > countBefore && sw.ElapsedMilliseconds >= 150)
                    {
                        long curMem = GC.GetTotalMemory(false);
                        if (curMem < memBefore / 2)
                            break;
                    }
                    Thread.Sleep(25);
                }
            }

            while (GC.CollectionCount(GC.MaxGeneration) == countBefore && sw.ElapsedMilliseconds < maxWaitMs)
            {
                if (shouldAbort()) return;
                Thread.Sleep(25);
            }
            if (shouldAbort()) return;

            long prevMem = GC.GetTotalMemory(false);
            int stableSamples = 0;
            while (sw.ElapsedMilliseconds < maxWaitMs)
            {
                if (shouldAbort()) return;
                Thread.Sleep(50);
                long cur = GC.GetTotalMemory(false);
                if (cur < prevMem)
                {
                    prevMem = cur;
                    stableSamples = 0;
                }
                else
                {
                    stableSamples++;
                    if (stableSamples >= 3 && (cur < memBefore || sw.ElapsedMilliseconds >= 250))
                        break;
                }
            }
        }

        private static readonly HashSet<string> CuratedFrameworkStaticTypes = new HashSet<string>(StringComparer.Ordinal)
        {
            "System.Threading.TimerQueue",
            "System.ComponentModel.ReflectPropertyDescriptor",
            "System.ComponentModel.ReflectTypeDescriptionProvider",
            "System.ComponentModel.TypeDescriptor",
            "System.ComponentModel.DependencyPropertyDescriptor",
            "Microsoft.Win32.SystemEvents",
            "Avalonia.AvaloniaLocator",
            "Avalonia.Win32.WindowImpl",
            "Avalonia.Media.MediaContext",
            "Avalonia.Input.InputManager",
            "Avalonia.Input.KeyboardDevice",
            "System.Windows.Input.CommandManager",
            "System.Windows.Input.InputManager",
            "System.Windows.PresentationSource",
            "System.Windows.Interop.HwndSource",
            "System.Windows.Media.MediaContext",
            "System.Windows.Forms.ToolStripManager",
        };

        private static bool IsPropertyMetadataStaticType(Type ft)
        {
            string n = ft.Name;
            return n.StartsWith("StyledProperty", StringComparison.Ordinal)
                || n.StartsWith("DirectProperty", StringComparison.Ordinal)
                || n.StartsWith("AttachedProperty", StringComparison.Ordinal)
                || n.StartsWith("RoutedEvent", StringComparison.Ordinal)
                || n == "DependencyProperty"
                || n == "DependencyPropertyKey"
                || n == "DependencyObjectType";
        }

        private void CollectStaticRoots(
            HashSet<object> liveWindows,
            Dictionary<object, bool> deadMemo,
            HashSet<object> closedWindows,
            Dictionary<object, ArrayOwnerInfo> arrayOwners,
            Action<object> enqueueDirect,
            List<DeferredDelegate> deferredDelegates,
            List<object> deferredTimers,
            List<object> deferredIndirectObjects,
            List<CandidateEdge> edges)
        {
            Assembly selfAsm = typeof(GraphRepairEngine).Assembly;
            foreach (Assembly asm in AppDomain.CurrentDomain.GetAssemblies())
            {
                if (asm == selfAsm || asm.IsDynamic) continue;
                string name = asm.GetName().Name ?? "";

                bool isFrameworkOrBcl =
                    name == "Avalonia"
                    || name.StartsWith("Avalonia.", StringComparison.Ordinal)
                    || name.StartsWith("AvaloniaUI.", StringComparison.Ordinal)
                    || name == "PresentationFramework"
                    || name.StartsWith("PresentationFramework.", StringComparison.Ordinal)
                    || name == "PresentationCore"
                    || name == "PresentationUI"
                    || name == "WindowsBase"
                    || name == "WindowsFormsIntegration"
                    || name.StartsWith("UIAutomation", StringComparison.Ordinal)
                    || name == "ReachFramework"
                    || name == "Accessibility"
                    || name == "DirectWriteForwarder"
                    || name == "SMDiagnostics"
                    || name == "System.Windows.Forms"
                    || name.StartsWith("System.", StringComparison.Ordinal)
                    || name.StartsWith("Microsoft.", StringComparison.Ordinal)
                    || name == "System"
                    || name == "mscorlib"
                    || name == "netstandard"
                    || name.StartsWith("WinRT.", StringComparison.Ordinal)
                    || name == "SkiaSharp"
                    || name.StartsWith("SkiaSharp.", StringComparison.Ordinal)
                    || name == "HarfBuzzSharp"
                    || name == "MicroCom.Runtime"
                    || name.StartsWith("Tmds.DBus", StringComparison.Ordinal)
                    || name.StartsWith("FocusGate.LeakRepair", StringComparison.Ordinal);

                if (isFrameworkOrBcl)
                {
                    foreach (string curatedName in CuratedFrameworkStaticTypes)
                    {
                        Type ty = null;
                        try { ty = asm.GetType(curatedName, false); } catch { }
                        if (ty == null || ty.ContainsGenericParameters) continue;
                        ScanTypeStaticFields(
                            ty,
                            isFrameworkStatic: true,
                            liveWindows,
                            deadMemo,
                            closedWindows,
                            arrayOwners,
                            enqueueDirect,
                            deferredDelegates,
                            deferredTimers,
                            deferredIndirectObjects,
                            edges);
                    }
                    continue;
                }

                Type[] types;
                try { types = asm.GetTypes(); }
                catch (ReflectionTypeLoadException ex) { types = ex.Types; }
                catch { continue; }

                for (int ti = 0; ti < types.Length; ti++)
                {
                    Type ty = types[ti];
                    if (ty == null || ty.ContainsGenericParameters) continue;
                    ScanTypeStaticFields(
                        ty,
                        isFrameworkStatic: false,
                        liveWindows,
                        deadMemo,
                        closedWindows,
                        arrayOwners,
                        enqueueDirect,
                        deferredDelegates,
                        deferredTimers,
                        deferredIndirectObjects,
                        edges);
                }
            }
        }

        private void ScanTypeStaticFields(
            Type ty,
            bool isFrameworkStatic,
            HashSet<object> liveWindows,
            Dictionary<object, bool> deadMemo,
            HashSet<object> closedWindows,
            Dictionary<object, ArrayOwnerInfo> arrayOwners,
            Action<object> enqueueDirect,
            List<DeferredDelegate> deferredDelegates,
            List<object> deferredTimers,
            List<object> deferredIndirectObjects,
            List<CandidateEdge> edges)
        {
            FieldInfo[] fields;
            try { fields = ty.GetFields(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly); }
            catch { return; }

            for (int fi = 0; fi < fields.Length; fi++)
            {
                FieldInfo f = fields[fi];
                if (f.IsLiteral) continue;
                Type ft = f.FieldType;
                if (_accessor.IsLeafDeclaredFieldType(ft) || ft.IsValueType) continue;
                if (IsPropertyMetadataStaticType(ft)) continue;
                if (f.GetCustomAttribute(typeof(ThreadStaticAttribute)) != null) continue;

                object val;
                try { val = f.GetValue(null); } catch { continue; }
                if (val == null) continue;

                if (val is Delegate del)
                {
                    deferredDelegates.Add(new DeferredDelegate { Holder = null, Field = f, Value = del });
                    continue;
                }

                TypePlan vp = _accessor.GetPlan(val.GetType());
                if (vp.IsTimerType)
                {
                    if (!isFrameworkStatic) enqueueDirect(val);
                    deferredTimers.Add(val);
                    continue;
                }

                if (vp.IsUiCandidate && _env.IsDeadOwnedUiObject(val, _accessor, liveWindows, deadMemo, closedWindows))
                {
                    if (isFrameworkStatic && !f.IsInitOnly)
                    {
                        edges.Add(new CandidateEdge
                        {
                            Kind = EdgeKind.FrameworkStaticField,
                            Holder = null,
                            Field = f,
                            Target = val,
                        });
                    }
                    continue;
                }

                if (val is Array arr && isFrameworkStatic && !arrayOwners.ContainsKey(arr))
                {
                    arrayOwners[arr] = new ArrayOwnerInfo { Owner = null, Field = f, OwnerIsFramework = true };
                }

                if (isFrameworkStatic)
                    deferredIndirectObjects.Add(val);
                else
                    enqueueDirect(val);
            }
        }

        private void WalkPlainObject(
            object cur,
            TypePlan plan,
            RefCollector collector,
            HashSet<object> liveWindows,
            Dictionary<object, bool> deadMemo,
            HashSet<object> closedWindows,
            Dictionary<object, ArrayOwnerInfo> arrayOwners,
            Dictionary<object, object> dictOwners,
            Action<object> enqueue,
            List<DeferredDelegate> deferredDelegates,
            List<object> deferredEventLists,
            List<object> deferredTimers,
            List<object> deferredIndirectObjects,
            List<CandidateEdge> edges)
        {
            bool curIsPropDesc = _env.PropertyDescriptorType != null && _env.PropertyDescriptorType.IsInstanceOfType(cur);
            _accessor.ReadPlainObject(cur, plan, collector);

            for (int i = 0; i < collector.Count; i++)
            {
                object val = collector.Values[i];
                int fIdx = collector.FieldIndices[i];
                if (val == null) continue;

                FieldInfo field = fIdx >= 0 ? plan.DirectRefFields[fIdx] : null;

                if (val is Delegate del)
                {
                    if (field != null)
                        deferredDelegates.Add(new DeferredDelegate { Holder = cur, Field = field, Value = del });
                    continue;
                }

                TypePlan vp = _accessor.GetPlan(val.GetType());
                if (vp.Kind == TypeKind.EventHandlerList)
                {
                    deferredEventLists.Add(val);
                    continue;
                }

                if (field != null && (field == _env.AvDispatcherTimers || field == _env.WpfDispatcherTimers || field == _env.AvDispatcherQueue || field == _env.WpfDispatcherQueue))
                {
                    deferredIndirectObjects.Add(val);
                    continue;
                }

                if (vp.IsTimerType)
                {
                    enqueue(val);
                    deferredTimers.Add(val);
                    continue;
                }

                if (vp.IsUiCandidate && _env.IsDeadOwnedUiObject(val, _accessor, liveWindows, deadMemo, closedWindows))
                {
                    if (field != null && !field.IsInitOnly && _env.IsFrameworkNamespace(field.DeclaringType))
                    {
                        edges.Add(new CandidateEdge
                        {
                            Kind = EdgeKind.FrameworkInstanceField,
                            Holder = cur,
                            Field = field,
                            Target = val,
                        });
                    }
                    continue;
                }

                if (curIsPropDesc && field == _env.PropertyDescriptorHandlers && !dictOwners.ContainsKey(val))
                {
                    dictOwners[val] = cur;
                }

                if (val is Array arr && field != null && !arrayOwners.ContainsKey(arr))
                {
                    arrayOwners[arr] = new ArrayOwnerInfo
                    {
                        Owner = cur,
                        Field = field,
                        OwnerIsFramework = plan.IsFrameworkType,
                    };
                }

                enqueue(val);
            }
        }

        private void WalkObjectArray(
            object[] arr,
            HashSet<object> liveWindows,
            Dictionary<object, bool> deadMemo,
            HashSet<object> closedWindows,
            Dictionary<object, ArrayOwnerInfo> arrayOwners,
            Action<object> enqueue,
            List<DeferredContainerItem> deferredContainerItems,
            List<CandidateEdge> edges)
        {
            int len = Math.Min(arr.Length, 4_000_000);
            arrayOwners.TryGetValue(arr, out ArrayOwnerInfo ownerInfo);
            bool isCollectionBacking = IsCollectionBackingStore(ownerInfo.Owner);
            bool canClearSlot = ownerInfo.OwnerIsFramework && !isCollectionBacking;

            for (int i = 0; i < len; i++)
            {
                object item = arr[i];
                if (item == null) continue;
                TypePlan ip = _accessor.GetPlan(item.GetType());
                if (ip.IsUiCandidate && _env.IsDeadOwnedUiObject(item, _accessor, liveWindows, deadMemo, closedWindows))
                {
                    if (isCollectionBacking)
                    {
                        edges.Add(new CandidateEdge
                        {
                            Kind = EdgeKind.CollectionRemoveItem,
                            Holder = ownerInfo.Owner,
                            Target = item,
                        });
                    }
                    else if (canClearSlot)
                    {
                        edges.Add(new CandidateEdge
                        {
                            Kind = EdgeKind.FrameworkArraySlot,
                            Holder = arr,
                            Index = i,
                            Target = item,
                        });
                    }
                    continue;
                }
                if (item is Delegate || ip.IsObserverLike)
                {
                    if (isCollectionBacking)
                    {
                        deferredContainerItems.Add(new DeferredContainerItem { Container = ownerInfo.Owner, Item = item });
                        continue;
                    }
                    if (canClearSlot)
                    {
                        deferredContainerItems.Add(new DeferredContainerItem { Container = arr, Item = item, IsArraySlot = true, ArrayIndex = i });
                        continue;
                    }
                }
                if (ip.Kind != TypeKind.Leaf)
                    enqueue(item);
            }
        }

        private void WalkTypedRefArray(
            Array arr,
            HashSet<object> liveWindows,
            Dictionary<object, bool> deadMemo,
            HashSet<object> closedWindows,
            Dictionary<object, ArrayOwnerInfo> arrayOwners,
            Action<object> enqueue,
            List<DeferredContainerItem> deferredContainerItems,
            List<CandidateEdge> edges)
        {
            int len = Math.Min(arr.Length, 4_000_000);
            arrayOwners.TryGetValue(arr, out ArrayOwnerInfo ownerInfo);
            bool isCollectionBacking = IsCollectionBackingStore(ownerInfo.Owner);
            bool canClearSlot = ownerInfo.OwnerIsFramework && !isCollectionBacking;

            for (int i = 0; i < len; i++)
            {
                object item;
                try { item = arr.GetValue(i); } catch { continue; }
                if (item == null) continue;
                TypePlan ip = _accessor.GetPlan(item.GetType());
                if (ip.IsUiCandidate && _env.IsDeadOwnedUiObject(item, _accessor, liveWindows, deadMemo, closedWindows))
                {
                    if (isCollectionBacking)
                    {
                        edges.Add(new CandidateEdge
                        {
                            Kind = EdgeKind.CollectionRemoveItem,
                            Holder = ownerInfo.Owner,
                            Target = item,
                        });
                    }
                    else if (canClearSlot)
                    {
                        edges.Add(new CandidateEdge
                        {
                            Kind = EdgeKind.FrameworkArraySlot,
                            Holder = arr,
                            Index = i,
                            Target = item,
                        });
                    }
                    continue;
                }
                if (item is Delegate || ip.IsObserverLike)
                {
                    if (isCollectionBacking)
                    {
                        deferredContainerItems.Add(new DeferredContainerItem { Container = ownerInfo.Owner, Item = item });
                        continue;
                    }
                    if (canClearSlot)
                    {
                        deferredContainerItems.Add(new DeferredContainerItem { Container = arr, Item = item, IsArraySlot = true, ArrayIndex = i });
                        continue;
                    }
                }
                if (ip.Kind != TypeKind.Leaf)
                    enqueue(item);
            }
        }

        private void WalkStructArray(
            Array arr,
            HashSet<object> liveWindows,
            Dictionary<object, bool> deadMemo,
            HashSet<object> closedWindows,
            Action<object> enqueue)
        {
            int len = Math.Min(arr.Length, 250_000);
            var tmp = new RefCollector();
            for (int i = 0; i < len; i++)
            {
                object boxed;
                try { boxed = arr.GetValue(i); } catch { continue; }
                if (boxed == null) continue;
                tmp.Clear();
                _accessor.ReadBoxedStruct(boxed, -1, tmp, 0);
                for (int k = 0; k < tmp.Count; k++)
                {
                    object v = tmp.Values[k];
                    if (v == null) continue;
                    TypePlan vp = _accessor.GetPlan(v.GetType());
                    if (vp.IsUiCandidate && _env.IsDeadOwnedUiObject(v, _accessor, liveWindows, deadMemo, closedWindows)) continue;
                    if (vp.Kind != TypeKind.Leaf) enqueue(v);
                }
            }
        }

        private void WalkList(
            object listObj,
            HashSet<object> liveWindows,
            Dictionary<object, bool> deadMemo,
            HashSet<object> closedWindows,
            Action<object> enqueue,
            List<DeferredContainerItem> deferredContainerItems,
            List<CandidateEdge> edges)
        {
            if (!(listObj is IList list)) return;
            int count;
            try { count = list.Count; } catch { return; }
            int limit = Math.Min(count, 2_000_000);
            for (int i = 0; i < limit; i++)
            {
                object item;
                try { item = list[i]; } catch { break; }
                if (item == null) continue;

                TypePlan ip = _accessor.GetPlan(item.GetType());
                if (ip.IsUiCandidate && _env.IsDeadOwnedUiObject(item, _accessor, liveWindows, deadMemo, closedWindows))
                {
                    edges.Add(new CandidateEdge
                    {
                        Kind = EdgeKind.CollectionRemoveItem,
                        Holder = listObj,
                        Target = item,
                    });
                    continue;
                }

                if (item is Delegate || ip.IsObserverLike)
                {
                    deferredContainerItems.Add(new DeferredContainerItem { Container = listObj, Item = item });
                    continue;
                }

                string tn = item.GetType().Name;
                if (tn.IndexOf("InvokeInfo", StringComparison.Ordinal) >= 0)
                {
                    FieldInfo df = item.GetType().GetField("_delegate", BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public);
                    if (df?.GetValue(item) is Delegate del && del.Target != null)
                    {
                        deferredContainerItems.Add(new DeferredContainerItem
                        {
                            Container = listObj,
                            Item = item,
                            IsSystemEventInvokeInfo = true,
                            DelegateTarget = del.Target,
                        });
                        continue;
                    }
                }

                if (ip.Kind != TypeKind.Leaf)
                    enqueue(item);
            }
        }

        private void WalkHashSet(
            object setObj,
            TypePlan plan,
            HashSet<object> liveWindows,
            Dictionary<object, bool> deadMemo,
            HashSet<object> closedWindows,
            Action<object> enqueue,
            List<DeferredContainerItem> deferredContainerItems,
            List<CandidateEdge> edges)
        {
            void HandleItem(object item)
            {
                TypePlan ip = _accessor.GetPlan(item.GetType());
                if (ip.IsUiCandidate && _env.IsDeadOwnedUiObject(item, _accessor, liveWindows, deadMemo, closedWindows))
                {
                    edges.Add(new CandidateEdge
                    {
                        Kind = EdgeKind.CollectionRemoveItem,
                        Holder = setObj,
                        Target = item,
                    });
                    return;
                }
                if (item is Delegate || ip.IsObserverLike)
                {
                    deferredContainerItems.Add(new DeferredContainerItem { Container = setObj, Item = item });
                    return;
                }
                if (ip.Kind != TypeKind.Leaf)
                    enqueue(item);
            }

            if (plan.TypedSetWalker != null)
            {
                plan.TypedSetWalker(setObj, HandleItem);
                return;
            }

            if (!(setObj is IEnumerable en)) return;
            int count = 0;
            try
            {
                foreach (object item in en)
                {
                    if (++count > 500_000) break;
                    if (item != null) HandleItem(item);
                }
            }
            catch { }
        }

        private void WalkGenericDict(
            object dictObj,
            TypePlan plan,
            HashSet<object> liveWindows,
            Dictionary<object, bool> deadMemo,
            HashSet<object> closedWindows,
            Action<object> enqueue,
            List<DeferredDictDelegate> deferredDictDelegates,
            List<DeferredContainerItem> deferredContainerItems,
            List<CandidateEdge> edges)
        {
            if (plan.TypedDictWalker != null)
            {
                bool IsSpecial(object o)
                {
                    if (o is Delegate) return true;
                    TypePlan p = _accessor.GetPlan(o.GetType());
                    if (p.IsObserverLike) return true;
                    if (p.IsUiCandidate && _env.IsDeadOwnedUiObject(o, _accessor, liveWindows, deadMemo, closedWindows)) return true;
                    return false;
                }

                void OnSpecial(object k, object v)
                {
                    bool keyDead = k != null && _env.IsDeadOwnedUiObject(k, _accessor, liveWindows, deadMemo, closedWindows);
                    bool valDead = v != null && _env.IsDeadOwnedUiObject(v, _accessor, liveWindows, deadMemo, closedWindows);
                    if (keyDead || valDead)
                    {
                        edges.Add(new CandidateEdge
                        {
                            Kind = EdgeKind.DictionaryRemoveKey,
                            Holder = dictObj,
                            Key = k,
                            Target = keyDead ? k : v,
                        });
                        return;
                    }
                    if (k != null && !k.GetType().IsValueType) enqueue(k);
                    if (v is Delegate del)
                    {
                        deferredDictDelegates.Add(new DeferredDictDelegate { Dictionary = dictObj, Key = k, Value = del });
                    }
                    else if (v != null && _accessor.GetPlan(v.GetType()).IsObserverLike)
                    {
                        deferredContainerItems.Add(new DeferredContainerItem { Container = dictObj, Item = v, IsDictEntry = true, DictKey = k });
                    }
                    else if (v != null)
                    {
                        enqueue(v);
                    }
                }

                plan.TypedDictWalker(dictObj, enqueue, IsSpecial, OnSpecial);
                return;
            }

            if (dictObj is IDictionary dict)
                WalkHashtableOrIDict(dict, liveWindows, deadMemo, closedWindows, enqueue, deferredDictDelegates, deferredContainerItems, edges);
        }

        private void WalkHashtable(
            Hashtable ht,
            HashSet<object> liveWindows,
            Dictionary<object, bool> deadMemo,
            HashSet<object> closedWindows,
            Action<object> enqueue,
            List<DeferredDictDelegate> deferredDictDelegates,
            List<DeferredContainerItem> deferredContainerItems,
            List<CandidateEdge> edges)
        {
            WalkHashtableOrIDict(ht, liveWindows, deadMemo, closedWindows, enqueue, deferredDictDelegates, deferredContainerItems, edges);
        }

        private void WalkHashtableOrIDict(
            IDictionary dict,
            HashSet<object> liveWindows,
            Dictionary<object, bool> deadMemo,
            HashSet<object> closedWindows,
            Action<object> enqueue,
            List<DeferredDictDelegate> deferredDictDelegates,
            List<DeferredContainerItem> deferredContainerItems,
            List<CandidateEdge> edges)
        {
            int count = 0;
            try
            {
                foreach (DictionaryEntry de in dict)
                {
                    if (++count > 500_000) break;
                    object k = de.Key;
                    object v = de.Value;
                    bool keyDead = k != null && _env.IsDeadOwnedUiObject(k, _accessor, liveWindows, deadMemo, closedWindows);
                    bool valDead = v != null && _env.IsDeadOwnedUiObject(v, _accessor, liveWindows, deadMemo, closedWindows);
                    if (keyDead || valDead)
                    {
                        edges.Add(new CandidateEdge
                        {
                            Kind = EdgeKind.DictionaryRemoveKey,
                            Holder = dict,
                            Key = k,
                            Target = keyDead ? k : v,
                        });
                        continue;
                    }
                    if (k != null) enqueue(k);
                    if (v is Delegate del)
                        deferredDictDelegates.Add(new DeferredDictDelegate { Dictionary = dict, Key = k, Value = del });
                    else if (v != null && _accessor.GetPlan(v.GetType()).IsObserverLike)
                        deferredContainerItems.Add(new DeferredContainerItem { Container = dict, Item = v, IsDictEntry = true, DictKey = k });
                    else if (v != null)
                        enqueue(v);
                }
            }
            catch { }
        }

        private bool IsCollectionBackingStore(object owner)
        {
            if (owner == null) return false;
            string fn = owner.GetType().FullName ?? "";
            return fn.StartsWith("System.Collections.", StringComparison.Ordinal)
                || fn.StartsWith("Avalonia.Collections.", StringComparison.Ordinal)
                || fn.StartsWith("MS.Utility.", StringComparison.Ordinal)
                || owner is IList
                || (_env.WfBindingsCollection != null && _env.WfBindingsCollection.IsInstanceOfType(owner));
        }

        private void AnalyzeEventHandlerList(
            object ehl,
            HashSet<object> seenDirect,
            HashSet<object> liveWindows,
            Dictionary<object, bool> deadMemo,
            Dictionary<object, bool> liveUiMemo,
            Dictionary<object, bool> indirectDeadMemo,
            HashSet<object> closedWindows,
            HashSet<object> closedDataContexts,
            List<CandidateEdge> edges)
        {
            if (ehl == null || _env.EventHandlerListHead == null || _env.EventHandlerListEntryNext == null)
                return;
            try
            {
                object entry = _env.EventHandlerListHead.GetValue(ehl);
                int guard = 0;
                while (entry != null && guard++ < 4096)
                {
                    object key = _env.EventHandlerListEntryKey?.GetValue(entry);
                    object handlerObj = _env.EventHandlerListEntryHandler?.GetValue(entry);
                    if (handlerObj is Delegate del)
                    {
                        Delegate[] list = null;
                        try { list = del.GetInvocationList(); } catch { }
                        if (list != null)
                        {
                            for (int i = 0; i < list.Length; i++)
                            {
                                Delegate leaf = list[i];
                                if (leaf == null || leaf.Target == null) continue;
                                if (IsIndirectTargetDead(leaf.Target, seenDirect, liveWindows, deadMemo, liveUiMemo, indirectDeadMemo, closedWindows, closedDataContexts))
                                {
                                    edges.Add(new CandidateEdge
                                    {
                                        Kind = EdgeKind.EventHandlerListDelegate,
                                        Holder = ehl,
                                        Key = key,
                                        DeadDelegate = leaf,
                                        Target = leaf.Target,
                                    });
                                }
                            }
                        }
                    }
                    entry = _env.EventHandlerListEntryNext.GetValue(entry);
                }
            }
            catch { }
        }

        private void AnalyzeTimer(
            object timer,
            HashSet<object> seenDirect,
            HashSet<object> liveWindows,
            Dictionary<object, bool> deadMemo,
            Dictionary<object, bool> liveUiMemo,
            Dictionary<object, bool> indirectDeadMemo,
            HashSet<object> closedWindows,
            HashSet<object> closedDataContexts,
            HashSet<Delegate> seenCutDelegates,
            List<CandidateEdge> edges)
        {
            bool timerIsDirectLive = seenDirect.Contains(timer);

            FieldInfo evField = _env.GetTimerEventField(timer);
            if (evField != null)
            {
                Delegate del = null;
                try { del = evField.GetValue(timer) as Delegate; } catch { }
                if (del == null) return;

                Delegate[] list;
                try { list = del.GetInvocationList(); } catch { return; }

                int deadCount = 0;
                int liveCount = 0;
                for (int i = 0; i < list.Length; i++)
                {
                    Delegate leaf = list[i];
                    if (leaf == null) continue;
                    if (leaf.Target != null && IsIndirectTargetDead(leaf.Target, seenDirect, liveWindows, deadMemo, liveUiMemo, indirectDeadMemo, closedWindows, closedDataContexts))
                    {
                        deadCount++;
                        if (seenCutDelegates.Add(leaf))
                        {
                            edges.Add(new CandidateEdge
                            {
                                Kind = EdgeKind.InstanceFieldDelegate,
                                Holder = timer,
                                Field = evField,
                                DeadDelegate = leaf,
                                Target = leaf.Target,
                            });
                        }
                    }
                    else
                    {
                        liveCount++;
                    }
                }

                if (deadCount > 0 && liveCount == 0 && !timerIsDirectLive)
                {
                    edges.Add(new CandidateEdge
                    {
                        Kind = EdgeKind.TimerStopAndClean,
                        Holder = timer,
                        StopTimer = true,
                    });
                }
                return;
            }

            object tqt = timer;
            if (timer is System.Threading.Timer && _env.ThreadingTimerHolder != null)
            {
                try
                {
                    object holder = _env.ThreadingTimerHolder.GetValue(timer);
                    if (holder != null)
                    {
                        FieldInfo inner = holder.GetType().GetField("_timer", BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)
                            ?? holder.GetType().GetField("m_timer", BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public);
                        if (inner != null) tqt = inner.GetValue(holder) ?? holder;
                        else tqt = holder;
                    }
                }
                catch { }
            }

            if (tqt != null && _env.ThreadingTimerQueueTimerType != null && _env.ThreadingTimerQueueTimerType.IsInstanceOfType(tqt))
            {
                try
                {
                    Delegate cb = _env.ThreadingTimerQueueTimerCallback?.GetValue(tqt) as Delegate;
                    object state = _env.ThreadingTimerQueueTimerState?.GetValue(tqt);
                    if (cb?.Target != null && _env.SystemTimersTimerType != null && _env.SystemTimersTimerType.IsInstanceOfType(cb.Target))
                    {
                        AnalyzeTimer(cb.Target, seenDirect, liveWindows, deadMemo, liveUiMemo, indirectDeadMemo, closedWindows, closedDataContexts, seenCutDelegates, edges);
                        return;
                    }
                    bool cbDead = cb?.Target != null && IsIndirectTargetDead(cb.Target, seenDirect, liveWindows, deadMemo, liveUiMemo, indirectDeadMemo, closedWindows, closedDataContexts);
                    bool stateDead = state != null && !seenDirect.Contains(state) && IsIndirectTargetDead(state, seenDirect, liveWindows, deadMemo, liveUiMemo, indirectDeadMemo, closedWindows, closedDataContexts);
                    bool stateLiveUi = state != null && _env.IsLiveOwnedUiObject(state, _accessor, liveWindows, liveUiMemo);
                    bool cbLiveUi = cb?.Target != null && _env.IsLiveOwnedUiObject(cb.Target, _accessor, liveWindows, liveUiMemo);
                    if ((cbDead || stateDead) && !stateLiveUi && !cbLiveUi && !timerIsDirectLive)
                    {
                        edges.Add(new CandidateEdge
                        {
                            Kind = EdgeKind.TimerStopAndClean,
                            Holder = timer,
                            Target = cb?.Target ?? state,
                            StopTimer = true,
                        });
                    }
                }
                catch { }
            }
        }

        private bool IsIndirectTargetDead(
            object target,
            HashSet<object> seenDirect,
            HashSet<object> liveWindows,
            Dictionary<object, bool> deadMemo,
            Dictionary<object, bool> liveUiMemo,
            Dictionary<object, bool> indirectDeadMemo,
            HashSet<object> closedWindows,
            HashSet<object> closedDataContexts)
        {
            if (target == null) return false;
            if (liveWindows.Contains(target)) return false;

            if (indirectDeadMemo.TryGetValue(target, out bool cached))
                return cached;

            TypePlan targetPlan = _accessor.GetPlan(target.GetType());

            if (targetPlan.IsUiCandidate)
            {
                bool dead = _env.IsDeadOwnedUiObject(target, _accessor, liveWindows, deadMemo, closedWindows);
                indirectDeadMemo[target] = dead;
                return dead;
            }

            if (seenDirect.Contains(target))
            {
                indirectDeadMemo[target] = false;
                return false;
            }

            if (closedDataContexts.Contains(target))
            {
                indirectDeadMemo[target] = true;
                return true;
            }

            // Only compiler closures and framework/observer/binding adapters may be treated as dead
            // by indirect reachability; arbitrary app objects (e.g. a controller only reached via a
            // live button's delegate) are left untouched unless explicitly a closed window's DataContext.
            if (!targetPlan.IsClosure && !targetPlan.IsFrameworkType && !targetPlan.IsObserverLike)
            {
                indirectDeadMemo[target] = false;
                return false;
            }

            var visited = new HashSet<object>(ReferenceEqualityComparerCompat.Instance);
            var q = new Queue<object>(32);
            var tmp = new RefCollector();
            visited.Add(target);
            q.Enqueue(target);

            bool reachesDeadUi = false;
            bool reachesLiveUi = false;
            bool mutatesDeadSlot = false;
            int budget = 512;

            while (q.Count > 0 && budget-- > 0)
            {
                object cur = q.Dequeue();
                if (liveWindows.Contains(cur) || _env.IsLiveOwnedUiObject(cur, _accessor, liveWindows, liveUiMemo))
                {
                    reachesLiveUi = true;
                    break;
                }
                if (_env.IsDeadOwnedUiObject(cur, _accessor, liveWindows, deadMemo, closedWindows))
                {
                    reachesDeadUi = true;
                    continue;
                }

                TypePlan plan = _accessor.GetPlan(cur.GetType());
                if (plan.Kind == TypeKind.Leaf) continue;

                if (plan.Kind == TypeKind.Delegate)
                {
                    try
                    {
                        Delegate[] inv = ((Delegate)cur).GetInvocationList();
                        for (int i = 0; i < inv.Length; i++)
                        {
                            object dt = inv[i]?.Target;
                            if (dt == null) continue;
                            if (liveWindows.Contains(dt) || _env.IsLiveOwnedUiObject(dt, _accessor, liveWindows, liveUiMemo))
                            {
                                reachesLiveUi = true;
                                break;
                            }
                            if (_env.IsDeadOwnedUiObject(dt, _accessor, liveWindows, deadMemo, closedWindows))
                            {
                                reachesDeadUi = true;
                                continue;
                            }
                            if (!seenDirect.Contains(dt) && visited.Add(dt))
                                q.Enqueue(dt);
                        }
                    }
                    catch { }
                    continue;
                }

                if (plan.Kind == TypeKind.ObjectArray)
                {
                    object[] arr = (object[])cur;
                    int len = Math.Min(arr.Length, 128);
                    for (int i = 0; i < len; i++)
                    {
                        object v = arr[i];
                        if (v == null) continue;
                        if (liveWindows.Contains(v) || _env.IsLiveOwnedUiObject(v, _accessor, liveWindows, liveUiMemo)) { reachesLiveUi = true; break; }
                        if (_env.IsDeadOwnedUiObject(v, _accessor, liveWindows, deadMemo, closedWindows)) { reachesDeadUi = true; continue; }
                        if (!seenDirect.Contains(v) && visited.Add(v)) q.Enqueue(v);
                    }
                    continue;
                }

                if (plan.Kind == TypeKind.ListLike && cur is IList list)
                {
                    int len = Math.Min(list.Count, 128);
                    for (int i = 0; i < len; i++)
                    {
                        object v = null;
                        try { v = list[i]; } catch { break; }
                        if (v == null) continue;
                        if (liveWindows.Contains(v) || _env.IsLiveOwnedUiObject(v, _accessor, liveWindows, liveUiMemo)) { reachesLiveUi = true; break; }
                        if (_env.IsDeadOwnedUiObject(v, _accessor, liveWindows, deadMemo, closedWindows)) { reachesDeadUi = true; continue; }
                        if (!seenDirect.Contains(v) && visited.Add(v)) q.Enqueue(v);
                    }
                    continue;
                }

                if (plan.Kind == TypeKind.PlainObject)
                {
                    _accessor.ReadPlainObject(cur, plan, tmp);
                    for (int i = 0; i < tmp.Count; i++)
                    {
                        object v = tmp.Values[i];
                        int fIdx = tmp.FieldIndices[i];
                        if (v == null) continue;
                        if (liveWindows.Contains(v) || _env.IsLiveOwnedUiObject(v, _accessor, liveWindows, liveUiMemo))
                        {
                            reachesLiveUi = true;
                            break;
                        }
                        if (_env.IsDeadOwnedUiObject(v, _accessor, liveWindows, deadMemo, closedWindows))
                        {
                            if (plan.IsClosure && fIdx >= 0 && plan.MutatedClosureFields != null && plan.MutatedClosureFields.Contains(plan.DirectRefFields[fIdx]))
                            {
                                mutatesDeadSlot = true;
                                break;
                            }
                            reachesDeadUi = true;
                            continue;
                        }
                        if (!seenDirect.Contains(v) && visited.Add(v))
                            q.Enqueue(v);
                    }
                    if (mutatesDeadSlot) break;
                }
            }

            bool isDead = reachesDeadUi && !reachesLiveUi && !mutatesDeadSlot;
            indirectDeadMemo[target] = isDead;
            return isDead;
        }

        private void CollectClosedWindowDataContexts(
            HashSet<object> closedWindows,
            HashSet<object> seenDirect,
            HashSet<object> closedDataContexts)
        {
            RunOnUiSync(() =>
            {
                foreach (object w in closedWindows)
                {
                    try
                    {
                        object dc = null;
                        if (_env.HasAvalonia && _env.AvStyledElement != null && _env.AvStyledElement.IsInstanceOfType(w))
                            dc = _env.AvDataContextProp?.GetValue(w);
                        else if (_env.HasWpf && _env.WpfFrameworkElement != null && _env.WpfFrameworkElement.IsInstanceOfType(w))
                            dc = _env.WpfDataContextProp?.GetValue(w);
                        else if (_env.HasWinForms && _env.WfControl != null && _env.WfControl.IsInstanceOfType(w))
                            dc = _env.WfControlDataContextProp?.GetValue(w);

                        if (dc != null && !dc.GetType().IsValueType && !(dc is string) && !seenDirect.Contains(dc))
                            closedDataContexts.Add(dc);
                    }
                    catch { }
                }
            }, 2000);
        }

        private void ExecuteCutsSliced(List<CandidateEdge> edges, RepairReport report)
        {
            int nextIndex = 0;
            var freshLiveWindows = new HashSet<object>(ReferenceEqualityComparerCompat.Instance);
            var freshDummyRoots = new List<object>(16);
            bool snapshotTaken = false;

            while (nextIndex < edges.Count && !_shouldAbort())
            {
                long sliceMs = 0;
                bool ok = RunOnUiSync(() =>
                {
                    Stopwatch sliceSw = Stopwatch.StartNew();
                    if (!snapshotTaken)
                    {
                        _env.SnapshotLiveWindowsAndRoots(freshLiveWindows, freshDummyRoots, null);
                        snapshotTaken = true;
                    }

                    while (nextIndex < edges.Count && !_shouldAbort())
                    {
                        CandidateEdge e = edges[nextIndex++];
                        if (ApplyEdgeSafe(e, freshLiveWindows))
                            report.EdgesCut++;
                        else
                            report.EdgesSkipped++;

                        if (sliceSw.ElapsedMilliseconds >= UiSliceBudgetMs)
                            break;
                    }
                    sliceMs = sliceSw.ElapsedMilliseconds;
                }, 5000);

                report.MaxUiSliceMs = Math.Max(report.MaxUiSliceMs, sliceMs);
                if (!ok)
                {
                    report.Aborted = true;
                    break;
                }
                if (nextIndex < edges.Count)
                    Thread.Sleep(2);
            }
        }

        private bool ApplyEdgeSafe(CandidateEdge e, HashSet<object> freshLiveWindows)
        {
            try
            {
                if (e.Target != null && freshLiveWindows.Contains(e.Target))
                    return false;

                switch (e.Kind)
                {
                    case EdgeKind.StaticFieldDelegate:
                    case EdgeKind.InstanceFieldDelegate:
                    {
                        if (e.Field == null || e.DeadDelegate == null) return false;
                        if (e.Field.IsInitOnly) return false;
                        Delegate cur = e.Field.GetValue(e.Holder) as Delegate;
                        if (cur == null) return false;
                        Delegate updated = Delegate.Remove(cur, e.DeadDelegate);
                        if (ReferenceEquals(updated, cur)) return false;
                        e.Field.SetValue(e.Holder, updated);
                        return true;
                    }

                    case EdgeKind.EventHandlerListDelegate:
                    {
                        if (e.Holder == null || e.DeadDelegate == null) return false;
                        MethodInfo rm = e.Holder.GetType().GetMethod("RemoveHandler", BindingFlags.Public | BindingFlags.Instance);
                        if (rm == null) return false;
                        rm.Invoke(e.Holder, new object[] { e.Key, e.DeadDelegate });
                        return true;
                    }

                    case EdgeKind.PropertyDescriptorDelegate:
                    {
                        if (e.AuxOwner != null && _env.PropertyDescriptorRemoveValueChanged != null && e.Key != null && e.DeadDelegate is EventHandler eh)
                        {
                            _env.PropertyDescriptorRemoveValueChanged.Invoke(e.AuxOwner, new object[] { e.Key, eh });
                            return true;
                        }
                        goto case EdgeKind.DictionaryDelegateValue;
                    }

                    case EdgeKind.DictionaryDelegateValue:
                    {
                        if (!(e.Holder is IDictionary dict) || e.Key == null || e.DeadDelegate == null) return false;
                        if (!dict.Contains(e.Key)) return false;
                        Delegate cur = dict[e.Key] as Delegate;
                        if (cur == null) return false;
                        Delegate updated = Delegate.Remove(cur, e.DeadDelegate);
                        if (ReferenceEquals(updated, cur)) return false;
                        if (updated == null)
                            dict.Remove(e.Key);
                        else
                            dict[e.Key] = updated;
                        return true;
                    }

                    case EdgeKind.SystemEventsRemoveItem:
                    {
                        if (!(e.Holder is IList list) || e.Target == null) return false;
                        object lockObj = _env.GetSystemEventsLock();
                        bool locked = false;
                        try
                        {
                            if (lockObj != null)
                                locked = Monitor.TryEnter(lockObj, 50);
                            if (lockObj != null && !locked) return false;
                            int idx = list.IndexOf(e.Target);
                            if (idx < 0) return false;
                            list.RemoveAt(idx);
                            return true;
                        }
                        finally
                        {
                            if (locked) Monitor.Exit(lockObj);
                        }
                    }

                    case EdgeKind.CollectionRemoveItem:
                    {
                        if (e.Holder == null || e.Target == null) return false;
                        if (e.Holder is IList list && !list.IsFixedSize && !list.IsReadOnly)
                        {
                            int idx = list.IndexOf(e.Target);
                            if (idx < 0) return false;
                            list.RemoveAt(idx);
                            return true;
                        }
                        MethodInfo rm = FindSingleArgRemove(e.Holder.GetType(), e.Target);
                        if (rm == null) return false;
                        object res = rm.Invoke(e.Holder, new object[] { e.Target });
                        return !(res is bool b) || b;
                    }

                    case EdgeKind.DictionaryRemoveKey:
                    {
                        if (e.Holder == null || e.Key == null) return false;
                        if (e.Holder is IDictionary dict && !dict.IsFixedSize && !dict.IsReadOnly)
                        {
                            if (!dict.Contains(e.Key)) return false;
                            dict.Remove(e.Key);
                            return true;
                        }
                        MethodInfo tryRemove = e.Holder.GetType().GetMethod("TryRemove", BindingFlags.Public | BindingFlags.Instance);
                        if (tryRemove != null && tryRemove.GetParameters().Length == 2)
                        {
                            object[] args = new object[] { e.Key, null };
                            object res = tryRemove.Invoke(e.Holder, args);
                            return res is bool b && b;
                        }
                        return false;
                    }

                    case EdgeKind.FrameworkArraySlot:
                    {
                        if (!(e.Holder is Array arr) || e.Index < 0 || e.Index >= arr.Length) return false;
                        object cur = arr.GetValue(e.Index);
                        if (!ReferenceEquals(cur, e.Target)) return false;
                        arr.SetValue(null, e.Index);
                        return true;
                    }

                    case EdgeKind.FrameworkInstanceField:
                    case EdgeKind.FrameworkStaticField:
                    {
                        if (e.Field == null || e.Field.IsInitOnly) return false;
                        object cur = e.Field.GetValue(e.Holder);
                        if (!ReferenceEquals(cur, e.Target)) return false;
                        e.Field.SetValue(e.Holder, null);
                        return true;
                    }

                    case EdgeKind.TimerStopAndClean:
                    {
                        if (e.Holder == null) return false;
                        return _env.TryStopOrDisposeTimer(e.Holder);
                    }

                    default:
                        return false;
                }
            }
            catch
            {
                return false;
            }
        }

        private static MethodInfo FindSingleArgRemove(Type collectionType, object item)
        {
            if (collectionType.IsGenericType)
            {
                Type[] args = collectionType.GetGenericArguments();
                if (args.Length == 1)
                {
                    MethodInfo direct = collectionType.GetMethod("Remove", BindingFlags.Public | BindingFlags.Instance, null, new[] { args[0] }, null);
                    if (direct != null && args[0].IsInstanceOfType(item))
                        return direct;
                }
            }
            foreach (MethodInfo m in collectionType.GetMethods(BindingFlags.Public | BindingFlags.Instance))
            {
                if (m.Name != "Remove") continue;
                ParameterInfo[] ps = m.GetParameters();
                if (ps.Length == 1 && ps[0].ParameterType.IsInstanceOfType(item))
                    return m;
            }
            return null;
        }

        private bool RunOnUiSync(Action action, int timeoutMs)
        {
            using (var done = new ManualResetEventSlim(false))
            {
                bool posted = _env.PostToUi(() =>
                {
                    try { action(); }
                    catch { }
                    finally { try { done.Set(); } catch { } }
                });
                if (!posted) return false;
                return done.Wait(timeoutMs);
            }
        }

        private struct DeferredDelegate
        {
            public object Holder;
            public FieldInfo Field;
            public Delegate Value;
        }

        private struct DeferredDictDelegate
        {
            public object Dictionary;
            public object Key;
            public Delegate Value;
        }

        private struct DeferredContainerItem
        {
            public object Container;
            public object Item;
            public bool IsArraySlot;
            public int ArrayIndex;
            public bool IsDictEntry;
            public object DictKey;
            public bool IsSystemEventInvokeInfo;
            public object DelegateTarget;
        }

        private struct ArrayOwnerInfo
        {
            public object Owner;
            public FieldInfo Field;
            public bool OwnerIsFramework;
        }
    }
}
