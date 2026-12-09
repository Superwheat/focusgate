using System;
using System.Collections;
using System.Collections.Generic;
using System.Reflection;
using System.Threading;

namespace FocusGate.LeakRepair
{
    internal sealed class FrameworkEnvironment
    {
        public uint Flags;

        public bool HasAvalonia;
        public Type AvApplication;
        public Type AvDispatcher;
        public Type AvDispatcherTimer;
        public Type AvTopLevel;
        public Type AvWindow;
        public Type AvPresentationSource;
        public Type AvValueStore;
        public Type AvAvaloniaObject;
        public Type AvStyledElement;
        public Type AvVisual;
        public Type AvWin32WindowImpl;
        public Type AvGrid;
        public object AvUiDispatcher;
        public MethodInfo AvPostMethod;
        public object AvBackgroundPriority;
        public FieldInfo AvTopLevelIsClosed;
        public FieldInfo AvTopLevelPlatformImpl;
        public FieldInfo AvTopLevelSource;
        public FieldInfo AvSourcePlatformImpl;
        public FieldInfo AvSourceRootVisual;
        public FieldInfo AvWindowShown;
        public FieldInfo AvStyledParent;
        public FieldInfo AvStyledTemplatedParent;
        public FieldInfo AvVisualParent;
        public FieldInfo AvInheritanceParent;
        public FieldInfo AvObjectValues;
        public FieldInfo AvValueStoreOwner;
        public FieldInfo AvValueStoreParent;
        public FieldInfo AvDispatcherTimers;
        public FieldInfo AvDispatcherQueue;
        public FieldInfo AvTimerTick;
        public MethodInfo AvTimerStop;
        public PropertyInfo AvDataContextProp;
        public FieldInfo AvWin32WindowImplInstances;
        public FieldInfo AvWin32WindowImplOwner;
        public FieldInfo AvWin32WindowImplHwnd;
        public FieldInfo AvGridTempDefinitionsSlot;

        public bool HasWpf;
        public Type WpfApplication;
        public Type WpfDispatcher;
        public Type WpfDispatcherTimer;
        public Type WpfWindow;
        public Type WpfDependencyObject;
        public Type WpfVisual;
        public Type WpfFrameworkElement;
        public Type WpfContentElement;
        public Type WpfFrameworkContentElement;
        public Type WpfBindingExpressionBase;
        public Type WpfClrBindingWorker;
        public Type WpfPropertyPathWorker;
        public Type WpfWeakEventTable;
        public FieldInfo WpfWindowDisposed;
        public FieldInfo WpfWindowIsClosing;
        public FieldInfo WpfWindowSwh;
        public FieldInfo WpfFeParent;
        public FieldInfo WpfFeTemplatedParent;
        public FieldInfo WpfVisualParent;
        public FieldInfo WpfCeParent;
        public FieldInfo WpfFceParent;
        public FieldInfo WpfDoContextStorage;
        public FieldInfo WpfBindingTargetElement;
        public FieldInfo WpfClrWorkerBindingExpr;
        public FieldInfo WpfPathWorkerParent;
        public FieldInfo WpfWeakEventCurrentTable;
        public FieldInfo WpfDispatcherTimers;
        public FieldInfo WpfDispatcherQueue;
        public FieldInfo WpfTimerTick;
        public MethodInfo WpfTimerStop;
        public PropertyInfo WpfDataContextProp;
        public object WpfBackgroundPriority;

        public bool HasWinForms;
        public Type WfApplication;
        public Type WfForm;
        public Type WfControl;
        public Type WfTimer;
        public Type WfBinding;
        public Type WfBindToObject;
        public Type WfBindingManagerBase;
        public Type WfBindingsCollection;
        public Type WfToolStripItem;
        public Type WfNativeWindow;
        public Type WfComponent;
        public FieldInfo WfControlState;
        public FieldInfo WfControlParent;
        public int WfStateDisposedMask;
        public int WfStateDisposingMask;
        public int WfStateCreatedMask;
        public FieldInfo WfTimerOnTimer;
        public MethodInfo WfTimerStop;
        public MethodInfo WfTimerDispose;
        public FieldInfo WfBindingControl;
        public FieldInfo WfBindToObjectOwner;
        public FieldInfo WfBindingManagerBindings;
        public FieldInfo WfToolStripItemOwner;
        public FieldInfo WfToolStripItemState;
        public PropertyInfo BitVector32DataProp;
        public int WfToolStripDisposedMask;
        public FieldInfo WfComponentEvents;
        public PropertyInfo WfControlDataContextProp;

        public Type EventHandlerListType;
        public FieldInfo EventHandlerListHead;
        public FieldInfo EventHandlerListEntryNext;
        public FieldInfo EventHandlerListEntryKey;
        public FieldInfo EventHandlerListEntryHandler;
        public Type PropertyDescriptorType;
        public FieldInfo PropertyDescriptorHandlers;
        public MethodInfo PropertyDescriptorRemoveValueChanged;
        public Type SystemEventsType;
        public FieldInfo SystemEventsLockObject;
        public Type SystemTimersTimerType;
        public FieldInfo SystemTimersElapsed;
        public MethodInfo SystemTimersStop;
        public MethodInfo SystemTimersDispose;
        public Type ThreadingTimerType;
        public Type ThreadingTimerQueueTimerType;
        public FieldInfo ThreadingTimerHolder;
        public FieldInfo ThreadingTimerQueueTimerCallback;
        public FieldInfo ThreadingTimerQueueTimerState;
        public MethodInfo ThreadingTimerDispose;

        public static FrameworkEnvironment Detect()
        {
            var env = new FrameworkEnvironment();
            env.DetectBcl();
            env.DetectAvalonia();
            env.DetectWpf();
            env.DetectWinForms();
            return env;
        }

        private static Type FindType(string fullName)
        {
            foreach (Assembly a in AppDomain.CurrentDomain.GetAssemblies())
            {
                try
                {
                    Type t = a.GetType(fullName, false);
                    if (t != null) return t;
                }
                catch { }
            }
            return null;
        }

        public static FieldInfo FindField(Type t, params string[] names)
        {
            if (t == null) return null;
            const BindingFlags flags = BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;
            for (Type cur = t; cur != null && cur != typeof(object); cur = cur.BaseType)
            {
                foreach (string name in names)
                {
                    FieldInfo f = cur.GetField(name, flags);
                    if (f != null) return f;
                }
            }
            return null;
        }

        private static int ReadIntConstOrEnum(Type t, string fieldOrNestedEnum, string enumValueName, int fallback)
        {
            if (t == null) return fallback;
            const BindingFlags sf = BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic;
            FieldInfo f = t.GetField(fieldOrNestedEnum, sf);
            if (f != null)
            {
                try { return Convert.ToInt32(f.GetValue(null)); } catch { }
            }
            Type nested = t.GetNestedType(fieldOrNestedEnum, BindingFlags.Public | BindingFlags.NonPublic);
            if (nested != null && nested.IsEnum)
            {
                try { return Convert.ToInt32(Enum.Parse(nested, enumValueName, true)); } catch { }
            }
            return fallback;
        }

        private void DetectBcl()
        {
            EventHandlerListType = FindType("System.ComponentModel.EventHandlerList");
            if (EventHandlerListType != null)
            {
                EventHandlerListHead = FindField(EventHandlerListType, "_head", "head");
                Type entryType = EventHandlerListType.GetNestedType("ListEntry", BindingFlags.NonPublic | BindingFlags.Public);
                if (entryType != null)
                {
                    EventHandlerListEntryNext = FindField(entryType, "_next", "next");
                    EventHandlerListEntryKey = FindField(entryType, "_key", "key");
                    EventHandlerListEntryHandler = FindField(entryType, "_handler", "handler");
                }
            }

            PropertyDescriptorType = FindType("System.ComponentModel.PropertyDescriptor");
            if (PropertyDescriptorType != null)
            {
                PropertyDescriptorHandlers = FindField(PropertyDescriptorType, "_valueChangedHandlers", "valueChangedHandlers");
                PropertyDescriptorRemoveValueChanged = PropertyDescriptorType.GetMethod(
                    "RemoveValueChanged",
                    BindingFlags.Public | BindingFlags.Instance,
                    null,
                    new[] { typeof(object), typeof(EventHandler) },
                    null);
            }

            SystemEventsType = FindType("Microsoft.Win32.SystemEvents");
            if (SystemEventsType != null)
            {
                SystemEventsLockObject = FindField(SystemEventsType, "s_eventLockObject", "eventLockObject");
            }

            Type bv32 = FindType("System.Collections.Specialized.BitVector32");
            if (bv32 != null)
                BitVector32DataProp = bv32.GetProperty("Data", BindingFlags.Public | BindingFlags.Instance);

            SystemTimersTimerType = FindType("System.Timers.Timer");
            if (SystemTimersTimerType != null)
            {
                SystemTimersElapsed = FindField(SystemTimersTimerType, "_onIntervalElapsed", "onIntervalElapsed");
                SystemTimersStop = SystemTimersTimerType.GetMethod("Stop", BindingFlags.Public | BindingFlags.Instance, null, Type.EmptyTypes, null);
                SystemTimersDispose = SystemTimersTimerType.GetMethod("Dispose", BindingFlags.Public | BindingFlags.Instance, null, Type.EmptyTypes, null);
            }

            ThreadingTimerType = typeof(System.Threading.Timer);
            ThreadingTimerHolder = FindField(ThreadingTimerType, "_timer", "m_timer");
            ThreadingTimerDispose = ThreadingTimerType.GetMethod("Dispose", BindingFlags.Public | BindingFlags.Instance, null, Type.EmptyTypes, null);
            ThreadingTimerQueueTimerType = FindType("System.Threading.TimerQueueTimer");
            if (ThreadingTimerQueueTimerType != null)
            {
                ThreadingTimerQueueTimerCallback = FindField(ThreadingTimerQueueTimerType, "_timerCallback", "m_timerCallback");
                ThreadingTimerQueueTimerState = FindField(ThreadingTimerQueueTimerType, "_state", "m_state");
            }
        }

        private void DetectAvalonia()
        {
            AvDispatcher = FindType("Avalonia.Threading.Dispatcher");
            AvTopLevel = FindType("Avalonia.Controls.TopLevel");
            AvWindow = FindType("Avalonia.Controls.Window");
            AvPresentationSource = FindType("Avalonia.Controls.PresentationSource");
            AvValueStore = FindType("Avalonia.PropertyStore.ValueStore");
            AvApplication = FindType("Avalonia.Application");
            AvAvaloniaObject = FindType("Avalonia.AvaloniaObject");
            AvStyledElement = FindType("Avalonia.StyledElement");
            AvVisual = FindType("Avalonia.Visual");
            AvDispatcherTimer = FindType("Avalonia.Threading.DispatcherTimer");
            AvWin32WindowImpl = FindType("Avalonia.Win32.WindowImpl");
            AvGrid = FindType("Avalonia.Controls.Grid");

            if (AvDispatcher == null || AvWindow == null || AvAvaloniaObject == null)
                return;

            try
            {
                PropertyInfo uiProp = AvDispatcher.GetProperty("UIThread", BindingFlags.Public | BindingFlags.Static);
                AvUiDispatcher = uiProp?.GetValue(null);
            }
            catch { }
            if (AvUiDispatcher == null)
                return;

            Type prioType = FindType("Avalonia.Threading.DispatcherPriority");
            if (prioType != null)
                AvPostMethod = AvDispatcher.GetMethod("Post", BindingFlags.Public | BindingFlags.Instance, null, new[] { typeof(Action), prioType }, null);
            if (AvPostMethod == null)
                AvPostMethod = AvDispatcher.GetMethod("Post", BindingFlags.Public | BindingFlags.Instance, null, new[] { typeof(Action) }, null);
            if (prioType != null)
            {
                FieldInfo bgField = prioType.GetField("Background", BindingFlags.Public | BindingFlags.Static);
                if (bgField != null)
                    AvBackgroundPriority = bgField.GetValue(null);
                else
                {
                    PropertyInfo bgProp = prioType.GetProperty("Background", BindingFlags.Public | BindingFlags.Static);
                    if (bgProp != null) AvBackgroundPriority = bgProp.GetValue(null);
                }
                if (AvBackgroundPriority == null)
                    try { AvBackgroundPriority = Activator.CreateInstance(prioType); } catch { }
            }

            AvTopLevelIsClosed = FindField(AvTopLevel, "_isClosed");
            AvTopLevelPlatformImpl = FindField(AvTopLevel, "<PlatformImpl>k__BackingField", "_platformImpl");
            AvTopLevelSource = FindField(AvTopLevel, "_source");
            if (AvPresentationSource != null)
            {
                AvSourcePlatformImpl = FindField(AvPresentationSource, "<PlatformImpl>k__BackingField", "_platformImpl");
                AvSourceRootVisual = FindField(AvPresentationSource, "<RootVisual>k__BackingField", "_rootVisual");
            }
            AvWindowShown = FindField(AvWindow, "_shown");
            AvStyledParent = FindField(AvStyledElement, "<Parent>k__BackingField", "_parent");
            AvStyledTemplatedParent = FindField(AvStyledElement, "_templatedParent");
            AvVisualParent = FindField(AvVisual, "_visualParent");
            AvInheritanceParent = FindField(AvAvaloniaObject, "_inheritanceParent");
            AvObjectValues = FindField(AvAvaloniaObject, "_values");
            if (AvValueStore != null)
            {
                AvValueStoreOwner = FindField(AvValueStore, "_owner", "<Owner>k__BackingField");
                AvValueStoreParent = FindField(AvValueStore, "_parent", "_inheritanceParent");
            }
            AvDispatcherTimers = FindField(AvDispatcher, "_timers");
            AvDispatcherQueue = FindField(AvDispatcher, "_queue");
            AvTimerTick = FindField(AvDispatcherTimer, "Tick", "_tick");
            AvTimerStop = AvDispatcherTimer?.GetMethod("Stop", BindingFlags.Public | BindingFlags.Instance, null, Type.EmptyTypes, null);
            AvDataContextProp = AvStyledElement?.GetProperty("DataContext", BindingFlags.Public | BindingFlags.Instance);
            if (AvWin32WindowImpl != null)
            {
                AvWin32WindowImplInstances = FindField(AvWin32WindowImpl, "s_instances");
                AvWin32WindowImplOwner = FindField(AvWin32WindowImpl, "_owner");
                AvWin32WindowImplHwnd = FindField(AvWin32WindowImpl, "_hwnd");
            }
            if (AvGrid != null)
            {
                AvGridTempDefinitionsSlot = FindField(AvGrid, "s_tempDefinitionsDataSlot");
            }

            HasAvalonia = AvPostMethod != null;
            if (HasAvalonia) Flags |= FrameworkFlags.Avalonia;
        }

        private void DetectWpf()
        {
            WpfApplication = FindType("System.Windows.Application");
            WpfDispatcher = FindType("System.Windows.Threading.Dispatcher");
            WpfWindow = FindType("System.Windows.Window");
            WpfDependencyObject = FindType("System.Windows.DependencyObject");
            WpfVisual = FindType("System.Windows.Media.Visual");
            WpfFrameworkElement = FindType("System.Windows.FrameworkElement");
            WpfContentElement = FindType("System.Windows.ContentElement");
            WpfFrameworkContentElement = FindType("System.Windows.FrameworkContentElement");
            WpfDispatcherTimer = FindType("System.Windows.Threading.DispatcherTimer");
            WpfBindingExpressionBase = FindType("System.Windows.Data.BindingExpressionBase");
            WpfClrBindingWorker = FindType("MS.Internal.Data.ClrBindingWorker");
            WpfPropertyPathWorker = FindType("MS.Internal.Data.PropertyPathWorker");
            WpfWeakEventTable = FindType("MS.Internal.WeakEventTable");

            if (WpfDispatcher == null || WpfWindow == null || WpfDependencyObject == null)
                return;

            WpfWindowDisposed = FindField(WpfWindow, "_disposed");
            WpfWindowIsClosing = FindField(WpfWindow, "_isClosing");
            WpfWindowSwh = FindField(WpfWindow, "_swh");
            WpfFeParent = FindField(WpfFrameworkElement, "_parent");
            WpfFeTemplatedParent = FindField(WpfFrameworkElement, "_templatedParent");
            WpfVisualParent = FindField(WpfVisual, "_parent");
            WpfCeParent = FindField(WpfContentElement, "_parent");
            WpfFceParent = FindField(WpfFrameworkContentElement, "_parent");
            WpfDoContextStorage = FindField(WpfDependencyObject, "_contextStorage");
            WpfBindingTargetElement = FindField(WpfBindingExpressionBase, "_targetElement");
            WpfClrWorkerBindingExpr = FindField(WpfClrBindingWorker, "_bindingExpression");
            WpfPathWorkerParent = FindField(WpfPropertyPathWorker, "_parent");
            WpfWeakEventCurrentTable = FindField(WpfWeakEventTable, "_currentTable");
            WpfDispatcherTimers = FindField(WpfDispatcher, "_timers");
            WpfDispatcherQueue = FindField(WpfDispatcher, "_queue");
            WpfTimerTick = FindField(WpfDispatcherTimer, "Tick");
            WpfTimerStop = WpfDispatcherTimer?.GetMethod("Stop", BindingFlags.Public | BindingFlags.Instance, null, Type.EmptyTypes, null);
            WpfDataContextProp = WpfFrameworkElement?.GetProperty("DataContext", BindingFlags.Public | BindingFlags.Instance);

            Type prioType = FindType("System.Windows.Threading.DispatcherPriority");
            if (prioType != null && prioType.IsEnum)
            {
                try { WpfBackgroundPriority = Enum.Parse(prioType, "Background"); } catch { }
            }

            if (GetWpfDispatcher() != null)
            {
                HasWpf = true;
                Flags |= FrameworkFlags.Wpf;
            }
        }

        private void DetectWinForms()
        {
            WfApplication = FindType("System.Windows.Forms.Application");
            WfForm = FindType("System.Windows.Forms.Form");
            WfControl = FindType("System.Windows.Forms.Control");
            WfTimer = FindType("System.Windows.Forms.Timer");
            WfBinding = FindType("System.Windows.Forms.Binding");
            WfBindToObject = FindType("System.Windows.Forms.BindToObject");
            WfBindingManagerBase = FindType("System.Windows.Forms.BindingManagerBase");
            WfBindingsCollection = FindType("System.Windows.Forms.BindingsCollection");
            WfToolStripItem = FindType("System.Windows.Forms.ToolStripItem");
            WfNativeWindow = FindType("System.Windows.Forms.NativeWindow");
            WfComponent = FindType("System.ComponentModel.Component");

            if (WfApplication == null || WfForm == null || WfControl == null)
                return;

            WfControlState = FindField(WfControl, "_state", "state");
            WfControlParent = FindField(WfControl, "_parent", "parent");
            WfStateDisposedMask = ReadIntConstOrEnum(WfControl, "STATE_DISPOSED", "Disposed", 0);
            if (WfStateDisposedMask == 0)
                WfStateDisposedMask = ReadIntConstOrEnum(WfControl, "States", "Disposed", 0x00000800);
            WfStateDisposingMask = ReadIntConstOrEnum(WfControl, "STATE_DISPOSING", "Disposing", 0);
            if (WfStateDisposingMask == 0)
                WfStateDisposingMask = ReadIntConstOrEnum(WfControl, "States", "Disposing", 0x00001000);
            WfStateCreatedMask = ReadIntConstOrEnum(WfControl, "STATE_CREATED", "Created", 0);
            if (WfStateCreatedMask == 0)
                WfStateCreatedMask = ReadIntConstOrEnum(WfControl, "States", "Created", 0x00000001);

            WfTimerOnTimer = FindField(WfTimer, "_onTimer", "onTimer");
            WfTimerStop = WfTimer?.GetMethod("Stop", BindingFlags.Public | BindingFlags.Instance, null, Type.EmptyTypes, null);
            WfTimerDispose = WfTimer?.GetMethod("Dispose", BindingFlags.Public | BindingFlags.Instance, null, Type.EmptyTypes, null);
            WfBindingControl = FindField(WfBinding, "<BindableComponent>k__BackingField", "_control", "control");
            WfBindToObjectOwner = FindField(WfBindToObject, "_owner", "owner");
            WfBindingManagerBindings = FindField(WfBindingManagerBase, "_bindings", "bindings");
            WfToolStripItemOwner = FindField(WfToolStripItem, "_owner", "owner");
            WfToolStripItemState = FindField(WfToolStripItem, "_state", "state");
            WfToolStripDisposedMask = ReadIntConstOrEnum(WfToolStripItem, "s_stateDisposed", "Disposed", 0);
            if (WfToolStripDisposedMask == 0)
                WfToolStripDisposedMask = ReadIntConstOrEnum(WfToolStripItem, "stateDisposed", "Disposed", 0x00000100);
            WfComponentEvents = FindField(WfComponent, "_events", "events");
            WfControlDataContextProp = WfControl.GetProperty("DataContext", BindingFlags.Public | BindingFlags.Instance);

            if (GetWinFormsInvoker() != null)
            {
                HasWinForms = true;
                Flags |= FrameworkFlags.WinForms;
            }
        }

        public object GetWpfDispatcher()
        {
            if (WpfApplication == null) return null;
            try
            {
                object app = WpfApplication.GetProperty("Current", BindingFlags.Public | BindingFlags.Static)?.GetValue(null);
                if (app != null)
                {
                    object d = app.GetType().GetProperty("Dispatcher", BindingFlags.Public | BindingFlags.Instance)?.GetValue(app);
                    if (d != null) return d;
                }
            }
            catch { }
            return null;
        }

        public object GetWinFormsInvoker()
        {
            if (WfApplication == null) return null;
            try
            {
                IEnumerable openForms = WfApplication.GetProperty("OpenForms", BindingFlags.Public | BindingFlags.Static)?.GetValue(null) as IEnumerable;
                if (openForms != null)
                {
                    foreach (object f in openForms)
                    {
                        if (f == null) continue;
                        if (!IsWinFormsControlDisposed(f) && IsWinFormsHandleCreated(f))
                            return f;
                    }
                }
            }
            catch { }

            try
            {
                Type tcType = WfApplication.GetNestedType("ThreadContext", BindingFlags.NonPublic | BindingFlags.Public);
                if (tcType != null)
                {
                    FieldInfo hashField = FindField(tcType, "s_contextHash", "contextHash");
                    if (hashField?.GetValue(null) is IDictionary dict)
                    {
                        FieldInfo mcField = FindField(tcType, "_marshalingControl", "marshalingControl");
                        foreach (DictionaryEntry de in dict)
                        {
                            object tc = de.Value;
                            if (tc == null) continue;
                            object mc = mcField?.GetValue(tc);
                            if (mc != null && !IsWinFormsControlDisposed(mc))
                                return mc;
                        }
                    }
                }
            }
            catch { }
            return null;
        }

        public bool PostToUi(Action action)
        {
            if (HasAvalonia && AvUiDispatcher != null && AvPostMethod != null)
            {
                try
                {
                    object[] args = AvPostMethod.GetParameters().Length == 2
                        ? new object[] { action, AvBackgroundPriority }
                        : new object[] { action };
                    AvPostMethod.Invoke(AvUiDispatcher, args);
                    return true;
                }
                catch { }
            }

            if (HasWpf)
            {
                object disp = GetWpfDispatcher();
                if (disp != null)
                {
                    try
                    {
                        MethodInfo beginInvoke = WpfDispatcher.GetMethod("BeginInvoke", new[] { typeof(Delegate), WpfBackgroundPriority.GetType(), typeof(object[]) });
                        if (beginInvoke != null)
                        {
                            beginInvoke.Invoke(disp, new object[] { action, WpfBackgroundPriority, Array.Empty<object>() });
                            return true;
                        }
                        MethodInfo bi2 = WpfDispatcher.GetMethod("BeginInvoke", new[] { typeof(Action) });
                        if (bi2 != null)
                        {
                            bi2.Invoke(disp, new object[] { action });
                            return true;
                        }
                    }
                    catch { }
                }
            }

            if (HasWinForms)
            {
                object invoker = GetWinFormsInvoker();
                if (invoker != null)
                {
                    try
                    {
                        MethodInfo bi = invoker.GetType().GetMethod("BeginInvoke", new[] { typeof(Delegate) });
                        if (bi != null)
                        {
                            bi.Invoke(invoker, new object[] { action });
                            return true;
                        }
                    }
                    catch { }
                }
            }

            return false;
        }

        public void SnapshotLiveWindowsAndRoots(HashSet<object> liveWindows, List<object> liveRoots, List<object> frameworkTlsRoots)
        {
            if (HasAvalonia)
            {
                try
                {
                    object app = AvApplication?.GetProperty("Current", BindingFlags.Public | BindingFlags.Static)?.GetValue(null);
                    if (app != null)
                    {
                        liveRoots.Add(app);
                        object lifetime = app.GetType().GetProperty("ApplicationLifetime", BindingFlags.Public | BindingFlags.Instance)?.GetValue(app);
                        if (lifetime != null)
                        {
                            liveRoots.Add(lifetime);
                            object mainWin = lifetime.GetType().GetProperty("MainWindow", BindingFlags.Public | BindingFlags.Instance)?.GetValue(lifetime);
                            if (mainWin != null && !IsAvaloniaTopLevelClosedInternal(mainWin))
                            {
                                liveWindows.Add(mainWin);
                                liveRoots.Add(mainWin);
                            }
                            if (lifetime.GetType().GetProperty("Windows", BindingFlags.Public | BindingFlags.Instance)?.GetValue(lifetime) is IEnumerable wins)
                            {
                                foreach (object w in wins)
                                {
                                    if (w != null && !IsAvaloniaTopLevelClosedInternal(w))
                                    {
                                        liveWindows.Add(w);
                                        liveRoots.Add(w);
                                    }
                                }
                            }
                        }
                    }

                    if (AvWin32WindowImplInstances != null && AvWin32WindowImplInstances.GetValue(null) is IEnumerable impls)
                    {
                        foreach (object impl in impls)
                        {
                            if (impl == null) continue;
                            if (AvWin32WindowImplHwnd != null)
                            {
                                object hwndObj = AvWin32WindowImplHwnd.GetValue(impl);
                                if (hwndObj is IntPtr hp && hp == IntPtr.Zero) continue;
                            }
                            object owner = AvWin32WindowImplOwner?.GetValue(impl);
                            if (owner != null && AvPresentationSource != null && AvPresentationSource.IsInstanceOfType(owner))
                                owner = AvSourceRootVisual?.GetValue(owner);
                            if (owner != null && AvTopLevel != null && AvTopLevel.IsInstanceOfType(owner) && !IsAvaloniaTopLevelClosedInternal(owner))
                            {
                                liveWindows.Add(owner);
                                liveRoots.Add(owner);
                            }
                        }
                    }

                    if (AvGridTempDefinitionsSlot != null && frameworkTlsRoots != null)
                    {
                        if (AvGridTempDefinitionsSlot.GetValue(null) is LocalDataStoreSlot slot)
                        {
                            object tlsVal = Thread.GetData(slot);
                            if (tlsVal != null) frameworkTlsRoots.Add(tlsVal);
                        }
                    }

                    if (AvUiDispatcher != null)
                        liveRoots.Add(AvUiDispatcher);
                }
                catch { }
            }

            if (HasWpf)
            {
                try
                {
                    object app = WpfApplication?.GetProperty("Current", BindingFlags.Public | BindingFlags.Static)?.GetValue(null);
                    if (app != null)
                    {
                        liveRoots.Add(app);
                        object mainWin = app.GetType().GetProperty("MainWindow", BindingFlags.Public | BindingFlags.Instance)?.GetValue(app);
                        if (mainWin != null && !IsWpfWindowClosedInternal(mainWin))
                        {
                            liveWindows.Add(mainWin);
                            liveRoots.Add(mainWin);
                        }
                        if (app.GetType().GetProperty("Windows", BindingFlags.Public | BindingFlags.Instance)?.GetValue(app) is IEnumerable wins)
                        {
                            foreach (object w in wins)
                            {
                                if (w != null && !IsWpfWindowClosedInternal(w))
                                {
                                    liveWindows.Add(w);
                                    liveRoots.Add(w);
                                }
                            }
                        }
                    }
                    if (WpfWeakEventCurrentTable != null && frameworkTlsRoots != null)
                    {
                        object wet = WpfWeakEventCurrentTable.GetValue(null);
                        if (wet != null) frameworkTlsRoots.Add(wet);
                    }
                    object disp = GetWpfDispatcher();
                    if (disp != null) liveRoots.Add(disp);
                }
                catch { }
            }

            if (HasWinForms)
            {
                try
                {
                    if (WfApplication?.GetProperty("OpenForms", BindingFlags.Public | BindingFlags.Static)?.GetValue(null) is IEnumerable forms)
                    {
                        foreach (object f in forms)
                        {
                            if (f != null && !IsWinFormsControlDisposed(f))
                            {
                                liveWindows.Add(f);
                                liveRoots.Add(f);
                            }
                        }
                    }
                    Type tcType = WfApplication?.GetNestedType("ThreadContext", BindingFlags.NonPublic | BindingFlags.Public);
                    if (tcType != null)
                    {
                        FieldInfo hashField = FindField(tcType, "s_contextHash", "contextHash");
                        FieldInfo acField = FindField(tcType, "<ApplicationContext>k__BackingField", "applicationContext");
                        if (hashField?.GetValue(null) is IDictionary dict)
                        {
                            foreach (DictionaryEntry de in dict)
                            {
                                object tc = de.Value;
                                if (tc == null) continue;
                                liveRoots.Add(tc);
                                object ac = acField?.GetValue(tc);
                                object mf = ac?.GetType().GetProperty("MainForm", BindingFlags.Public | BindingFlags.Instance)?.GetValue(ac);
                                if (mf != null && !IsWinFormsControlDisposed(mf))
                                {
                                    liveWindows.Add(mf);
                                    liveRoots.Add(mf);
                                }
                            }
                        }
                    }
                }
                catch { }
            }
        }

        private bool IsAvaloniaTopLevelClosedInternal(object o)
        {
            if (AvTopLevel == null || !AvTopLevel.IsInstanceOfType(o))
                return false;
            try
            {
                if (AvTopLevelPlatformImpl == null)
                    return false;
                if (AvTopLevelPlatformImpl.GetValue(o) != null)
                    return false;
                if (AvTopLevelIsClosed != null && !(bool)AvTopLevelIsClosed.GetValue(o))
                    return false;
                if (AvTopLevelSource != null && AvSourcePlatformImpl != null)
                {
                    object src = AvTopLevelSource.GetValue(o);
                    if (src != null && AvSourcePlatformImpl.GetValue(src) != null)
                        return false;
                }
                if (AvWindow != null && AvWindow.IsInstanceOfType(o) && AvWindowShown != null)
                {
                    if ((bool)AvWindowShown.GetValue(o))
                        return false;
                }
                return true;
            }
            catch { return false; }
        }

        private bool IsWpfWindowClosedInternal(object o)
        {
            if (WpfWindow == null || !WpfWindow.IsInstanceOfType(o))
                return false;
            try
            {
                bool disposed = WpfWindowDisposed != null && (bool)WpfWindowDisposed.GetValue(o);
                if (!disposed) return false;
                bool closing = WpfWindowIsClosing != null && (bool)WpfWindowIsClosing.GetValue(o);
                if (closing) return false;
                object swh = WpfWindowSwh?.GetValue(o);
                return swh == null;
            }
            catch { return false; }
        }

        public bool IsWinFormsControlDisposed(object o)
        {
            if (WfControl == null || !WfControl.IsInstanceOfType(o) || WfControlState == null)
                return false;
            try
            {
                int st = Convert.ToInt32(WfControlState.GetValue(o));
                return (st & WfStateDisposedMask) != 0 && (st & WfStateDisposingMask) == 0;
            }
            catch { return false; }
        }

        public bool IsWinFormsToolStripItemDisposed(object o)
        {
            if (WfToolStripItem == null || !WfToolStripItem.IsInstanceOfType(o) || WfToolStripItemState == null || BitVector32DataProp == null)
                return false;
            try
            {
                object bv = WfToolStripItemState.GetValue(o);
                if (bv == null) return false;
                int data = (int)BitVector32DataProp.GetValue(bv);
                return (data & WfToolStripDisposedMask) != 0;
            }
            catch { return false; }
        }

        private bool IsWinFormsHandleCreated(object o)
        {
            if (WfControlState == null) return false;
            try
            {
                int st = Convert.ToInt32(WfControlState.GetValue(o));
                return (st & WfStateCreatedMask) != 0;
            }
            catch { return false; }
        }

        public bool IsWindowType(Type t)
        {
            if (t == null) return false;
            if (HasAvalonia && AvTopLevel != null && AvTopLevel.IsAssignableFrom(t)) return true;
            if (HasWpf && WpfWindow != null && WpfWindow.IsAssignableFrom(t)) return true;
            if (HasWinForms && WfForm != null && WfForm.IsAssignableFrom(t)) return true;
            return false;
        }

        public bool IsClosedWindow(object o, HashSet<object> liveWindows)
        {
            if (o == null || liveWindows.Contains(o))
                return false;

            if (HasAvalonia && AvTopLevel != null && AvTopLevel.IsInstanceOfType(o))
                return IsAvaloniaTopLevelClosedInternal(o);

            if (HasWpf && WpfWindow != null && WpfWindow.IsInstanceOfType(o))
                return IsWpfWindowClosedInternal(o);

            if (HasWinForms && WfForm != null && WfForm.IsInstanceOfType(o))
                return IsWinFormsControlDisposed(o) && !IsWinFormsHandleCreated(o);

            return false;
        }

        public bool IsUiCandidateType(Type t, out FieldInfo helperOwnerField)
        {
            helperOwnerField = null;
            if (t == null) return false;

            if (HasAvalonia)
            {
                if (AvAvaloniaObject != null && AvAvaloniaObject.IsAssignableFrom(t)) return true;
                if (AvPresentationSource != null && AvPresentationSource.IsAssignableFrom(t)) return true;
                if (AvValueStore != null && AvValueStore.IsAssignableFrom(t)) return true;
                string ns = t.Namespace ?? "";
                if (ns.StartsWith("Avalonia.", StringComparison.Ordinal))
                {
                    FieldInfo f = FindField(t, "_owner", "<Owner>k__BackingField", "_parent", "<Parent>k__BackingField", "_target", "_visual", "_rootVisual");
                    if (f != null && !f.FieldType.IsValueType && f.FieldType != typeof(string))
                    {
                        helperOwnerField = f;
                        return true;
                    }
                }
            }

            if (HasWpf)
            {
                if (WpfDependencyObject != null && WpfDependencyObject.IsAssignableFrom(t)) return true;
                if (WpfBindingExpressionBase != null && WpfBindingExpressionBase.IsAssignableFrom(t)) return true;
                if (WpfClrBindingWorker != null && WpfClrBindingWorker.IsAssignableFrom(t)) return true;
                if (WpfPropertyPathWorker != null && WpfPropertyPathWorker.IsAssignableFrom(t)) return true;
            }

            if (HasWinForms)
            {
                if (WfControl != null && WfControl.IsAssignableFrom(t)) return true;
                if (WfToolStripItem != null && WfToolStripItem.IsAssignableFrom(t)) return true;
                if (WfBinding != null && WfBinding.IsAssignableFrom(t)) return true;
                if (WfBindToObject != null && WfBindToObject.IsAssignableFrom(t)) return true;
                if (t.Name == "ControlNativeWindow")
                {
                    helperOwnerField = FindField(t, "_control", "control");
                    if (helperOwnerField != null) return true;
                }
            }

            return false;
        }

        public object GetDirectUiParent(object o, FieldInfo helperOwnerField)
        {
            if (o == null) return null;

            if (HasAvalonia)
            {
                try
                {
                    if (AvAvaloniaObject != null && AvAvaloniaObject.IsInstanceOfType(o))
                    {
                        if (AvStyledElement != null && AvStyledElement.IsInstanceOfType(o))
                        {
                            object p = AvStyledParent?.GetValue(o);
                            if (p != null) return p;
                            if (AvVisual != null && AvVisual.IsInstanceOfType(o))
                            {
                                p = AvVisualParent?.GetValue(o);
                                if (p != null) return p;
                            }
                            p = AvInheritanceParent?.GetValue(o);
                            if (p != null) return p;
                            p = AvStyledTemplatedParent?.GetValue(o);
                            if (p != null) return p;
                        }
                        else
                        {
                            object p = AvInheritanceParent?.GetValue(o);
                            if (p != null) return p;
                        }
                        if (AvObjectValues != null && AvValueStoreParent != null && AvValueStoreOwner != null)
                        {
                            object vs = AvObjectValues.GetValue(o);
                            object pvs = vs != null ? AvValueStoreParent.GetValue(vs) : null;
                            if (pvs != null)
                            {
                                object owner = AvValueStoreOwner.GetValue(pvs);
                                if (owner != null && !ReferenceEquals(owner, o))
                                    return owner;
                            }
                        }
                        return null;
                    }
                    if (AvPresentationSource != null && AvPresentationSource.IsInstanceOfType(o))
                        return AvSourceRootVisual?.GetValue(o);
                    if (AvValueStore != null && AvValueStore.IsInstanceOfType(o))
                        return AvValueStoreOwner?.GetValue(o) ?? AvValueStoreParent?.GetValue(o);
                }
                catch { }
            }

            if (HasWpf)
            {
                try
                {
                    if (WpfDependencyObject != null && WpfDependencyObject.IsInstanceOfType(o))
                    {
                        if (WpfFrameworkElement != null && WpfFrameworkElement.IsInstanceOfType(o))
                        {
                            object p = WpfFeParent?.GetValue(o);
                            if (p != null) return p;
                            p = WpfVisualParent?.GetValue(o);
                            if (p != null) return p;
                            p = WpfFeTemplatedParent?.GetValue(o);
                            if (p != null) return p;
                        }
                        else if (WpfVisual != null && WpfVisual.IsInstanceOfType(o))
                        {
                            object p = WpfVisualParent?.GetValue(o);
                            if (p != null) return p;
                        }
                        else if (WpfFrameworkContentElement != null && WpfFrameworkContentElement.IsInstanceOfType(o))
                        {
                            object p = WpfFceParent?.GetValue(o);
                            if (p != null) return p;
                        }
                        else if (WpfContentElement != null && WpfContentElement.IsInstanceOfType(o))
                        {
                            object p = WpfCeParent?.GetValue(o);
                            if (p != null) return p;
                        }
                        object ctx = WpfDoContextStorage?.GetValue(o);
                        if (ctx != null && WpfDependencyObject.IsInstanceOfType(ctx))
                            return ctx;
                        return null;
                    }
                    if (WpfBindingExpressionBase != null && WpfBindingExpressionBase.IsInstanceOfType(o))
                    {
                        object te = WpfBindingTargetElement?.GetValue(o);
                        return te is WeakReference wr ? wr.Target : te;
                    }
                    if (WpfClrBindingWorker != null && WpfClrBindingWorker.IsInstanceOfType(o))
                        return WpfClrWorkerBindingExpr?.GetValue(o);
                    if (WpfPropertyPathWorker != null && WpfPropertyPathWorker.IsInstanceOfType(o))
                        return WpfPathWorkerParent?.GetValue(o);
                }
                catch { }
            }

            if (HasWinForms)
            {
                try
                {
                    if (WfControl != null && WfControl.IsInstanceOfType(o))
                        return WfControlParent?.GetValue(o);
                    if (WfToolStripItem != null && WfToolStripItem.IsInstanceOfType(o))
                        return WfToolStripItemOwner?.GetValue(o);
                    if (WfBinding != null && WfBinding.IsInstanceOfType(o))
                        return WfBindingControl?.GetValue(o);
                    if (WfBindToObject != null && WfBindToObject.IsInstanceOfType(o))
                        return WfBindToObjectOwner?.GetValue(o);
                }
                catch { }
            }

            if (helperOwnerField != null)
            {
                try { return helperOwnerField.GetValue(o); } catch { }
            }

            return null;
        }

        public bool IsDeadOwnedUiObject(
            object o,
            FastTypeAccessor accessor,
            HashSet<object> liveWindows,
            Dictionary<object, bool> memo,
            HashSet<object> discoveredClosedWindows)
        {
            if (o == null) return false;
            TypePlan plan = accessor.GetPlan(o.GetType());
            if (!plan.IsUiCandidate)
                return false;

            if (memo.TryGetValue(o, out bool cached))
                return cached;

            if (liveWindows.Contains(o))
            {
                memo[o] = false;
                return false;
            }

            if (plan.IsWindowType)
            {
                bool closed = IsClosedWindow(o, liveWindows);
                memo[o] = closed;
                if (closed) discoveredClosedWindows?.Add(o);
                return closed;
            }

            if (HasWinForms)
            {
                if (WfControl != null && WfControl.IsInstanceOfType(o))
                {
                    if (IsWinFormsControlDisposed(o))
                    {
                        object p = GetDirectUiParent(o, null);
                        for (int depth = 0; depth < 64 && p != null; depth++)
                        {
                            if (IsClosedWindow(p, liveWindows)) { discoveredClosedWindows?.Add(p); break; }
                            p = GetDirectUiParent(p, null);
                        }
                        memo[o] = true;
                        return true;
                    }
                }
                else if (WfToolStripItem != null && WfToolStripItem.IsInstanceOfType(o))
                {
                    if (IsWinFormsToolStripItemDisposed(o))
                    {
                        memo[o] = true;
                        return true;
                    }
                }
            }

            List<object> path = null;
            object cur = o;
            TypePlan curPlan = plan;
            bool dead = false;
            for (int i = 0; i < 256 && cur != null; i++)
            {
                if (memo.TryGetValue(cur, out bool m))
                {
                    dead = m;
                    break;
                }
                if (liveWindows.Contains(cur))
                {
                    dead = false;
                    break;
                }
                if (curPlan.IsWindowType)
                {
                    dead = IsClosedWindow(cur, liveWindows);
                    if (dead) discoveredClosedWindows?.Add(cur);
                    break;
                }
                if (HasWinForms)
                {
                    if (WfControl != null && WfControl.IsInstanceOfType(cur) && IsWinFormsControlDisposed(cur))
                    {
                        dead = true;
                        break;
                    }
                    if (WfToolStripItem != null && WfToolStripItem.IsInstanceOfType(cur) && IsWinFormsToolStripItemDisposed(cur))
                    {
                        dead = true;
                        break;
                    }
                }
                if (path == null) path = new List<object>(8);
                path.Add(cur);
                object next = GetDirectUiParent(cur, curPlan.HelperOwnerField);
                if (next == null || ReferenceEquals(next, cur)) break;
                cur = next;
                curPlan = accessor.GetPlan(cur.GetType());
                if (!curPlan.IsUiCandidate) break;
            }

            if (path != null)
            {
                for (int i = 0; i < path.Count; i++)
                    memo[path[i]] = dead;
            }
            else
            {
                memo[o] = dead;
            }
            return dead;
        }

        public bool IsLiveOwnedUiObject(
            object o,
            FastTypeAccessor accessor,
            HashSet<object> liveWindows,
            Dictionary<object, bool> liveMemo)
        {
            if (o == null) return false;
            if (liveWindows.Contains(o)) return true;
            TypePlan plan = accessor.GetPlan(o.GetType());
            if (!plan.IsUiCandidate)
                return false;

            if (liveMemo.TryGetValue(o, out bool cached))
                return cached;

            if (plan.IsWindowType)
            {
                bool live = !IsClosedWindow(o, liveWindows);
                liveMemo[o] = live;
                return live;
            }

            List<object> path = null;
            object cur = o;
            TypePlan curPlan = plan;
            bool isLive = false;
            for (int i = 0; i < 256 && cur != null; i++)
            {
                if (liveMemo.TryGetValue(cur, out bool m))
                {
                    isLive = m;
                    break;
                }
                if (liveWindows.Contains(cur))
                {
                    isLive = true;
                    break;
                }
                if (curPlan.IsWindowType)
                {
                    isLive = !IsClosedWindow(cur, liveWindows);
                    break;
                }
                if (HasWinForms)
                {
                    if (WfControl != null && WfControl.IsInstanceOfType(cur) && IsWinFormsControlDisposed(cur))
                    {
                        isLive = false;
                        break;
                    }
                    if (WfToolStripItem != null && WfToolStripItem.IsInstanceOfType(cur) && IsWinFormsToolStripItemDisposed(cur))
                    {
                        isLive = false;
                        break;
                    }
                }
                if (path == null) path = new List<object>(8);
                path.Add(cur);
                object next = GetDirectUiParent(cur, curPlan.HelperOwnerField);
                if (next == null || ReferenceEquals(next, cur)) break;
                cur = next;
                curPlan = accessor.GetPlan(cur.GetType());
                if (!curPlan.IsUiCandidate) break;
            }

            if (path != null)
            {
                for (int i = 0; i < path.Count; i++)
                    liveMemo[path[i]] = isLive;
            }
            else
            {
                liveMemo[o] = isLive;
            }
            return isLive;
        }

        public bool IsTimerType(Type t)
        {
            if (t == null) return false;
            if (HasAvalonia && AvDispatcherTimer != null && AvDispatcherTimer.IsAssignableFrom(t)) return true;
            if (HasWpf && WpfDispatcherTimer != null && WpfDispatcherTimer.IsAssignableFrom(t)) return true;
            if (HasWinForms && WfTimer != null && WfTimer.IsAssignableFrom(t)) return true;
            if (SystemTimersTimerType != null && SystemTimersTimerType.IsAssignableFrom(t)) return true;
            if (typeof(System.Threading.Timer).IsAssignableFrom(t)) return true;
            if (ThreadingTimerQueueTimerType != null && ThreadingTimerQueueTimerType.IsAssignableFrom(t)) return true;
            return false;
        }

        public FieldInfo GetTimerEventField(object timer)
        {
            if (timer == null) return null;
            if (HasAvalonia && AvDispatcherTimer != null && AvDispatcherTimer.IsInstanceOfType(timer)) return AvTimerTick;
            if (HasWpf && WpfDispatcherTimer != null && WpfDispatcherTimer.IsInstanceOfType(timer)) return WpfTimerTick;
            if (HasWinForms && WfTimer != null && WfTimer.IsInstanceOfType(timer)) return WfTimerOnTimer;
            if (SystemTimersTimerType != null && SystemTimersTimerType.IsInstanceOfType(timer)) return SystemTimersElapsed;
            return null;
        }

        public bool TryStopOrDisposeTimer(object timer)
        {
            if (timer == null) return false;
            try
            {
                if (HasAvalonia && AvDispatcherTimer != null && AvDispatcherTimer.IsInstanceOfType(timer))
                {
                    AvTimerStop?.Invoke(timer, null);
                    return true;
                }
                if (HasWpf && WpfDispatcherTimer != null && WpfDispatcherTimer.IsInstanceOfType(timer))
                {
                    WpfTimerStop?.Invoke(timer, null);
                    return true;
                }
                if (HasWinForms && WfTimer != null && WfTimer.IsInstanceOfType(timer))
                {
                    WfTimerStop?.Invoke(timer, null);
                    WfTimerDispose?.Invoke(timer, null);
                    return true;
                }
                if (SystemTimersTimerType != null && SystemTimersTimerType.IsInstanceOfType(timer))
                {
                    SystemTimersStop?.Invoke(timer, null);
                    SystemTimersDispose?.Invoke(timer, null);
                    return true;
                }
                if (timer is System.Threading.Timer t)
                {
                    t.Change(Timeout.Infinite, Timeout.Infinite);
                    t.Dispose();
                    return true;
                }
                if (ThreadingTimerQueueTimerType != null && ThreadingTimerQueueTimerType.IsInstanceOfType(timer))
                {
                    if (timer is IDisposable disp)
                    {
                        disp.Dispose();
                        return true;
                    }
                    MethodInfo close = ThreadingTimerQueueTimerType.GetMethod("Close", BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance, null, Type.EmptyTypes, null);
                    if (close != null) { close.Invoke(timer, null); return true; }
                    MethodInfo change = ThreadingTimerQueueTimerType.GetMethod("Change", BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance, null, new[] { typeof(uint), typeof(uint) }, null);
                    if (change != null) { change.Invoke(timer, new object[] { uint.MaxValue, uint.MaxValue }); return true; }
                }
            }
            catch { }
            return false;
        }

        public void CollectActiveWinFormsTimers(List<object> timersOut)
        {
            if (!HasWinForms || WfNativeWindow == null || WfTimer == null) return;
            try
            {
                FieldInfo handlesDictF = FindField(WfNativeWindow, "s_windowHandles");
                if (handlesDictF?.GetValue(null) is IDictionary dict)
                {
                    foreach (DictionaryEntry de in dict)
                    {
                        object nw = UnwrapWeak(de.Value);
                        ExtractTimerFromNativeWindow(nw, timersOut);
                    }
                }

                FieldInfo bucketsF = FindField(WfNativeWindow, "hashBuckets");
                if (bucketsF?.GetValue(null) is Array buckets)
                {
                    for (int i = 0; i < buckets.Length; i++)
                    {
                        object bucket = null;
                        try { bucket = buckets.GetValue(i); } catch { continue; }
                        if (bucket == null) continue;
                        FieldInfo hf = bucket.GetType().GetField("window", BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
                        if (hf == null) continue;
                        object hVal = null;
                        try { hVal = hf.GetValue(bucket); } catch { continue; }
                        if (hVal is System.Runtime.InteropServices.GCHandle gch && gch.IsAllocated)
                        {
                            object nw = null;
                            try { nw = gch.Target; } catch { }
                            ExtractTimerFromNativeWindow(nw, timersOut);
                        }
                    }
                }
            }
            catch { }
        }

        private void ExtractTimerFromNativeWindow(object nw, List<object> timersOut)
        {
            if (nw == null) return;
            if (nw.GetType().Name.IndexOf("TimerNativeWindow", StringComparison.Ordinal) < 0) return;
            FieldInfo ownerF = FindField(nw.GetType(), "_owner", "owner");
            object owner = null;
            try { owner = ownerF?.GetValue(nw); } catch { }
            if (owner != null && WfTimer.IsInstanceOfType(owner))
                timersOut.Add(owner);
        }

        public void CollectActiveThreadingTimers(List<object> timersOut)
        {
            if (ThreadingTimerQueueTimerType == null) return;
            try
            {
                Type tqType = ThreadingTimerQueueTimerType.Assembly.GetType("System.Threading.TimerQueue", false);
                if (tqType == null) return;

                var queues = new List<object>(8);
                FieldInfo instArrF = FindField(tqType, "<Instances>k__BackingField", "Instances");
                if (instArrF?.GetValue(null) is Array arr)
                {
                    for (int i = 0; i < arr.Length; i++)
                    {
                        object q = arr.GetValue(i);
                        if (q != null) queues.Add(q);
                    }
                }
                FieldInfo singleF = FindField(tqType, "s_queue", "Instance");
                if (singleF?.GetValue(null) is object sq)
                    queues.Add(sq);

                FieldInfo shortF = FindField(tqType, "_shortTimers", "m_timers");
                FieldInfo longF = FindField(tqType, "_longTimers");
                FieldInfo nextF = FindField(ThreadingTimerQueueTimerType, "_next", "m_next");
                if (nextF == null) return;

                for (int qi = 0; qi < queues.Count; qi++)
                {
                    object q = queues[qi];
                    WalkTimerList(shortF?.GetValue(q), nextF, timersOut);
                    if (longF != null) WalkTimerList(longF.GetValue(q), nextF, timersOut);
                }
            }
            catch { }
        }

        private static void WalkTimerList(object head, FieldInfo nextF, List<object> timersOut)
        {
            object cur = head;
            int guard = 0;
            while (cur != null && guard++ < 50_000)
            {
                timersOut.Add(cur);
                try { cur = nextF.GetValue(cur); } catch { break; }
            }
        }

        private static object UnwrapWeak(object v)
        {
            if (v == null) return null;
            if (v is System.Runtime.InteropServices.GCHandle gch)
            {
                if (!gch.IsAllocated) return null;
                try { return gch.Target; } catch { return null; }
            }
            if (v is WeakReference wr) return wr.Target;
            Type t = v.GetType();
            if (t.IsGenericType && t.GetGenericTypeDefinition() == typeof(WeakReference<>))
            {
                MethodInfo tryGet = t.GetMethod("TryGetTarget", BindingFlags.Public | BindingFlags.Instance);
                if (tryGet != null)
                {
                    object[] args = new object[1];
                    try
                    {
                        if (tryGet.Invoke(v, args) is bool ok && ok)
                            return args[0];
                    }
                    catch { }
                }
            }
            return v;
        }

        public bool IsFrameworkNamespace(Type t)
        {
            if (t == null) return false;
            string ns = t.Namespace ?? "";
            return ns == "Avalonia" || ns.StartsWith("Avalonia.", StringComparison.Ordinal)
                || ns == "System.Windows" || ns.StartsWith("System.Windows.", StringComparison.Ordinal)
                || ns == "MS.Internal" || ns.StartsWith("MS.Internal.", StringComparison.Ordinal)
                || ns == "System.ComponentModel" || ns.StartsWith("System.ComponentModel.", StringComparison.Ordinal)
                || ns == "Microsoft.Win32" || ns.StartsWith("Microsoft.Win32.", StringComparison.Ordinal);
        }

        public bool IsObserverOrSubscriberType(Type t)
        {
            if (t == null) return false;
            string ns = t.Namespace ?? "";
            if (ns.StartsWith("Avalonia.Data", StringComparison.Ordinal)
                || ns.StartsWith("Avalonia.Reactive", StringComparison.Ordinal)
                || ns.StartsWith("Avalonia.PropertyStore", StringComparison.Ordinal)
                || ns.StartsWith("System.Reactive", StringComparison.Ordinal)
                || ns.StartsWith("MS.Internal.Data", StringComparison.Ordinal)
                || ns.StartsWith("System.Windows.Data", StringComparison.Ordinal))
                return true;

            try
            {
                Type[] ifaces = t.GetInterfaces();
                for (int i = 0; i < ifaces.Length; i++)
                {
                    Type ifc = ifaces[i];
                    if (ifc.IsGenericType && ifc.GetGenericTypeDefinition() == typeof(IObserver<>))
                        return true;
                }
            }
            catch { }
            return false;
        }

        public bool IsCompilerClosure(Type t)
        {
            if (t == null) return false;
            string n = t.Name;
            if (n.IndexOf("DisplayClass", StringComparison.Ordinal) >= 0) return true;
            if (n.Length > 2 && n[0] == '<' && (n.IndexOf(">d__", StringComparison.Ordinal) > 0 || n.IndexOf(">c", StringComparison.Ordinal) > 0))
                return true;
            return false;
        }

        public object GetSystemEventsLock()
        {
            try { return SystemEventsLockObject?.GetValue(null); } catch { return null; }
        }
    }
}
