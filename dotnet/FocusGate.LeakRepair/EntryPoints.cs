using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Threading;
using FocusGate.LeakRepair;

internal static class StartupHook
{
    public static void Initialize()
    {
        RepairController.StartOrTrigger();
    }
}

namespace FocusGate.LeakRepair
{
    public static class Bootstrap
    {
        public static int Initialize(string arg)
        {
            RepairController.StartOrTrigger();
            return 0;
        }
    }

    internal static class RepairController
    {
        private static int _started;
        private static readonly AutoResetEvent _standaloneTrigger = new AutoResetEvent(false);

        public static void StartOrTrigger()
        {
            try
            {
                if (Interlocked.CompareExchange(ref _started, 1, 0) == 0)
                {
                    Thread worker = new Thread(WorkerLoop)
                    {
                        IsBackground = true,
                        Priority = ThreadPriority.BelowNormal,
                        Name = "FocusGate.LeakRepair",
                    };
                    worker.Start();
                }
                else
                {
                    _standaloneTrigger.Set();
                }
            }
            catch { }
        }

        private static void WorkerLoop()
        {
            int pid = Process.GetCurrentProcess().Id;
            SharedControlChannel channel = null;

            try
            {
                channel = SharedControlChannel.TryOpen(pid);
                if (channel == null)
                {
                    RunSinglePass(null, 1);
                    while (true)
                    {
                        if (_standaloneTrigger.WaitOne(5000))
                            RunSinglePass(null, 1);
                        else
                        {
                            channel = SharedControlChannel.TryOpen(pid);
                            if (channel != null) break;
                        }
                    }
                }

                long lastHandledSeq = channel.ReadCompletedSeq();
                while (true)
                {
                    channel.RefreshDaemonHandle();
                    long reqSeq = channel.ReadRequestSeq();
                    if (reqSeq > lastHandledSeq)
                    {
                        if (!channel.ShouldAbort())
                        {
                            RunSinglePass(channel, reqSeq);
                        }
                        else
                        {
                            channel.RecordResult(reqSeq, 0, 0, 0, 0, 0, 0, 0, 0, 0, true);
                        }
                        lastHandledSeq = reqSeq;
                    }
                    else
                    {
                        channel.WaitForWake(1000);
                    }
                }
            }
            catch { }
            finally
            {
                try { channel?.Dispose(); } catch { }
            }
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        private static RepairReport ExecutePassNoInline(SharedControlChannel channel)
        {
            FrameworkEnvironment env = FrameworkEnvironment.Detect();
            channel?.WriteFrameworkFlags(env.Flags);

            if (!env.HasAvalonia && !env.HasWpf && !env.HasWinForms)
            {
                long mem = GC.GetTotalMemory(false);
                return new RepairReport
                {
                    FrameworkFlags = 0,
                    HeapBeforeBytes = mem,
                    HeapAfterBytes = mem,
                };
            }

            var engine = new GraphRepairEngine(
                env,
                shouldAbort: () => channel != null && channel.ShouldAbort(),
                setStatus: st => channel?.WriteStatus(st));

            return engine.RunPass();
        }

        private static void RunSinglePass(SharedControlChannel channel, long seq)
        {
            try
            {
                Stopwatch totalSw = Stopwatch.StartNew();
                RepairReport rep = ExecutePassNoInline(channel);

                if (!rep.Aborted && (rep.EdgesCut > 0 || rep.AccessibilityReleased))
                {
                    channel?.WriteStatus(RepairStatus.Collecting);
                    GraphRepairEngine.RunStallFreeGc(() => channel != null && channel.ShouldAbort());
                    if (channel != null && channel.ShouldAbort())
                        rep.Aborted = true;
                }

                rep.HeapAfterBytes = GC.GetTotalMemory(false);
                rep.ElapsedMs = totalSw.ElapsedMilliseconds;

                channel?.RecordResult(
                    seq,
                    rep.FrameworkFlags,
                    rep.ClosedWindowsFound,
                    rep.WalkedObjects,
                    rep.EdgesCut,
                    rep.EdgesSkipped,
                    rep.HeapBeforeBytes,
                    rep.HeapAfterBytes,
                    rep.ElapsedMs,
                    rep.MaxUiSliceMs,
                    rep.Aborted);
            }
            catch
            {
                channel?.WriteStatus(RepairStatus.Error);
                channel?.RecordResult(seq, 0, 0, 0, 0, 0, 0, 0, 0, 0, true);
            }
        }
    }
}
