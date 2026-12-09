using System;
using System.Runtime.InteropServices;
using System.Threading;

namespace FocusGate.LeakRepair
{
    internal static class RepairStatus
    {
        public const uint Idle = 0;
        public const uint Walking = 1;
        public const uint Cutting = 2;
        public const uint Collecting = 3;
        public const uint Aborted = 4;
        public const uint Error = 5;
    }

    internal static class FrameworkFlags
    {
        public const uint Avalonia = 1 << 0;
        public const uint Wpf = 1 << 1;
        public const uint WinForms = 1 << 2;
    }

    [StructLayout(LayoutKind.Explicit, Size = 128)]
    internal struct SharedDotNetRepairControl
    {
        [FieldOffset(0)] public uint Magic;
        [FieldOffset(4)] public uint Version;
        [FieldOffset(8)] public long RequestSeq;
        [FieldOffset(16)] public long CompletedSeq;
        [FieldOffset(24)] public int Status;
        [FieldOffset(28)] public int AbortRequested;
        [FieldOffset(32)] public long DaemonHeartbeatMs;
        [FieldOffset(40)] public uint FrameworkFlags;
        [FieldOffset(44)] public uint LastClosedWindows;
        [FieldOffset(48)] public long LastWalkedObjects;
        [FieldOffset(56)] public long LastEdgesCut;
        [FieldOffset(64)] public long LastEdgesSkipped;
        [FieldOffset(72)] public long LastHeapBeforeBytes;
        [FieldOffset(80)] public long LastHeapAfterBytes;
        [FieldOffset(88)] public long LastElapsedMs;
        [FieldOffset(96)] public long LastMaxUiSliceMs;
        [FieldOffset(104)] public long TotalRepairs;
        [FieldOffset(112)] public long TotalEdgesCut;
        [FieldOffset(120)] public uint DaemonPid;
        [FieldOffset(124)] public uint Pad;
    }

    internal sealed unsafe class SharedControlChannel : IDisposable
    {
        public const uint ExpectedMagic = 0x4647444Eu;
        public const uint ExpectedVersion = 1u;
        /// Module revision; equal to DOTNET_REPAIR_REV in focusgate-shared and the suffix of the
        /// net8 assembly name. Part of the channel names so an older loaded module never answers.
        public const int Rev = 2;
        private const uint FILE_MAP_ALL_ACCESS = 0x000F001Fu;
        private const uint SYNCHRONIZE = 0x00100000u;
        private const uint WAIT_OBJECT_0 = 0x00000000u;
        private const long HeartbeatStaleMs = 15_000;

        private IntPtr _mapping;
        private SharedDotNetRepairControl* _view;
        private IntPtr _wakeEvent;
        private uint _watchedDaemonPid;
        private IntPtr _daemonProcess;

        public bool IsConnected => _view != null;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenFileMappingW(uint dwDesiredAccess, bool bInheritHandle, string lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr MapViewOfFile(IntPtr hFileMappingObject, uint dwDesiredAccess, uint dwFileOffsetHigh, uint dwFileOffsetLow, UIntPtr dwNumberOfBytesToMap);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool UnmapViewOfFile(IntPtr lpBaseAddress);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenEventW(uint dwDesiredAccess, bool bInheritHandle, string lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        public static SharedControlChannel TryOpen(int pid)
        {
            string mapName = "Local\\FocusGate_DotNetRepair_r" + Rev + "_" + pid;
            IntPtr mapping = OpenFileMappingW(FILE_MAP_ALL_ACCESS, false, mapName);
            if (mapping == IntPtr.Zero)
                return null;

            IntPtr viewPtr = MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS, 0, 0, (UIntPtr)128);
            if (viewPtr == IntPtr.Zero)
            {
                CloseHandle(mapping);
                return null;
            }

            SharedDotNetRepairControl* ctrl = (SharedDotNetRepairControl*)viewPtr.ToPointer();
            if (ctrl->Magic != ExpectedMagic || ctrl->Version != ExpectedVersion)
            {
                UnmapViewOfFile(viewPtr);
                CloseHandle(mapping);
                return null;
            }

            string evtName = "Local\\FocusGate_DotNetRepair_Wake_r" + Rev + "_" + pid;
            IntPtr evt = OpenEventW(SYNCHRONIZE, false, evtName);

            var ch = new SharedControlChannel
            {
                _mapping = mapping,
                _view = ctrl,
                _wakeEvent = evt,
            };
            ch.RefreshDaemonHandle();
            return ch;
        }

        public void RefreshDaemonHandle()
        {
            if (_view == null)
                return;
            uint dpid = Volatile.Read(ref _view->DaemonPid);
            if (dpid == _watchedDaemonPid && _daemonProcess != IntPtr.Zero)
                return;

            if (_daemonProcess != IntPtr.Zero)
            {
                CloseHandle(_daemonProcess);
                _daemonProcess = IntPtr.Zero;
            }
            _watchedDaemonPid = dpid;
            if (dpid != 0)
            {
                _daemonProcess = OpenProcess(SYNCHRONIZE, false, dpid);
            }
        }

        public long ReadRequestSeq() => _view != null ? Volatile.Read(ref _view->RequestSeq) : 0;

        public long ReadCompletedSeq() => _view != null ? Volatile.Read(ref _view->CompletedSeq) : 0;

        public void WriteStatus(uint status)
        {
            if (_view != null)
                Volatile.Write(ref _view->Status, (int)status);
        }

        public void WriteFrameworkFlags(uint flags)
        {
            if (_view != null)
                Volatile.Write(ref _view->FrameworkFlags, flags);
        }

        public bool ShouldAbort()
        {
            if (_view == null)
                return false;
            if (Volatile.Read(ref _view->AbortRequested) != 0)
                return true;
            if (_daemonProcess != IntPtr.Zero && WaitForSingleObject(_daemonProcess, 0) == WAIT_OBJECT_0)
                return true;
            long hb = Volatile.Read(ref _view->DaemonHeartbeatMs);
            if (hb > 0)
            {
                long now = NowUnixMs();
                if (now > hb && (now - hb) > HeartbeatStaleMs)
                    return true;
            }
            return false;
        }

        public void WaitForWake(int timeoutMs)
        {
            if (_wakeEvent != IntPtr.Zero)
                WaitForSingleObject(_wakeEvent, (uint)timeoutMs);
            else
                Thread.Sleep(Math.Min(timeoutMs, 250));
        }

        public void RecordResult(long seq, uint frameworkFlags, uint closedWindows, long walkedObjects, long edgesCut, long edgesSkipped, long heapBefore, long heapAfter, long elapsedMs, long maxUiSliceMs, bool aborted)
        {
            if (_view == null)
                return;
            Volatile.Write(ref _view->FrameworkFlags, frameworkFlags);
            Volatile.Write(ref _view->LastClosedWindows, closedWindows);
            Volatile.Write(ref _view->LastWalkedObjects, walkedObjects);
            Volatile.Write(ref _view->LastEdgesCut, edgesCut);
            Volatile.Write(ref _view->LastEdgesSkipped, edgesSkipped);
            Volatile.Write(ref _view->LastHeapBeforeBytes, heapBefore);
            Volatile.Write(ref _view->LastHeapAfterBytes, heapAfter);
            Volatile.Write(ref _view->LastElapsedMs, elapsedMs);
            Volatile.Write(ref _view->LastMaxUiSliceMs, maxUiSliceMs);
            if (!aborted)
            {
                Interlocked.Increment(ref _view->TotalRepairs);
                if (edgesCut > 0)
                    Interlocked.Add(ref _view->TotalEdgesCut, edgesCut);
            }
            Volatile.Write(ref _view->Status, (int)(aborted ? RepairStatus.Aborted : RepairStatus.Idle));
            Volatile.Write(ref _view->CompletedSeq, seq);
        }

        public static long NowUnixMs()
        {
            return (DateTime.UtcNow.Ticks - 621355968000000000L) / 10000L;
        }

        public void Dispose()
        {
            if (_daemonProcess != IntPtr.Zero)
            {
                CloseHandle(_daemonProcess);
                _daemonProcess = IntPtr.Zero;
            }
            if (_wakeEvent != IntPtr.Zero)
            {
                CloseHandle(_wakeEvent);
                _wakeEvent = IntPtr.Zero;
            }
            if (_view != null)
            {
                UnmapViewOfFile((IntPtr)_view);
                _view = null;
            }
            if (_mapping != IntPtr.Zero)
            {
                CloseHandle(_mapping);
                _mapping = IntPtr.Zero;
            }
        }
    }
}
