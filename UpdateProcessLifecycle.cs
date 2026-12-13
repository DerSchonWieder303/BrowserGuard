using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace BrowserGuardFirewall
{
    public sealed class UpdateProcessLifecycleException : Exception
    {
        public UpdateProcessLifecycleException(string message) : base(message) { }
        public UpdateProcessLifecycleException(string message, Exception inner) : base(message, inner) { }
    }

    public sealed class UpdateProcessIdentity
    {
        public int ProcessId { get; set; }
        public string ImagePath { get; set; }
        public long CreationFileTime { get; set; }
        public int SessionId { get; set; }
    }

    public interface IUpdateProcessLease : IDisposable
    {
        UpdateProcessIdentity Identity { get; }
        bool HasExited { get; }
        void RequestShutdown();
        void Kill();
    }

    public interface IUpdateProcessRuntime
    {
        int CurrentProcessId { get; }
        int CurrentSessionId { get; }
        long NowMilliseconds { get; }
        UpdateProcessIdentity[] Snapshot();
        IUpdateProcessLease Open(UpdateProcessIdentity expected);
        void Delay(int milliseconds);
    }

    // This coordinator performs no filesystem, registry, service or firewall
    // mutations. The installer may replace files only after this method succeeds.
    public sealed class UpdateProcessLifecycle
    {
        public const string ShutdownMessageName = "BrowserGuard.UpdateShutdown.v1";
        private readonly IUpdateProcessRuntime runtime;
        private readonly HashSet<string> ownedPaths;
        private readonly string guiPath;
        private readonly int graceMilliseconds, timeoutMilliseconds, scanMilliseconds;

        public UpdateProcessLifecycle(string targetDir)
            : this(targetDir, new WindowsUpdateProcessRuntime(), 4000, 15000, 200) { }

        public UpdateProcessLifecycle(string targetDir, IUpdateProcessRuntime runtime)
            : this(targetDir, runtime, 4000, 15000, 200) { }

        public UpdateProcessLifecycle(string targetDir, IUpdateProcessRuntime runtime, int graceMilliseconds, int timeoutMilliseconds, int scanMilliseconds)
        {
            if (runtime == null) throw new ArgumentNullException("runtime");
            if (String.IsNullOrWhiteSpace(targetDir) || !Path.IsPathRooted(targetDir)) throw new ArgumentException("Der Installationsordner muss ein vollständiger lokaler Pfad sein.");
            string directory = Path.GetFullPath(targetDir).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (directory.Length == 0 || String.Equals(directory, (Path.GetPathRoot(directory) ?? "").TrimEnd(Path.DirectorySeparatorChar), StringComparison.OrdinalIgnoreCase) || directory.StartsWith("\\\\", StringComparison.Ordinal)) throw new ArgumentException("Ungültiger Installationsordner.");
            if (graceMilliseconds < 0 || timeoutMilliseconds <= graceMilliseconds || scanMilliseconds < 1 || scanMilliseconds >= timeoutMilliseconds) throw new ArgumentOutOfRangeException("timeoutMilliseconds");
            this.runtime = runtime;
            this.graceMilliseconds = graceMilliseconds;
            this.timeoutMilliseconds = timeoutMilliseconds;
            this.scanMilliseconds = scanMilliseconds;
            guiPath = Path.Combine(directory, "BrowserGuard.exe");
            ownedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                guiPath,
                Path.Combine(directory, "BrowserGuardBridge.exe"),
                Path.Combine(directory, "BrowserGuardUpdate.exe")
            };
        }

        public bool StopClients(IEnumerable<int> excludedPids = null, Action<string> progressAction = null)
        {
            HashSet<int> excluded = new HashSet<int>(excludedPids ?? Enumerable.Empty<int>());
            excluded.Add(runtime.CurrentProcessId);
            Dictionary<string, TrackedProcess> tracked = new Dictionary<string, TrackedProcess>(StringComparer.Ordinal);
            long started = runtime.NowMilliseconds;
            long deadline = started + timeoutMilliseconds;
            long graceDeadline = started + graceMilliseconds;
            bool guiWasRunning = false;
            int quietScans = 0;
            Report(progressAction, "Browser-Guard-Anwendungen werden für das Update geschlossen …");
            try
            {
                while (true)
                {
                    if (runtime.NowMilliseconds >= deadline) throw new UpdateProcessLifecycleException("Browser-Guard-Anwendungen konnten nicht rechtzeitig beendet werden. Die Installation wurde nicht zum Dateiaustausch freigegeben.");
                    UpdateProcessIdentity[] snapshot;
                    try { snapshot = runtime.Snapshot(); }
                    catch (Exception error) { throw new UpdateProcessLifecycleException("Die laufenden Browser-Guard-Anwendungen konnten nicht sicher geprüft werden.", error); }
                    if (snapshot == null) throw new UpdateProcessLifecycleException("Die Prozessprüfung hat kein verlässliches Ergebnis geliefert.");
                    bool observedOwnedProcess = false;
                    foreach (UpdateProcessIdentity item in snapshot)
                    {
                        if (item == null || excluded.Contains(item.ProcessId) || !IsOwned(item.ImagePath)) continue;
                        observedOwnedProcess = true;
                        if (item.ProcessId <= 0 || item.CreationFileTime <= 0) throw new UpdateProcessLifecycleException("Ein Browser-Guard-Prozess konnte nicht eindeutig geprüft werden.");
                        string key = Key(item);
                        if (tracked.ContainsKey(key)) continue;
                        UpdateProcessIdentity expected = Copy(item);
                        IUpdateProcessLease lease = null;
                        try
                        {
                            lease = runtime.Open(expected);
                            if (lease == null) continue; // Exited between snapshot and open.
                            if (!SameProcess(expected, lease.Identity) || !IsOwned(lease.Identity.ImagePath) || excluded.Contains(lease.Identity.ProcessId)) continue;
                            if (lease.HasExited) continue;
                            if (String.Equals(Path.GetFullPath(expected.ImagePath), guiPath, StringComparison.OrdinalIgnoreCase) && expected.SessionId == runtime.CurrentSessionId) guiWasRunning = true;
                            TrackedProcess process = new TrackedProcess
                            {
                                Expected = expected, Lease = lease,
                                // Late respawns receive at least one short opportunity
                                // to process shutdown, without restarting the 4s grace.
                                KillAfter = Math.Max(graceDeadline, runtime.NowMilliseconds + Math.Min(scanMilliseconds, 250))
                            };
                            tracked.Add(key, process); lease = null;
                            process.Lease.RequestShutdown();
                        }
                        catch (Exception error) { throw new UpdateProcessLifecycleException("Ein Browser-Guard-Prozess konnte nicht zum Schließen aufgefordert werden. Bitte Rechte und laufende Anwendungen prüfen.", error); }
                        finally { if (lease != null) lease.Dispose(); }
                    }
                    foreach (string key in tracked.Keys.ToArray())
                    {
                        TrackedProcess process = tracked[key];
                        try
                        {
                            if (process.Lease.HasExited) { process.Lease.Dispose(); tracked.Remove(key); continue; }
                            // Validate both stable identity and exact install path again
                            // before any forced action. A reused PID is never a target.
                            if (!SameProcess(process.Expected, process.Lease.Identity) || !IsOwned(process.Lease.Identity.ImagePath) || excluded.Contains(process.Lease.Identity.ProcessId))
                            {
                                process.Lease.Dispose(); tracked.Remove(key); continue;
                            }
                            if (!process.KillRequested && runtime.NowMilliseconds >= process.KillAfter)
                            {
                                Report(progressAction, "Wartende Browser-Guard-Anwendungen werden beendet …");
                                process.Lease.Kill();
                                process.KillRequested = true;
                            }
                        }
                        catch (Exception error) { throw new UpdateProcessLifecycleException("Eine Browser-Guard-Anwendung konnte nicht beendet oder ihr Ende nicht bestätigt werden. Es werden keine Installationsdateien zum Austausch freigegeben.", error); }
                    }
                    if (!observedOwnedProcess && tracked.Count == 0)
                    {
                        quietScans++;
                        if (quietScans >= 2)
                        {
                            Report(progressAction, "Die Browser-Guard-Anwendungen sind beendet.");
                            return guiWasRunning;
                        }
                    }
                    else quietScans = 0;
                    int remaining = (int)Math.Max(0, Math.Min(scanMilliseconds, deadline - runtime.NowMilliseconds));
                    if (remaining <= 0) throw new UpdateProcessLifecycleException("Browser Guard wurde während des Updates erneut gestartet. Bitte das Update erneut versuchen.");
                    runtime.Delay(remaining);
                }
            }
            finally { foreach (TrackedProcess process in tracked.Values) { try { process.Lease.Dispose(); } catch { } } }
        }

        private bool IsOwned(string path)
        {
            if (String.IsNullOrWhiteSpace(path) || !Path.IsPathRooted(path)) return false;
            try { return ownedPaths.Contains(Path.GetFullPath(path)); } catch { return false; }
        }
        private static bool SameProcess(UpdateProcessIdentity expected, UpdateProcessIdentity actual)
        {
            if (actual == null || expected.ProcessId != actual.ProcessId || expected.CreationFileTime != actual.CreationFileTime || expected.SessionId != actual.SessionId) return false;
            try { return String.Equals(Path.GetFullPath(expected.ImagePath), Path.GetFullPath(actual.ImagePath), StringComparison.OrdinalIgnoreCase); } catch { return false; }
        }
        private static UpdateProcessIdentity Copy(UpdateProcessIdentity value)
        {
            return new UpdateProcessIdentity { ProcessId = value.ProcessId, ImagePath = value.ImagePath, CreationFileTime = value.CreationFileTime, SessionId = value.SessionId };
        }
        private static string Key(UpdateProcessIdentity value)
        {
            return value.ProcessId.ToString(CultureInfo.InvariantCulture) + ":" + value.CreationFileTime.ToString(CultureInfo.InvariantCulture);
        }
        private static void Report(Action<string> progress, string message) { if (progress != null) { try { progress(message); } catch { } } }
        private sealed class TrackedProcess
        {
            public UpdateProcessIdentity Expected;
            public IUpdateProcessLease Lease;
            public long KillAfter;
            public bool KillRequested;
        }
    }

    public sealed class WindowsUpdateProcessRuntime : IUpdateProcessRuntime
    {
        private readonly Stopwatch clock = Stopwatch.StartNew();
        private readonly int processId, sessionId;
        private const uint QueryAndSynchronize = 0x00101000;
        private const uint QuerySynchronizeTerminate = QueryAndSynchronize | 0x0001;

        public WindowsUpdateProcessRuntime()
        {
            using (Process current = Process.GetCurrentProcess()) { processId = current.Id; sessionId = current.SessionId; }
        }
        public int CurrentProcessId { get { return processId; } }
        public int CurrentSessionId { get { return sessionId; } }
        public long NowMilliseconds { get { return clock.ElapsedMilliseconds; } }
        public void Delay(int milliseconds) { Thread.Sleep(milliseconds); }

        public UpdateProcessIdentity[] Snapshot()
        {
            List<UpdateProcessIdentity> result = new List<UpdateProcessIdentity>();
            foreach (string name in new[] { "BrowserGuard", "BrowserGuardBridge", "BrowserGuardUpdate" })
            {
                Process[] candidates = Process.GetProcessesByName(name);
                try
                {
                    foreach (Process candidate in candidates)
                    {
                        ProcessHandle handle = OpenHandle(candidate.Id, QueryAndSynchronize);
                        if (handle == null) continue;
                        using (handle)
                        {
                            if (Exited(handle)) continue;
                            try { result.Add(ReadIdentity(handle, candidate.Id)); }
                            catch (Win32Exception) { if (!Exited(handle)) throw; }
                        }
                    }
                }
                finally { foreach (Process candidate in candidates) candidate.Dispose(); }
            }
            return result.ToArray();
        }

        public IUpdateProcessLease Open(UpdateProcessIdentity expected)
        {
            ProcessHandle handle = OpenHandle(expected.ProcessId, QuerySynchronizeTerminate);
            if (handle == null) return null;
            try
            {
                if (Exited(handle)) { handle.Dispose(); return null; }
                UpdateProcessIdentity identity = ReadIdentity(handle, expected.ProcessId);
                return new WindowsProcessLease(handle, identity);
            }
            catch { handle.Dispose(); throw; }
        }

        private static ProcessHandle OpenHandle(int id, uint access)
        {
            IntPtr value = OpenProcess(access, false, (uint)id);
            if (value != IntPtr.Zero) return new ProcessHandle(value);
            int error = Marshal.GetLastWin32Error();
            if (error == 87 || error == 1168) return null; // No longer present.
            throw new Win32Exception(error, "Zugriff auf einen möglicherweise zu Browser Guard gehörenden Prozess ist nicht möglich.");
        }
        private static UpdateProcessIdentity ReadIdentity(ProcessHandle handle, int id)
        {
            StringBuilder image = new StringBuilder(32768); int length = image.Capacity;
            if (!QueryFullProcessImageName(handle, 0, image, ref length)) throw new Win32Exception(Marshal.GetLastWin32Error());
            NativeFileTime created, exited, kernel, user;
            if (!GetProcessTimes(handle, out created, out exited, out kernel, out user)) throw new Win32Exception(Marshal.GetLastWin32Error());
            uint session;
            if (!ProcessIdToSessionId((uint)id, out session)) throw new Win32Exception(Marshal.GetLastWin32Error());
            return new UpdateProcessIdentity { ProcessId = id, ImagePath = image.ToString(), CreationFileTime = ((long)created.High << 32) | created.Low, SessionId = (int)session };
        }
        private static bool Exited(ProcessHandle handle)
        {
            uint status = WaitForSingleObject(handle, 0);
            if (status == 0) return true;
            if (status == 258) return false;
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Der Prozessstatus konnte nicht sicher gelesen werden.");
        }

        private sealed class WindowsProcessLease : IUpdateProcessLease
        {
            private readonly ProcessHandle handle;
            private readonly UpdateProcessIdentity identity;
            public WindowsProcessLease(ProcessHandle handle, UpdateProcessIdentity identity) { this.handle = handle; this.identity = identity; }
            public UpdateProcessIdentity Identity { get { return new UpdateProcessIdentity { ProcessId = identity.ProcessId, ImagePath = identity.ImagePath, CreationFileTime = identity.CreationFileTime, SessionId = identity.SessionId }; } }
            public bool HasExited { get { return Exited(handle); } }
            public void RequestShutdown()
            {
                if (HasExited) return;
                uint message = RegisterWindowMessage(UpdateProcessLifecycle.ShutdownMessageName);
                if (message == 0) throw new Win32Exception(Marshal.GetLastWin32Error());
                EnumWindows(delegate(IntPtr window, IntPtr ignored)
                {
                    uint owner;
                    GetWindowThreadProcessId(window, out owner);
                    if (owner == (uint)identity.ProcessId) PostMessage(window, message, IntPtr.Zero, IntPtr.Zero);
                    return true;
                }, IntPtr.Zero);
                try
                {
                    if (!HasExited) using (Process process = Process.GetProcessById(identity.ProcessId)) process.CloseMainWindow();
                }
                catch (ArgumentException) { if (!HasExited) throw; }
                catch (InvalidOperationException) { if (!HasExited) throw; }
            }
            public void Kill()
            {
                if (HasExited) return;
                // This is the same held process handle whose creation time and
                // image were checked. No later PID lookup controls termination.
                if (!TerminateProcess(handle, 0))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (!HasExited) throw new Win32Exception(error, "Die Browser-Guard-Anwendung konnte nicht beendet werden.");
                }
            }
            public void Dispose() { handle.Dispose(); }
        }

        private sealed class ProcessHandle : SafeHandleZeroOrMinusOneIsInvalid
        {
            public ProcessHandle(IntPtr value) : base(true) { SetHandle(value); }
            protected override bool ReleaseHandle() { return CloseHandle(handle); }
        }
        [StructLayout(LayoutKind.Sequential)]
        private struct NativeFileTime { public uint Low, High; }
        private delegate bool EnumWindowsCallback(IntPtr window, IntPtr parameter);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(uint access, bool inherit, uint id);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool QueryFullProcessImageName(ProcessHandle handle, uint flags, StringBuilder path, ref int length);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetProcessTimes(ProcessHandle handle, out NativeFileTime creation, out NativeFileTime exit, out NativeFileTime kernel, out NativeFileTime user);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool ProcessIdToSessionId(uint processId, out uint sessionId);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern uint WaitForSingleObject(ProcessHandle handle, uint milliseconds);
        [DllImport("kernel32.dll", SetLastError = true)] private static extern bool TerminateProcess(ProcessHandle handle, uint exitCode);
        [DllImport("user32.dll", EntryPoint = "RegisterWindowMessageW", CharSet = CharSet.Unicode, SetLastError = true)] private static extern uint RegisterWindowMessage(string message);
        [DllImport("user32.dll", SetLastError = true)] private static extern bool EnumWindows(EnumWindowsCallback callback, IntPtr parameter);
        [DllImport("user32.dll", SetLastError = true)] private static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);
        [DllImport("user32.dll", EntryPoint = "PostMessageW", SetLastError = true)] private static extern bool PostMessage(IntPtr window, uint message, IntPtr first, IntPtr second);
    }
}
