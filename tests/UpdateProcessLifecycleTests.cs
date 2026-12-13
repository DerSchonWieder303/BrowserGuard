using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using BrowserGuardFirewall;

// Pure fake-runtime tests: no real process is signalled or terminated here.
internal static class UpdateProcessLifecycleTests
{
    private const string Target = @"C:\BrowserGuardLifecycleTests\install";
    private static int passed, failed;

    private sealed class FakeProcess
    {
        public UpdateProcessIdentity Identity;
        public bool Exited, ExitOnRequest, ExitOnKill = true, DenyOpen, DenyKill;
        public int Requests, Kills, Disposals;
        public long RequestedAt = -1, KilledAt = -1;
    }
    private sealed class FakeRuntime : IUpdateProcessRuntime
    {
        public readonly List<FakeProcess> Processes = new List<FakeProcess>();
        public int CurrentId = 999, CurrentSession = 7, Scans;
        public long Now;
        public Action<FakeRuntime> OnSnapshot, OnDelay;
        public Action<UpdateProcessIdentity> BeforeOpen;
        public int CurrentProcessId { get { return CurrentId; } }
        public int CurrentSessionId { get { return CurrentSession; } }
        public long NowMilliseconds { get { return Now; } }
        public UpdateProcessIdentity[] Snapshot()
        {
            Scans++; if (OnSnapshot != null) OnSnapshot(this);
            return Processes.Where(process => !process.Exited).Select(process => Copy(process.Identity)).ToArray();
        }
        public IUpdateProcessLease Open(UpdateProcessIdentity expected)
        {
            if (BeforeOpen != null) BeforeOpen(expected);
            FakeProcess process = Processes.LastOrDefault(candidate => !candidate.Exited && candidate.Identity.ProcessId == expected.ProcessId);
            if (process == null) return null;
            if (process.DenyOpen) throw new Win32Exception(5, "Access denied for test");
            return new FakeLease(this, process);
        }
        public void Delay(int milliseconds) { Now += milliseconds; if (OnDelay != null) OnDelay(this); }
        public FakeProcess Add(int id, string name, bool graceful, int session = 7, long creation = 1)
        {
            FakeProcess process = new FakeProcess { Identity = new UpdateProcessIdentity { ProcessId = id, ImagePath = Path.Combine(Target, name), CreationFileTime = creation, SessionId = session }, ExitOnRequest = graceful };
            Processes.Add(process); return process;
        }
        private sealed class FakeLease : IUpdateProcessLease
        {
            private readonly FakeRuntime runtime;
            private readonly FakeProcess process;
            public FakeLease(FakeRuntime runtime, FakeProcess process) { this.runtime = runtime; this.process = process; }
            public UpdateProcessIdentity Identity { get { return Copy(process.Identity); } }
            public bool HasExited { get { return process.Exited; } }
            public void RequestShutdown() { process.Requests++; process.RequestedAt = runtime.Now; if (process.ExitOnRequest) process.Exited = true; }
            public void Kill()
            {
                process.Kills++; process.KilledAt = runtime.Now;
                if (process.DenyKill) throw new Win32Exception(5, "Access denied for test");
                if (process.ExitOnKill) process.Exited = true;
            }
            public void Dispose() { process.Disposals++; }
        }
    }

    public static int Main()
    {
        Run("Only the three exact installation executables are closed", delegate
        {
            FakeRuntime runtime = new FakeRuntime();
            FakeProcess gui = runtime.Add(10, "BrowserGuard.exe", true);
            FakeProcess bridge = runtime.Add(11, "BrowserGuardBridge.exe", true);
            FakeProcess updater = runtime.Add(12, "BrowserGuardUpdate.exe", true);
            FakeProcess service = runtime.Add(13, "BrowserGuardService.exe", false);
            FakeProcess nested = runtime.Add(14, @"old\BrowserGuard.exe", false);
            FakeProcess sibling = runtime.Add(15, "BrowserGuard.exe", false); sibling.Identity.ImagePath = Target + "-other\\BrowserGuard.exe";
            FakeProcess browser = runtime.Add(16, "chrome.exe", false);
            FakeProcess foreignSameName = runtime.Add(17, "BrowserGuardBridge.exe", false); foreignSameName.Identity.ImagePath = @"C:\OtherApplication\BrowserGuardBridge.exe";
            Check(Coordinator(runtime).StopClients(), "current-session GUI is detected");
            foreach (FakeProcess process in new[] { gui, bridge, updater }) Check(process.Requests == 1 && process.Exited && process.Kills == 0, "own process closes gracefully");
            foreach (FakeProcess process in new[] { service, nested, sibling, browser, foreignSameName }) Check(process.Requests == 0 && process.Kills == 0 && !process.Exited, "unrelated executable is untouched");
        });
        Run("The current PID and explicitly excluded PIDs are always preserved", delegate
        {
            FakeRuntime runtime = new FakeRuntime(); runtime.CurrentId = 20;
            FakeProcess current = runtime.Add(20, "BrowserGuardUpdate.exe", false);
            FakeProcess excluded = runtime.Add(21, "BrowserGuard.exe", false);
            FakeProcess bridge = runtime.Add(22, "BrowserGuardBridge.exe", true);
            Check(!Coordinator(runtime).StopClients(new[] { 21 }), "an excluded GUI does not request another restart");
            Check(current.Requests == 0 && current.Kills == 0 && excluded.Requests == 0 && excluded.Kills == 0, "excluded processes not touched");
            Check(bridge.Exited && bridge.Requests == 1, "other own client closes");
        });
        Run("Graceful exit needs no forced termination or full grace delay", delegate
        {
            FakeRuntime runtime = new FakeRuntime(); FakeProcess process = runtime.Add(30, "BrowserGuardBridge.exe", true);
            Check(!Coordinator(runtime).StopClients(), "no GUI was running");
            Check(process.Requests == 1 && process.Kills == 0 && runtime.Now < 400, "successful graceful exit completes early");
            Check(runtime.Scans >= 3, "at least two later empty scans confirm quiescence");
        });
        Run("An unresponsive own client is killed only after the common grace interval", delegate
        {
            FakeRuntime runtime = new FakeRuntime(); FakeProcess process = runtime.Add(40, "BrowserGuardBridge.exe", false);
            Coordinator(runtime).StopClients();
            Check(process.Requests == 1 && process.Kills == 1 && process.RequestedAt == 0 && process.KilledAt >= 400, "shutdown precedes delayed fallback");
            Check(process.Disposals == 1 && runtime.Now < 1500, "stable process handle disposed after confirmed exit");
        });
        Run("A PID reused between snapshot and open is not signalled or killed", delegate
        {
            FakeRuntime runtime = new FakeRuntime(); FakeProcess process = runtime.Add(50, "BrowserGuardBridge.exe", false);
            runtime.BeforeOpen = delegate(UpdateProcessIdentity expected)
            {
                process.Identity = new UpdateProcessIdentity { ProcessId = 50, ImagePath = @"C:\OtherApp\BrowserGuardBridge.exe", CreationFileTime = 2, SessionId = 7 };
                runtime.BeforeOpen = null;
            };
            Coordinator(runtime).StopClients();
            Check(process.Requests == 0 && process.Kills == 0 && !process.Exited, "recycled foreign PID is preserved");
            Check(process.Disposals == 1, "mismatching lease is disposed");
        });
        Run("A changed lease identity is never used for forced termination", delegate
        {
            FakeRuntime runtime = new FakeRuntime(); FakeProcess process = runtime.Add(60, "BrowserGuardBridge.exe", false);
            runtime.OnDelay = delegate(FakeRuntime value)
            {
                process.Identity = new UpdateProcessIdentity { ProcessId = 60, ImagePath = @"C:\OtherApp\BrowserGuardBridge.exe", CreationFileTime = 2, SessionId = 7 };
                value.OnDelay = null;
            };
            Coordinator(runtime).StopClients();
            Check(process.Requests == 1 && process.Kills == 0 && !process.Exited, "forced action checks creation identity and path again");
        });
        Run("A respawn after the first empty scan resets the quiet-scan count", delegate
        {
            FakeRuntime runtime = new FakeRuntime(); FakeProcess original = runtime.Add(70, "BrowserGuard.exe", true);
            FakeProcess respawned = null;
            runtime.OnSnapshot = delegate(FakeRuntime value)
            {
                if (value.Scans == 3) respawned = value.Add(70, "BrowserGuardBridge.exe", true, 7, 2);
            };
            Check(Coordinator(runtime).StopClients(), "first GUI session remembered");
            Check(original.Exited && respawned != null && respawned.Exited && respawned.Requests == 1 && runtime.Scans >= 5, "new own process closed before two fresh empty scans");
        });
        Run("A GUI in another Windows session is closed but does not request local restart", delegate
        {
            FakeRuntime runtime = new FakeRuntime(); FakeProcess otherSession = runtime.Add(80, "BrowserGuard.exe", true, 8);
            Check(!Coordinator(runtime).StopClients() && otherSession.Exited, "restart is limited to the caller's session");
        });
        Run("Access denied aborts clearly instead of declaring the installation quiet", delegate
        {
            FakeRuntime runtime = new FakeRuntime(); FakeProcess process = runtime.Add(90, "BrowserGuardBridge.exe", false); process.DenyOpen = true;
            Throws(delegate { Coordinator(runtime).StopClients(); }, "access denial must fail the update precondition");
            Check(process.Requests == 0 && process.Kills == 0, "no action without a verifiable handle");
            runtime = new FakeRuntime(); process = runtime.Add(91, "BrowserGuardBridge.exe", false); process.DenyKill = true;
            Throws(delegate { Coordinator(runtime).StopClients(); }, "failed forced termination must fail the precondition");
            Check(process.Requests == 1 && process.Kills == 1 && process.Disposals == 1, "failed lease cleaned up");
        });
        Run("An unstoppable client hits the global deadline and never reports success", delegate
        {
            FakeRuntime runtime = new FakeRuntime(); FakeProcess process = runtime.Add(100, "BrowserGuardBridge.exe", false); process.ExitOnKill = false;
            Throws(delegate { Coordinator(runtime).StopClients(); }, "unstoppable process must timeout");
            Check(runtime.Now == 1500 && process.Requests == 1 && process.Kills == 1 && process.Disposals == 1, "bounded global timeout and no repeated blind kills");
        });
        Run("Invalid target roots are rejected without inspecting or changing processes", delegate
        {
            foreach (string target in new[] { "", "relative", @"C:\", @"\\server\share" })
            {
                FakeRuntime runtime = new FakeRuntime(); bool rejected = false;
                try { new UpdateProcessLifecycle(target, runtime); } catch (ArgumentException) { rejected = true; }
                Check(rejected && runtime.Scans == 0, "invalid installation root");
            }
        });
        Console.WriteLine("RESULT: " + passed + " passed; " + failed + " failed. No real process changes.");
        return failed == 0 ? 0 : 1;
    }

    private static UpdateProcessLifecycle Coordinator(FakeRuntime runtime) { return new UpdateProcessLifecycle(Target, runtime, 400, 1500, 100); }
    private static UpdateProcessIdentity Copy(UpdateProcessIdentity value) { return new UpdateProcessIdentity { ProcessId = value.ProcessId, ImagePath = value.ImagePath, CreationFileTime = value.CreationFileTime, SessionId = value.SessionId }; }
    private static void Run(string name, Action test)
    {
        try { test(); passed++; Console.WriteLine("PASS " + name); }
        catch (Exception error) { failed++; Console.WriteLine("FAIL " + name + ": " + error.Message); }
    }
    private static void Throws(Action test, string message) { try { test(); } catch (UpdateProcessLifecycleException) { return; } throw new Exception(message); }
    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
}
