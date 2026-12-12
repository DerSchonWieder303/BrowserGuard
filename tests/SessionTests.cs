using System;
using System.IO;
using System.Linq;
using System.Threading;
using BrowserGuardFirewall;

// Real engine + request handler, deterministic session state, and fake firewall.
// Does not lock Windows, install a service, or modify any firewall rule.
internal static class SessionTests
{
    private const string Pin = "842951";
    private static int passed, failed;
    private static string dataRoot;

    private sealed class FakeSessions : IWindowsSessionGuard
    {
        private long epoch;
        public volatile bool Active = true;
        public int AllowedSession = 7;
        public Action OnQuery;
        public long Epoch { get { return Interlocked.Read(ref epoch); } }
        public bool IsUnlockedActiveSession(int id)
        {
            Action callback = OnQuery; if (callback != null) callback();
            return Active && id == AllowedSession;
        }
        public void InvalidateAll() { Interlocked.Increment(ref epoch); }
        public void LockWindows() { Active = false; InvalidateAll(); }
    }
    private sealed class FakeFirewall : IFirewallBackend
    {
        public bool Locked = true;
        public int UnlockCalls;
        public Action OnUnlock;
        public string[] Managed = new string[0];
        public void VerifyAvailable() { }
        public string[] GetManagedBrowserPaths() { return (string[])Managed.Clone(); }
        public void ApplyLocked(string[] paths) { Managed = (string[])paths.Clone(); Locked = true; }
        public void ApplyUnlocked(string[] paths)
        {
            UnlockCalls++; Managed = (string[])paths.Clone(); Locked = false;
            Action callback = OnUnlock; if (callback != null) callback();
        }
        public void VerifyLocked(string[] paths) { if (!Locked) throw new Exception("Fake lock verification failed"); }
        public void VerifyUnlocked(string[] paths) { if (Locked) throw new Exception("Fake unlock verification failed"); }
    }
    private sealed class Fixture
    {
        public readonly FakeSessions Sessions = new FakeSessions();
        public readonly FakeFirewall Firewall = new FakeFirewall();
        public DateTime Now = new DateTime(2026, 12, 12, 12, 0, 0, DateTimeKind.Utc);
        public readonly string Configuration;
        public readonly string Browser;
        public GuardEngine Engine;
        public Fixture()
        {
            string directory = Path.Combine(dataRoot, Guid.NewGuid().ToString("N")); Directory.CreateDirectory(directory);
            Configuration = Path.Combine(directory, "config.json"); Browser = Path.Combine(directory, "msedge.exe");
            Reload(); Engine.Setup(Pin, new[] { Browser });
        }
        public void Reload()
        {
            Engine = new GuardEngine(Configuration, Firewall, delegate { return Now; }, Path.GetFullPath, Sessions);
            Engine.Initialize();
        }
        public GuardStatus UnlockUntilLock() { return Engine.Unlock(Pin, 0, "untilLock", Sessions.AllowedSession); }
    }

    public static int Main(string[] args)
    {
        dataRoot = args.Length > 0 ? Path.GetFullPath(args[0]) : Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "session-data");
        Directory.CreateDirectory(dataRoot);
        Run("Until-lock access has no timed expiry and remains valid when time advances", delegate
        {
            Fixture f = new Fixture(); GuardStatus opened = f.UnlockUntilLock();
            Check(opened.Healthy && !opened.Locked && !f.Firewall.Locked, "valid PIN opens the selected browser");
            Check(opened.UnlockMode == "untilLock" && String.IsNullOrEmpty(opened.ExpiresUtc), "mode and missing time deadline");
            f.Now = f.Now.AddDays(30); f.Engine.Tick();
            GuardStatus state = f.Engine.GetStatus();
            Check(state.UnlockMode == "untilLock" && !state.Locked && !f.Firewall.Locked, "clock movement must not create expiry");
        });
        Run("Session revocation locks and a Windows unlock never restores old access", delegate
        {
            Fixture f = new Fixture(); f.UnlockUntilLock(); f.Sessions.LockWindows(); f.Engine.Tick();
            GuardStatus closed = f.Engine.GetStatus();
            Check(closed.Locked && f.Firewall.Locked && closed.UnlockMode == null && String.IsNullOrEmpty(closed.ExpiresUtc), "session lock revokes grant");
            f.Sessions.Active = true; f.Engine.Tick();
            Check(f.Engine.GetStatus().Locked && f.Firewall.Locked, "unlocking Windows alone must not restore browser access");
            Check(!f.UnlockUntilLock().Locked, "fresh PIN can grant access again");
        });
        Run("Service restart never persists until-lock access", delegate
        {
            Fixture f = new Fixture(); f.UnlockUntilLock();
            Check(!File.ReadAllText(f.Configuration).Contains("untilLock"), "session grant not persisted in config");
            f.Reload(); GuardStatus state = f.Engine.GetStatus();
            Check(state.Configured && state.Locked && state.UnlockMode == null && f.Firewall.Locked, "restart is locked");
        });
        Run("Locked, unknown, and other client sessions cannot unlock", delegate
        {
            Fixture f = new Fixture(); f.Sessions.LockWindows();
            Throws(delegate { f.UnlockUntilLock(); }, "locked session must be rejected");
            Throws(delegate { f.Engine.Unlock(Pin, 5, "timed", f.Sessions.AllowedSession); }, "timed mode also requires active client session");
            f.Sessions.Active = true;
            Throws(delegate { f.Engine.Unlock(Pin, 0, "untilLock", -1); }, "unknown session cannot unlock");
            Throws(delegate { f.Engine.Unlock(Pin, 0, "untilLock", f.Sessions.AllowedSession + 1); }, "different inactive session cannot unlock");
            Check(f.Firewall.UnlockCalls == 0 && f.Firewall.Locked, "invalid sessions never reach unblock operation");
        });
        Run("Session invalidation during PIN authentication cannot reopen the browser", delegate
        {
            Fixture f = new Fixture();
            ManualResetEvent checkingSession = new ManualResetEvent(false), releaseSessionCheck = new ManualResetEvent(false);
            int calls = 0;
            f.Sessions.OnQuery = delegate
            {
                if (Interlocked.Increment(ref calls) == 1) { checkingSession.Set(); releaseSessionCheck.WaitOne(5000); }
            };
            bool rejected = false; Exception unexpected = null;
            Thread unlock = new Thread(delegate()
            {
                try { f.UnlockUntilLock(); }
                catch (GuardException) { rejected = true; }
                catch (Exception error) { unexpected = error; }
            });
            unlock.Start(); Check(checkingSession.WaitOne(5000), "unlock reached its session check");
            f.Sessions.InvalidateAll(); // Windows lock followed by unlock: currently active, but stale PIN attempt.
            releaseSessionCheck.Set();
            Check(unlock.Join(15000), "unlock completes after invalidation");
            if (unexpected != null) throw unexpected;
            Check(rejected && f.Firewall.Locked && f.Engine.GetStatus().Locked, "stale authentication cannot grant access");
            checkingSession.Dispose(); releaseSessionCheck.Dispose();
        });
        Run("A lock event during firewall unblocking rolls back before success is returned", delegate
        {
            Fixture f = new Fixture(); f.Firewall.OnUnlock = f.Sessions.InvalidateAll;
            Throws(delegate { f.UnlockUntilLock(); }, "session epoch changed during unblocking");
            Check(f.Firewall.Locked && f.Engine.GetStatus().Locked && f.Engine.GetStatus().UnlockMode == null, "post-unblock gate restores block");
        });
        Run("Manual lock invalidates an in-flight authentication before waiting for the engine mutex", delegate
        {
            Fixture f = new Fixture();
            ManualResetEvent queryEntered = new ManualResetEvent(false), releaseQuery = new ManualResetEvent(false);
            int queried = 0;
            f.Sessions.OnQuery = delegate
            {
                if (Interlocked.Increment(ref queried) == 1) { queryEntered.Set(); releaseQuery.WaitOne(5000); }
            };
            bool rejected = false;
            Thread opener = new Thread(delegate() { try { f.UnlockUntilLock(); } catch (GuardException) { rejected = true; } });
            opener.Start(); Check(queryEntered.WaitOne(5000), "unlock is in-flight");
            long before = f.Sessions.Epoch;
            Thread closer = new Thread(delegate() { f.Engine.Lock(); }); closer.Start();
            DateTime deadline = DateTime.UtcNow.AddSeconds(3);
            while (f.Sessions.Epoch == before && DateTime.UtcNow < deadline) Thread.Sleep(10);
            Check(f.Sessions.Epoch != before, "lock must invalidate before acquiring engine lock");
            releaseQuery.Set();
            Check(opener.Join(15000) && closer.Join(15000), "both mutations finish");
            Check(rejected && f.Firewall.Locked && f.Engine.GetStatus().Locked, "manual lock wins against stale unlock attempt");
            queryEntered.Dispose(); releaseQuery.Dispose();
        });
        Run("Mode validation rejects contradictory durations and unknown unlock modes", delegate
        {
            Fixture f = new Fixture();
            Throws(delegate { f.Engine.Unlock(Pin, 5, "untilLock", f.Sessions.AllowedSession); }, "until-lock cannot contain timed duration");
            Throws(delegate { f.Engine.Unlock(Pin, 0, "timed", f.Sessions.AllowedSession); }, "timed mode requires supported duration");
            Throws(delegate { f.Engine.Unlock(Pin, 0, "forever", f.Sessions.AllowedSession); }, "unknown mode rejected");
            GuardStatus timed = f.Engine.Unlock(Pin, 15, "timed", f.Sessions.AllowedSession);
            Check(timed.UnlockMode == "timed" && !String.IsNullOrEmpty(timed.ExpiresUtc), "timed mode still reports deadline");
        });
        Run("Untrusted JSON cannot spoof the server-supplied pipe client session", delegate
        {
            Fixture f = new Fixture(); RequestHandler handler = new RequestHandler(f.Engine);
            Request request;
            using (MemoryStream wire = new MemoryStream())
            {
                string json = "{\"Command\":\"unlock\",\"Pin\":\"842951\",\"Minutes\":0,\"Mode\":\"untilLock\",\"ClientSessionId\":7,\"SessionId\":7}";
                byte[] body = System.Text.Encoding.UTF8.GetBytes(json); byte[] length = BitConverter.GetBytes(body.Length);
                wire.Write(length, 0, length.Length); wire.Write(body, 0, body.Length); wire.Position = 0;
                request = WireProtocol.Read<Request>(wire);
            }
            Reply rejected = handler.Handle(request, false, f.Sessions.AllowedSession + 1);
            Check(!rejected.Ok && f.Firewall.UnlockCalls == 0 && f.Firewall.Locked, "JSON session fields do not authorize another pipe session");
            Check(!handler.Handle(request, false).Ok, "legacy handler cannot silently infer a valid session for until-lock mode");
            Reply accepted = handler.Handle(request, false, f.Sessions.AllowedSession);
            Check(accepted.Ok && !f.Firewall.Locked && accepted.Status.UnlockMode == "untilLock", "server-supplied active session works");
        });
        Run("Concrete session guard verifies live state and does not trust an unlock notification alone", delegate
        {
            bool liveUnlocked = true;
            WindowsSessionGuard guard = new WindowsSessionGuard(delegate(int id) { return liveUnlocked && id == 7; });
            Check(guard.IsUnlockedActiveSession(7), "fresh active query accepted");
            Check(!guard.IsUnlockedActiveSession(0) && !guard.IsUnlockedActiveSession(-1), "unknown sessions rejected");
            long epoch = guard.Epoch;
            guard.NotifySessionChange(SessionNotification.SessionLock, 7);
            Check(guard.Epoch > epoch && !guard.IsUnlockedActiveSession(7), "lock notification vetoes even a stale positive query");
            liveUnlocked = false;
            guard.NotifySessionChange(SessionNotification.SessionUnlock, 7);
            Check(!guard.IsUnlockedActiveSession(7), "unlock event requires verified active state");
            liveUnlocked = true;
            guard.NotifySessionChange(SessionNotification.SessionUnlock, 7);
            Check(guard.IsUnlockedActiveSession(7), "verified Windows unlock permits a fresh PIN request");
            foreach (SessionNotification reason in new[] { SessionNotification.ConsoleDisconnect, SessionNotification.RemoteDisconnect, SessionNotification.SessionLogoff, SessionNotification.SessionRemoteControl })
            {
                guard.NotifySessionChange(reason, 7);
                Check(!guard.IsUnlockedActiveSession(7), "revoking session event " + reason);
                guard.NotifySessionChange(SessionNotification.ConsoleConnect, 7);
                Check(guard.IsUnlockedActiveSession(7), "live reconnect can accept new PIN after " + reason);
            }
            epoch = guard.Epoch; guard.SetRequestsSuspended(true);
            Check(guard.Epoch > epoch && !guard.IsUnlockedActiveSession(7), "suspend blocks new grants");
            guard.SetRequestsSuspended(false);
            Check(guard.IsUnlockedActiveSession(7), "resume requires fresh live verification");
        });
        Run("A later real lock event wins against a slow session-unlock query", delegate
        {
            ManualResetEvent checking = new ManualResetEvent(false), release = new ManualResetEvent(false);
            bool delay = false;
            WindowsSessionGuard guard = new WindowsSessionGuard(delegate(int id)
            {
                if (delay) { checking.Set(); release.WaitOne(5000); }
                return true;
            });
            guard.NotifySessionChange(SessionNotification.SessionLock, 7); delay = true;
            Thread unlocking = new Thread(delegate() { guard.NotifySessionChange(SessionNotification.SessionUnlock, 7); });
            unlocking.Start(); Check(checking.WaitOne(5000), "unlock event is querying live state");
            guard.NotifySessionChange(SessionNotification.SessionLock, 7); release.Set();
            Check(unlocking.Join(10000), "slow query completes"); delay = false;
            Check(!guard.IsUnlockedActiveSession(7), "old query cannot overwrite newer lock state");
            checking.Dispose(); release.Dispose();
        });
        Run("A pipe request accepted before Windows lock cannot be replayed after Windows unlock", delegate
        {
            Fixture f = new Fixture(); RequestHandler handler = new RequestHandler(f.Engine);
            long acceptedEpoch = f.Sessions.Epoch;
            f.Sessions.LockWindows(); f.Sessions.Active = true;
            Request request = new Request { Command = "unlock", Pin = Pin, Minutes = 0, Mode = "untilLock" };
            Check(!handler.Handle(request, false, f.Sessions.AllowedSession, acceptedEpoch).Ok,
                "server-captured pre-lock epoch must invalidate the delayed request");
            Check(f.Firewall.UnlockCalls == 0 && f.Firewall.Locked, "stale pipe request never unblocks");
            Check(handler.Handle(request, false, f.Sessions.AllowedSession, f.Sessions.Epoch).Ok,
                "a newly accepted request in the unlocked Windows session may grant access");
        });
        Run("A transient unknown startup query is retried rather than permanently vetoing the session", delegate
        {
            bool live = false;
            WindowsSessionGuard guard = new WindowsSessionGuard(delegate(int id) { return live && id == 7; }, new[] { 7 });
            Check(!guard.IsUnlockedActiveSession(7), "unknown initial query denies access");
            live = true;
            Check(guard.IsUnlockedActiveSession(7), "fresh successful query after startup may authorize a new PIN");
            live = false;
            Check(!guard.IsUnlockedActiveSession(7), "positive query is not cached as permanent permission");
        });
        Console.WriteLine("RESULT: " + passed + " passed; " + failed + " failed. No Windows locks or firewall changes performed.");
        return failed == 0 ? 0 : 1;
    }

    private static void Run(string name, Action test)
    {
        try { test(); passed++; Console.WriteLine("PASS " + name); }
        catch (Exception error) { failed++; Console.WriteLine("FAIL " + name + ": " + error.GetType().Name + " " + error.Message); }
    }
    private static void Check(bool success, string message) { if (!success) throw new Exception(message); }
    private static void Throws(Action test, string message)
    {
        try { test(); } catch (GuardException) { return; }
        throw new Exception(message);
    }
}
