using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading;
using BrowserGuardFirewall;

// Behavioral integration tests of the real engine; no Windows Firewall APIs are used.
internal static class TestRunner
{
    private const string Pin = "842951";
    private static int passed;
    private static int failed;
    private static string dataRoot;

    private sealed class FakeFirewall : IFirewallBackend
    {
        public readonly List<string> Calls = new List<string>();
        public string[] ManagedPaths = new string[0];
        public bool Locked = true;
        public bool Unavailable;
        public bool FailUnlock;
        public bool FailUnlockVerification;
        public bool FailLock;
        public bool FailLockVerification;
        public void VerifyAvailable() { Calls.Add("available"); if (Unavailable) throw new InvalidOperationException("Firewall disabled for test"); }
        public string[] GetManagedBrowserPaths() { Calls.Add("managed"); return (string[])ManagedPaths.Clone(); }
        public void ApplyLocked(string[] browserPaths)
        {
            Calls.Add("lock:" + String.Join("|", browserPaths));
            if (FailLock) throw new InvalidOperationException("Cannot enable block rule for test");
            ManagedPaths = (string[])browserPaths.Clone();
            Locked = true;
        }
        public void ApplyUnlocked(string[] browserPaths)
        {
            Calls.Add("unlock:" + String.Join("|", browserPaths));
            if (FailUnlock) throw new InvalidOperationException("Cannot disable block rule for test");
            ManagedPaths = (string[])browserPaths.Clone();
            Locked = false;
        }
        public void VerifyLocked(string[] browserPaths)
        {
            Calls.Add("verifyLocked");
            if (FailLockVerification || !Locked) throw new InvalidOperationException("Block verification failed for test");
        }
        public void VerifyUnlocked(string[] browserPaths)
        {
            Calls.Add("verifyUnlocked");
            if (FailUnlockVerification || Locked) throw new InvalidOperationException("Unblock verification failed for test");
        }
    }

    private sealed class Fixture
    {
        public readonly string DirectoryPath;
        public readonly string ConfigPath;
        public readonly FakeFirewall Backend = new FakeFirewall();
        public DateTime Now = new DateTime(2026, 12, 11, 12, 0, 0, DateTimeKind.Utc);
        public readonly string Edge;
        public readonly string Chrome;
        public readonly string Firefox;
        public GuardEngine Engine;

        public Fixture()
        {
            DirectoryPath = Path.Combine(dataRoot, Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(DirectoryPath);
            ConfigPath = Path.Combine(DirectoryPath, "config.json");
            Edge = Path.Combine(DirectoryPath, "msedge.exe");
            Chrome = Path.Combine(DirectoryPath, "chrome.exe");
            Firefox = Path.Combine(DirectoryPath, "firefox.exe");
            File.WriteAllText(Edge, "fixture");
            File.WriteAllText(Chrome, "fixture");
            File.WriteAllText(Firefox, "fixture");
            Reload();
        }

        public void Reload()
        {
            Engine = new GuardEngine(ConfigPath, Backend, delegate { return Now; }, Validate,
                new WindowsSessionGuard(delegate(int sessionId) { return sessionId == 7; }));
            Engine.Initialize();
        }

        private string Validate(string value)
        {
            string full = Path.GetFullPath(value);
            if (!new string[] { Edge, Chrome, Firefox }.Contains(full, StringComparer.OrdinalIgnoreCase))
                throw new ArgumentException("Browser path not in test allowlist");
            return full;
        }

        public void Setup() { Engine.Setup(Pin, new string[] { Edge, Chrome }); }
    }

    public static int Main(string[] args)
    {
        dataRoot = args.Length > 0 ? Path.GetFullPath(args[0]) : Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "run-data");
        Directory.CreateDirectory(dataRoot);
        Run("Setup validates six ASCII digits, selected browsers, and remains one-time", delegate
        {
            Fixture f = new Fixture();
            Check(!f.Engine.GetStatus().Configured, "fresh state must not be configured");
            foreach (string pin in new string[] { "", "1234", "12345", "1234567", "abcdef", "１２３４５６" })
                Throws(delegate { f.Engine.Setup(pin, new string[] { f.Edge }); }, "invalid PIN must fail");
            Throws(delegate { f.Engine.Setup(Pin, new string[0]); }, "no browsers must fail");
            Throws(delegate { f.Engine.Setup(Pin, new string[] { Path.Combine(f.DirectoryPath, "unknown.exe") }); }, "unknown path must fail");
            f.Setup();
            GuardStatus state = f.Engine.GetStatus();
            Check(state.Configured && state.Locked && state.Healthy, "setup must finish locked and verified");
            Check(state.Browsers.Length == 2, "only selected browsers");
            Throws(delegate { f.Engine.Setup("384621", new string[] { f.Firefox }); }, "repeat setup must fail");
            Check(f.Engine.GetStatus().Browsers.Length == 2, "repeat setup cannot alter targets");
            string config = File.ReadAllText(f.ConfigPath);
            Check(!config.Contains(Pin), "config must not contain plaintext PIN");
        });
        Run("A locked browser opens for each supported duration and manual lock revokes access", delegate
        {
            Fixture f = new Fixture(); f.Setup();
            foreach (int duration in new int[] { 5, 15, 30, 60 })
            {
                GuardStatus open = f.Engine.Unlock(Pin, duration);
                Check(!open.Locked && open.Healthy && !f.Backend.Locked, "valid PIN must open selected browsers");
                DateTime until = DateTime.Parse(open.ExpiresUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);
                Check(Math.Abs((until - f.Now).TotalMinutes - duration) < 0.01, "grant deadline");
                GuardStatus closed = f.Engine.Lock();
                Check(closed.Locked && closed.Healthy && f.Backend.Locked, "manual lock must reapply verified block rules");
            }
            foreach (int duration in new int[] { -1, 0, 1, 90, Int32.MaxValue })
                Throws(delegate { f.Engine.Unlock(Pin, duration); }, "unsupported duration must fail");
            Check(f.Backend.Locked, "invalid duration may not unlock");
        });
        Run("An expired grant reblocks without any client connection", delegate
        {
            Fixture f = new Fixture(); f.Setup();
            f.Engine.Unlock(Pin, 5);
            f.Now = f.Now.AddMinutes(5).AddSeconds(1);
            f.Engine.Tick();
            GuardStatus status = f.Engine.GetStatus();
            Check(status.Locked && status.Healthy && f.Backend.Locked, "expiry must apply and verify blocks");
            Check(String.IsNullOrEmpty(status.ExpiresUtc), "expired deadline must be cleared");
        });
        Run("Service restart always locks and preserves PIN and selected browsers", delegate
        {
            Fixture f = new Fixture(); f.Setup(); f.Engine.Unlock(Pin, 60);
            f.Reload();
            GuardStatus status = f.Engine.GetStatus();
            Check(status.Configured && status.Locked && status.Healthy && f.Backend.Locked, "restart cannot inherit open access");
            Check(status.Browsers.SequenceEqual(new string[] { f.Edge, f.Chrome }, StringComparer.OrdinalIgnoreCase), "targets survive restart");
            Check(!f.Engine.Unlock(Pin, 5).Locked, "correct existing PIN works after restart");
        });
        Run("Five failures trigger a persistent cooldown across service restart", delegate
        {
            Fixture f = new Fixture(); f.Setup();
            for (int attempt = 0; attempt < 5; attempt++) Throws(delegate { f.Engine.Unlock("111111", 5); }, "wrong PIN rejected");
            GuardStatus status = f.Engine.GetStatus();
            DateTime until = DateTime.Parse(status.CooldownUntilUtc, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind);
            Check(until > f.Now, "cooldown must be in the future");
            Throws(delegate { f.Engine.Unlock(Pin, 5); }, "correct PIN cannot bypass cooldown");
            f.Reload();
            Throws(delegate { f.Engine.Unlock(Pin, 5); }, "restart cannot bypass cooldown");
            f.Now = until.AddSeconds(1);
            Check(!f.Engine.Unlock(Pin, 5).Locked, "PIN works after cooldown");
        });
        Run("PIN changes require old PIN, revoke active access, and invalidate previous PIN", delegate
        {
            Fixture f = new Fixture(); f.Setup(); f.Engine.Unlock(Pin, 15);
            Throws(delegate { f.Engine.ChangePin("111111", "384621"); }, "wrong old PIN rejected");
            Throws(delegate { f.Engine.ChangePin(Pin, "abcd12"); }, "invalid replacement rejected");
            f.Engine.ChangePin(Pin, "384621");
            Check(f.Engine.GetStatus().Locked && f.Backend.Locked, "PIN change must relock");
            Throws(delegate { f.Engine.Unlock(Pin, 5); }, "old PIN invalidated");
            Check(!f.Engine.Unlock("384621", 5).Locked, "new PIN works");
            string config = File.ReadAllText(f.ConfigPath);
            Check(!config.Contains(Pin) && !config.Contains("384621"), "neither PIN stored in cleartext");
        });
        Run("Browser selection changes require PIN and validate all paths before applying", delegate
        {
            Fixture f = new Fixture(); f.Setup();
            Throws(delegate { f.Engine.UpdateBrowsers("111111", new string[] { f.Firefox }); }, "browser selection requires PIN");
            Throws(delegate { f.Engine.UpdateBrowsers(Pin, new string[] { f.Firefox, Path.Combine(f.DirectoryPath, "unapproved.exe") }); }, "mixed invalid paths must fail atomically");
            Check(f.Engine.GetStatus().Browsers.Length == 2, "invalid update leaves previous selection");
            GuardStatus changed = f.Engine.UpdateBrowsers(Pin, new string[] { f.Firefox });
            Check(changed.Locked && changed.Healthy && changed.Browsers.SequenceEqual(new string[] { f.Firefox }), "selection update is locked and exact");
        });
        Run("Failed unblocking and failed verification roll back to verified blocks", delegate
        {
            Fixture f = new Fixture(); f.Setup();
            f.Backend.FailUnlock = true;
            Throws(delegate { f.Engine.Unlock(Pin, 5); }, "failed unblock must report failure");
            Check(f.Backend.Locked && f.Engine.GetStatus().Locked, "failed unblock cannot report open access");
            f.Backend.FailUnlock = false; f.Backend.FailUnlockVerification = true;
            Throws(delegate { f.Engine.Unlock(Pin, 5); }, "failed verification must report failure");
            Check(f.Backend.Locked && f.Engine.GetStatus().Locked, "unverified unlock must roll back");
        });
        Run("Unblocking is rejected when Windows Firewall protection is unavailable", delegate
        {
            Fixture f = new Fixture(); f.Setup();
            f.Backend.Unavailable = true;
            Throws(delegate { f.Engine.Unlock(Pin, 5); }, "unavailable firewall must fail");
            GuardStatus status = f.Engine.GetStatus();
            Check(!status.Healthy, "unavailable protection must be visible");
        });
        Run("Expiry failures stay visibly unhealthy and retry blocking on subsequent ticks", delegate
        {
            Fixture f = new Fixture(); f.Setup(); f.Engine.Unlock(Pin, 5);
            f.Backend.FailLock = true;
            f.Now = f.Now.AddMinutes(6);
            try { f.Engine.Tick(); } catch { }
            Check(!f.Engine.GetStatus().Healthy, "failed expiry cannot show healthy protection");
            f.Backend.FailLock = false;
            f.Engine.Tick();
            Check(f.Backend.Locked && f.Engine.GetStatus().Locked && f.Engine.GetStatus().Healthy, "later tick must retry and verify blocking");
        });
        Run("Periodic health checks detect changed block rules and repair them after recovery", delegate
        {
            Fixture f = new Fixture(); f.Setup();
            f.Backend.FailLockVerification = true;
            f.Engine.Tick();
            Check(!f.Engine.GetStatus().Healthy, "altered firewall rule must not keep healthy status");
            f.Backend.FailLockVerification = false;
            f.Engine.Tick();
            Check(f.Engine.GetStatus().Healthy && f.Engine.GetStatus().Locked && f.Backend.Locked,
                "subsequent tick must restore and verify protection");
        });
        Run("Corrupt persisted configuration fails closed and cannot be overwritten by setup", delegate
        {
            Fixture f = new Fixture(); f.Setup(); f.Engine.Unlock(Pin, 15);
            File.WriteAllText(f.ConfigPath, "{broken-json");
            try { f.Reload(); } catch { }
            Check(f.Backend.Locked, "managed rules must be reblocked even when configuration is corrupt");
            Check(!f.Engine.GetStatus().Healthy, "corrupt configuration must remain visible");
            Throws(delegate { f.Engine.Setup("384621", new string[] { f.Firefox }); }, "corrupt config cannot enable PIN reset");
        });
        Run("Service request authorization requires admin for setup and browser changes", delegate
        {
            Fixture f = new Fixture();
            RequestHandler handler = new RequestHandler(f.Engine);
            Request setup = new Request { Command = "setup", Pin = Pin, ConfirmPin = Pin, Paths = new string[] { f.Edge } };
            Check(!handler.Handle(setup, false).Ok && !f.Engine.GetStatus().Configured, "standard user cannot claim initial PIN");
            Check(handler.Handle(setup, true).Ok, "admin can perform initial setup");
            Check(!handler.Handle(new Request { Command = "setBrowsers", Pin = Pin, Paths = new string[] { f.Firefox } }, false).Ok,
                "even valid PIN cannot change target executables without admin");
            Check(handler.Handle(new Request { Command = "unlock", Pin = Pin, Minutes = 5 }, false, 7).Ok,
                "standard user with PIN can unlock");
            Check(handler.Handle(new Request { Command = "lock" }, false).Ok && f.Backend.Locked,
                "any local client can make protection stricter");
            Check(!handler.Handle(new Request { Command = "unknown", Pin = Pin }, true).Ok, "unknown commands rejected");
            Check(!handler.Handle(null, true).Ok, "null request rejected");
        });
        Run("Concurrent first-time setup cannot claim two different PINs", delegate
        {
            Fixture f = new Fixture();
            int successes = 0;
            ManualResetEvent start = new ManualResetEvent(false);
            Thread first = new Thread(delegate()
            {
                start.WaitOne();
                try { f.Engine.Setup(Pin, new string[] { f.Edge }); Interlocked.Increment(ref successes); } catch { }
            });
            Thread second = new Thread(delegate()
            {
                start.WaitOne();
                try { f.Engine.Setup("384621", new string[] { f.Chrome }); Interlocked.Increment(ref successes); } catch { }
            });
            first.Start(); second.Start(); start.Set();
            Check(first.Join(10000) && second.Join(10000), "concurrent calls must finish");
            Check(successes == 1, "exactly one setup may commit");
            Check(f.Engine.GetStatus().Configured && f.Engine.GetStatus().Locked && f.Backend.Locked, "setup is locked after race");
            start.Dispose();
        });
        Run("Wire format handles framing and rejects malformed or oversized input", delegate
        {
            using (MemoryStream stream = new MemoryStream())
            {
                WireProtocol.Write(stream, new Request { Command = "unlock", Pin = Pin, Minutes = 15 });
                stream.Position = 0;
                Request roundtrip = WireProtocol.Read<Request>(stream);
                Check(roundtrip.Command == "unlock" && roundtrip.Pin == Pin && roundtrip.Minutes == 15, "request roundtrip");
            }
            foreach (int length in new int[] { -1, 0, 1, WireProtocol.Limit + 1, Int32.MaxValue })
            {
                using (MemoryStream stream = new MemoryStream(BitConverter.GetBytes(length)))
                    Throws(delegate { WireProtocol.Read<Request>(stream); }, "invalid frame length must fail before body allocation");
            }
            using (MemoryStream shortBody = new MemoryStream(new byte[] { 10, 0, 0, 0, 123, 125 }))
                Throws(delegate { WireProtocol.Read<Request>(shortBody); }, "truncated frame rejected");
            using (MemoryStream malformed = new MemoryStream(new byte[] { 2, 0, 0, 0, 91, 93 }))
                Throws(delegate { WireProtocol.Read<Request>(malformed); }, "wrong JSON shape rejected");
            using (MemoryStream stream = new MemoryStream())
                Throws(delegate { WireProtocol.Write(stream, new Request { Command = new string('x', WireProtocol.Limit + 1) }); }, "oversized outgoing frame rejected");
        });
        Console.WriteLine("RESULT: " + passed + " passed; " + failed + " failed. Test data: " + dataRoot);
        return failed == 0 ? 0 : 1;
    }

    private static void Run(string name, Action body)
    {
        try { body(); passed++; Console.WriteLine("PASS " + name); }
        catch (Exception ex) { failed++; Console.WriteLine("FAIL " + name + ": " + ex.GetType().Name + " " + ex.Message); }
    }

    private static void Check(bool success, string message) { if (!success) throw new Exception(message); }
    private static void Throws(Action action, string message)
    {
        try { action(); } catch (Exception) { return; }
        throw new Exception(message);
    }
}
