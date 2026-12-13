using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Threading;
using BrowserGuardFirewall;

// Temp-directory transaction tests and private idle child processes only.
// Never touches an installed Browser Guard, user processes, SCM, registry or firewall.
internal static class UpdateOrchestrationTests
{
    private static int passed, failed;
    private static string root;
    public static int Main(string[] args)
    {
        if (args.Length == 1 && args[0] == "--idle-probe") { Thread.Sleep(Timeout.Infinite); return 0; }
        if (args.Length == 2 && args[0] == "--pause-and-crash")
        {
            UpdateMaintenance maintenance = new UpdateMaintenance(args[1]);
            maintenance.Pause();
            Environment.Exit(17); // Deliberately skip Dispose to test real OS lease release.
            return 17;
        }
        root = args.Length > 0 ? Path.GetFullPath(args[0]) : Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "orchestration-data");
        Directory.CreateDirectory(root);
        Run("A single installation lease excludes a concurrent updater and is reusable after disposal", delegate
        {
            string directory = NewDirectory();
            using (UpdateMaintenance first = new UpdateMaintenance(directory))
                Throws(delegate { using (UpdateMaintenance second = new UpdateMaintenance(directory)) { } }, "second installer must not acquire the same lease");
            using (UpdateMaintenance next = new UpdateMaintenance(directory)) { }
        });
        Run("Pause removes only the validated native manifest and rollback restores its exact bytes", delegate
        {
            string directory = NewDirectory(); string manifest = ManifestPath(directory), backup = BackupPath(directory);
            byte[] original = Json(directory, "old-install"); File.WriteAllBytes(manifest, original);
            File.WriteAllText(Path.Combine(directory, "unrelated.txt"), "preserve-me");
            using (UpdateMaintenance maintenance = new UpdateMaintenance(directory))
            {
                maintenance.Pause();
                Check(!File.Exists(manifest) && File.Exists(backup), "old Chromium cannot resolve the native host while paused");
                Check(File.ReadAllBytes(backup).SequenceEqual(original), "manifest snapshot is exact");
                Throws(maintenance.Pause, "double pause is rejected");
            }
            Check(File.ReadAllBytes(manifest).SequenceEqual(original) && !File.Exists(backup), "rollback restores original and removes only own backup");
            Check(File.ReadAllText(Path.Combine(directory, "unrelated.txt")) == "preserve-me", "unrelated files untouched");
        });
        Run("Commit preserves the new validated manifest and removes the old backup", delegate
        {
            string directory = NewDirectory(); byte[] old = Json(directory, "old"), next = Json(directory, "new");
            File.WriteAllBytes(ManifestPath(directory), old);
            using (UpdateMaintenance maintenance = new UpdateMaintenance(directory))
            {
                maintenance.Pause(); File.WriteAllBytes(ManifestPath(directory), next); maintenance.Commit();
            }
            Check(File.ReadAllBytes(ManifestPath(directory)).SequenceEqual(next), "committed manifest remains new");
            Check(!File.Exists(BackupPath(directory)), "completed installation has no stale maintenance blocker");
        });
        Run("A partial or failed replacement cannot commit and rollback restores the old native host", delegate
        {
            foreach (bool writeCorrupt in new[] { false, true })
            {
                string directory = NewDirectory(); byte[] old = Json(directory, "known-good"); File.WriteAllBytes(ManifestPath(directory), old);
                using (UpdateMaintenance maintenance = new UpdateMaintenance(directory))
                {
                    maintenance.Pause(); if (writeCorrupt) File.WriteAllText(ManifestPath(directory), "{partial");
                    Throws(maintenance.Commit, "missing or corrupt replacement cannot commit");
                }
                Check(File.ReadAllBytes(ManifestPath(directory)).SequenceEqual(old), "known-good manifest restored after replacement failure");
                Check(!File.Exists(BackupPath(directory)), "rollback releases native-host blocker");
            }
        });
        Run("Foreign host names, executables, types, and origins are never paused or overwritten", delegate
        {
            foreach (int kind in new[] { 0, 1, 2, 3 })
            {
                string directory = NewDirectory(); string text = Encoding.UTF8.GetString(Json(directory, "foreign"));
                if (kind == 0) text = text.Replace(BrowserBridgeInfo.HostName, "com.other.product");
                if (kind == 1) text = text.Replace(Escape(Path.Combine(directory, "BrowserGuardBridge.exe")), Escape(Path.Combine(NewDirectory(), "BrowserGuardBridge.exe")));
                if (kind == 2) text = text.Replace("\"type\":\"stdio\"", "\"type\":\"other\"");
                if (kind == 3) text = text.Replace(BrowserBridgeInfo.AllowedOrigin, "chrome-extension://otherextension/");
                byte[] foreign = Encoding.UTF8.GetBytes(text); File.WriteAllBytes(ManifestPath(directory), foreign);
                using (UpdateMaintenance maintenance = new UpdateMaintenance(directory)) Throws(maintenance.Pause, "foreign manifest rejected");
                Check(File.ReadAllBytes(ManifestPath(directory)).SequenceEqual(foreign) && !File.Exists(BackupPath(directory)), "foreign data remains untouched");
            }
        });
        Run("An interrupted installer backup is recovered but an unrelated backup is preserved", delegate
        {
            string directory = NewDirectory(); byte[] old = Json(directory, "interrupted"); File.WriteAllBytes(BackupPath(directory), old);
            using (UpdateMaintenance maintenance = new UpdateMaintenance(directory))
            { maintenance.Pause(); Check(!File.Exists(ManifestPath(directory)) && File.Exists(BackupPath(directory)), "recovered host remains paused during the new transaction"); }
            Check(File.ReadAllBytes(ManifestPath(directory)).SequenceEqual(old), "recovered backup restored on rollback");
            directory = NewDirectory(); byte[] foreign = Encoding.UTF8.GetBytes("{\"name\":\"foreign\"}"); File.WriteAllBytes(BackupPath(directory), foreign);
            using (UpdateMaintenance maintenance = new UpdateMaintenance(directory)) Throws(maintenance.Pause, "foreign backup rejected");
            Check(File.ReadAllBytes(BackupPath(directory)).SequenceEqual(foreign) && !File.Exists(ManifestPath(directory)), "foreign backup not moved or deleted");
        });
        Run("A crashed process releases its installation lease and the next installer can recover", delegate
        {
            string directory = NewDirectory(); byte[] old = Json(directory, "before-crash"); File.WriteAllBytes(ManifestPath(directory), old);
            using (Process child = Start(Assembly.GetExecutingAssembly().Location, "--pause-and-crash \"" + directory + "\""))
            {
                Check(child.WaitForExit(10000), "crash fixture exits within deadline");
                Check(child.ExitCode == 17, "fixture reached the intentional crash after Pause");
            }
            Check(!File.Exists(ManifestPath(directory)) && File.Exists(BackupPath(directory)), "crash left only the recoverable own backup");
            using (UpdateMaintenance maintenance = new UpdateMaintenance(directory)) { maintenance.Pause(); }
            Check(File.ReadAllBytes(ManifestPath(directory)).SequenceEqual(old) && !File.Exists(BackupPath(directory)), "new installer is not blocked by a dead process or stale file lease");
        });
        Run("Native lifecycle closes only private exact-path child clients and leaves service and sibling lookalikes alive", delegate
        {
            string directory = NewDirectory(), sibling = NewDirectory();
            string self = Assembly.GetExecutingAssembly().Location;
            List<Process> children = new List<Process>();
            try
            {
                foreach (string name in new[] { "BrowserGuard.exe", "BrowserGuardBridge.exe", "BrowserGuardUpdate.exe", "BrowserGuardService.exe" })
                { string path = Path.Combine(directory, name); File.Copy(self, path); children.Add(Start(path, "--idle-probe")); }
                string other = Path.Combine(sibling, "BrowserGuard.exe"); File.Copy(self, other); children.Add(Start(other, "--idle-probe"));
                Check(children.All(child => !child.HasExited), "private fixtures are running");
                bool sawGui = new UpdateProcessLifecycle(directory).StopClients();
                Check(sawGui, "exact current-session GUI is detected");
                Check(children.Take(3).All(child => child.WaitForExit(1000)), "all three exact own client paths stopped");
                Check(!children[3].HasExited, "service is controlled by SCM, never this process closer");
                Check(!children[4].HasExited, "same filename in another installation is untouched");
            }
            finally
            {
                foreach (Process child in children)
                {
                    try { if (!child.HasExited) { child.Kill(); child.WaitForExit(3000); } } catch { }
                    child.Dispose();
                }
            }
        });
        Console.WriteLine("RESULT: " + passed + " passed; " + failed + " failed. Private temporary files and own idle children only; no SCM/registry/firewall changes.");
        return failed == 0 ? 0 : 1;
    }
    private static Process Start(string path, string arguments)
    {
        return Process.Start(new ProcessStartInfo(path, arguments) { UseShellExecute = false, CreateNoWindow = true, WindowStyle = ProcessWindowStyle.Hidden });
    }
    private static string NewDirectory() { string path = Path.Combine(root, Guid.NewGuid().ToString("N")); Directory.CreateDirectory(path); return path; }
    private static string ManifestPath(string directory) { return Path.Combine(directory, BrowserBridgeInfo.NativeManifestName); }
    private static string BackupPath(string directory) { return Path.Combine(directory, BrowserBridgeInfo.BackupManifestName); }
    private static string Escape(string value) { return value.Replace("\\", "\\\\").Replace("\"", "\\\""); }
    private static byte[] Json(string directory, string description)
    {
        return Encoding.UTF8.GetBytes("{\"name\":\"" + BrowserBridgeInfo.HostName + "\",\"description\":\"" + description + "\",\"path\":\"" + Escape(Path.Combine(directory, "BrowserGuardBridge.exe")) +
            "\",\"type\":\"stdio\",\"allowed_origins\":[\"" + BrowserBridgeInfo.AllowedOrigin + "\"]}");
    }
    private static void Run(string name, Action test)
    {
        try { test(); passed++; Console.WriteLine("PASS " + name); }
        catch (Exception error) { failed++; Console.WriteLine("FAIL " + name + ": " + error.GetType().Name + " " + error.Message); }
    }
    private static void Check(bool success, string message) { if (!success) throw new Exception(message); }
    private static void Throws(Action test, string message) { try { test(); } catch { return; } throw new Exception(message); }
}
