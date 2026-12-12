using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Principal;
using BrowserGuardFirewall;
internal static class LiveFirewallTest
{
    private static string RunProbe(string path)
    {
        using (var child = Process.Start(new ProcessStartInfo(path, "1.1.1.1") { UseShellExecute = false, CreateNoWindow = true }))
        {
            if (!child.WaitForExit(6000)) { child.Kill(); return "TIMEOUT"; }
            return child.ExitCode == 0 ? "CONNECTED" : "BLOCKED";
        }
    }
    private static string[] Snapshot()
    {
        dynamic policy = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2"));
        var result = new List<string>();
        foreach (dynamic rule in policy.Rules)
            result.Add(String.Join("|", new string[] { (string)rule.Name, (string)rule.Grouping, (string)rule.ApplicationName, Convert.ToString(rule.Enabled), Convert.ToString(rule.Action), Convert.ToString(rule.Direction), Convert.ToString(rule.Profiles) }));
        return result.OrderBy(x => x, StringComparer.Ordinal).ToArray();
    }
    public static int Main(string[] args)
    {
        if (args.Length != 1 || !File.Exists(args[0])) { Console.WriteLine("Probe path required."); return 3; }
        if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)) { Console.WriteLine("Administrator token required for isolated firewall test."); return 5; }
        string probe = Path.GetFullPath(args[0]);
        if (!String.Equals(Path.GetFileName(probe), "BrowserGuardProbe.exe", StringComparison.Ordinal)) return 3;
        string group = "BrowserGuardFirewall.Test." + Guid.NewGuid().ToString("N");
        var backend = new WindowsFirewallBackend(group, group + ":");
        string[] previous = Snapshot();
        bool passed = false;
        try
        {
            backend.VerifyAvailable();
            string baseline = RunProbe(probe); Console.WriteLine("Baseline: " + baseline);
            if (baseline != "CONNECTED") { Console.WriteLine("No direct TCP/443 baseline available; live assertion skipped before rule creation."); return 6; }
            backend.ApplyLocked(new[] { probe }); backend.VerifyLocked(new[] { probe });
            string blocked = RunProbe(probe); Console.WriteLine("Rule enabled: " + blocked);
            if (blocked != "BLOCKED") throw new Exception("Probe was not blocked.");
            backend.ApplyUnlocked(new[] { probe }); backend.VerifyUnlocked(new[] { probe });
            string unlocked = RunProbe(probe); Console.WriteLine("Rule disabled: " + unlocked);
            if (unlocked != "CONNECTED") throw new Exception("Probe was not unlocked.");
            backend.ApplyLocked(new[] { probe }); backend.VerifyLocked(new[] { probe });
            string relocked = RunProbe(probe); Console.WriteLine("Rule re-enabled: " + relocked);
            if (relocked != "BLOCKED") throw new Exception("Probe was not reblocked.");
            passed = true;
        }
        catch (Exception error) { Console.WriteLine("FAIL: " + error.Message); }
        finally
        {
            try { backend.RemoveManagedRules(); Console.WriteLine("Temporary group removed: " + group); }
            catch (Exception error) { Console.WriteLine("CLEANUP FAILED " + group + ": " + error.Message); passed = false; }
        }
        if (!previous.SequenceEqual(Snapshot())) { Console.WriteLine("FAIL: firewall rule snapshot differs after cleanup."); passed = false; }
        else Console.WriteLine("Existing rules unchanged after cleanup.");
        Console.WriteLine(passed ? "LIVE TEST PASS" : "LIVE TEST FAIL");
        return passed ? 0 : 1;
    }
}
