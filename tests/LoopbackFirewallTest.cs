using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;
using BrowserGuardFirewall;

// Optional elevated integration check. Only an independently compiled probe in
// this test's own directory is blocked. No browser, profile defaults, services,
// or pre-existing firewall rules are changed. Missing prerequisites are SKIP.
internal static class LoopbackFirewallTest
{
    private sealed class EchoServer : IDisposable
    {
        private readonly TcpListener listener = new TcpListener(IPAddress.Loopback, 0);
        private readonly Thread thread;
        private volatile bool stopping;
        public int Port { get { return ((IPEndPoint)listener.LocalEndpoint).Port; } }
        public EchoServer()
        {
            listener.Start(4);
            thread = new Thread(delegate()
            {
                while (!stopping)
                {
                    try
                    {
                        using (TcpClient client = listener.AcceptTcpClient())
                        {
                            client.ReceiveTimeout = 2000; client.SendTimeout = 2000;
                            using (NetworkStream stream = client.GetStream())
                                if (stream.ReadByte() == 0x42) { stream.WriteByte(0x4f); stream.Flush(); }
                        }
                    }
                    catch { if (!stopping) Thread.Sleep(20); }
                }
            }) { IsBackground = true };
            thread.Start();
        }
        public void Dispose() { stopping = true; listener.Stop(); thread.Join(3000); }
    }

    public static int Main(string[] args)
    {
        if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
        { Console.WriteLine("SKIP LoopbackFirewallTest: token is not elevated; no firewall rule was created."); return 0; }
        string expected = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "BrowserGuardLoopbackProbe.exe"));
        if (args.Length != 1 || !String.Equals(Path.GetFullPath(args[0]), expected, StringComparison.OrdinalIgnoreCase) || !File.Exists(expected))
        { Console.WriteLine("FAIL LoopbackFirewallTest: compile BrowserGuardLoopbackProbe.exe beside this test; arbitrary paths are refused."); return 3; }
        string group = "BrowserGuardFirewall.Test.Loopback." + Guid.NewGuid().ToString("N");
        WindowsFirewallBackend backend = new WindowsFirewallBackend(group, group + ":");
        string[] before;
        try { backend.VerifyAvailable(); before = Snapshot(); }
        catch (Exception error)
        { Console.WriteLine("SKIP LoopbackFirewallTest: Windows Firewall prerequisites unavailable: " + error.Message + "; no rule created."); return 0; }
        bool passed = false, skip = false, touched = false, cleaned = false;
        try
        {
            using (EchoServer server = new EchoServer())
            {
                if (!Probe(expected, server.Port))
                { Console.WriteLine("SKIP LoopbackFirewallTest: isolated TCP loopback baseline failed before any rule was created."); return 0; }
                Console.WriteLine("PASS isolated probe TCP/loopback baseline.");
                touched = true;
                backend.ApplyLocked(new[] { expected }); backend.VerifyLocked(new[] { expected });
                if (!Probe(expected, server.Port)) throw new Exception("Loopback traffic was blocked by the exact production-style outbound block rule.");
                Console.WriteLine("PASS isolated loopback roundtrip while own probe's outbound '*' block rule is enabled.");
                backend.ApplyUnlocked(new[] { expected }); backend.VerifyUnlocked(new[] { expected });
                if (!Probe(expected, server.Port)) throw new Exception("Probe failed after its own rule was disabled.");
                Console.WriteLine("PASS isolated loopback roundtrip after disabling only the temporary probe rule.");
                passed = true;
            }
        }
        catch (Exception error)
        {
            if (error.HResult == unchecked((int)0x80070005))
            { skip = true; Console.WriteLine("SKIP LoopbackFirewallTest: Windows denied temporary test-rule access despite an elevated token."); }
            else Console.WriteLine("FAIL LoopbackFirewallTest: " + error.Message);
        }
        finally
        {
            if (touched)
            {
                try { backend.RemoveManagedRules(); cleaned = true; Console.WriteLine("Temporary own probe group removed."); }
                catch (Exception error) { Console.WriteLine("FAIL temporary-rule cleanup: " + error.Message + "; group=" + group); }
            }
            else cleaned = true;
        }
        bool unchanged;
        try { unchanged = before.SequenceEqual(Snapshot()); }
        catch (Exception error) { unchanged = false; Console.WriteLine("FAIL post-test snapshot: " + error.Message); }
        if (!unchanged) Console.WriteLine("FAIL firewall rule snapshot differs after cleanup; no existing rules were restored or overwritten by this test.");
        else Console.WriteLine("PASS existing firewall rule snapshot unchanged after cleanup.");
        if (!cleaned || !unchanged) return 1;
        if (skip) return 0;
        Console.WriteLine(passed ? "LIVE LOOPBACK PASS (own Win32 probe only; not a real browser E2E)." : "LIVE LOOPBACK FAIL.");
        return passed ? 0 : 1;
    }

    private static bool Probe(string path, int port)
    {
        using (Process child = Process.Start(new ProcessStartInfo(path, port.ToString(System.Globalization.CultureInfo.InvariantCulture))
        { UseShellExecute = false, CreateNoWindow = true, WindowStyle = ProcessWindowStyle.Hidden }))
        {
            if (!child.WaitForExit(7000)) { child.Kill(); child.WaitForExit(2000); return false; }
            return child.ExitCode == 0;
        }
    }
    private static string[] Snapshot()
    {
        object policyObject = null, rulesObject = null, enumerator = null;
        List<string> result = new List<string>();
        try
        {
            policyObject = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", true));
            dynamic policy = policyObject; rulesObject = policy.Rules;
            enumerator = ((INativeFirewallRules)rulesObject).NewEnum;
            IVariantEnum native = (IVariantEnum)enumerator;
            object[] values = new object[1]; int code;
            while ((code = native.Next(1, values, IntPtr.Zero)) == 0)
            {
                object instance = values[0]; values[0] = null;
                try
                {
                    dynamic rule = instance;
                    result.Add(String.Join("\u001f", new[] { Convert.ToString(rule.Name), Convert.ToString(rule.Grouping), Convert.ToString(rule.ApplicationName),
                        Convert.ToString(rule.ServiceName), Convert.ToString(rule.Enabled), Convert.ToString(rule.Action), Convert.ToString(rule.Direction),
                        Convert.ToString(rule.Protocol), Convert.ToString(rule.Profiles), Convert.ToString(rule.LocalAddresses), Convert.ToString(rule.RemoteAddresses),
                        Convert.ToString(rule.InterfaceTypes) }));
                }
                finally { Release(instance); }
            }
            if (code != 1) Marshal.ThrowExceptionForHR(code);
            return result.OrderBy(value => value, StringComparer.Ordinal).ToArray();
        }
        finally { Release(enumerator); Release(rulesObject); Release(policyObject); }
    }
    private static void Release(object value) { if (value != null && Marshal.IsComObject(value)) Marshal.FinalReleaseComObject(value); }
}
