using System;
using System.IO;
using System.Runtime.InteropServices;
using BrowserGuardFirewall;
internal static class NativeRuleRegression
{
    public static int Main(string[] args)
    {
        bool tryStore = args.Length == 1 && args[0] == "--validate-store";
        int failures = 0;
        foreach (bool oldBehavior in new[] { false, true })
        {
            object policyObject = null;
            object instance = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule", true));
            string name = "BrowserGuardFirewall.Test.Regression." + Guid.NewGuid().ToString("N");
            bool added = false;
            try
            {
                WindowsFirewallBackend.ConfigureProgramRule(instance, name, "BrowserGuardFirewall.Test.Regression",
                    Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "BrowserGuardProbe.exe"), false);
                dynamic rule = instance;
                if (oldBehavior) rule.ServiceName = "";
                if ((bool)rule.Enabled || (int)rule.Protocol != 256 || (int)rule.Action != 0 || (int)rule.Direction != 2)
                    throw new Exception("Unexpected program rule properties.");
                if (tryStore)
                {
                    policyObject = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", true));
                    dynamic policy = policyObject;
                    try
                    {
                        policy.Rules.Add(rule); added = true;
                        if (oldBehavior) throw new Exception("Old empty-ServiceName rule unexpectedly accepted.");
                        Console.WriteLine("PASS corrected production rule saved DISABLED.");
                    }
                    catch (Exception error)
                    {
                        if (!oldBehavior && error.HResult == unchecked((int)0x80070005))
                            Console.WriteLine("PASS corrected production rule passed validation; persistence requires administrator (E_ACCESSDENIED).");
                        else if (oldBehavior && error.HResult == unchecked((int)0x80070057))
                            Console.WriteLine("PASS original error reproduced: empty ServiceName -> E_INVALIDARG.");
                        else throw;
                    }
                }
                else Console.WriteLine("PASS detached " + (oldBehavior ? "original" : "corrected production") + " rule; no persistence attempted.");
            }
            catch (Exception error) { failures++; Console.WriteLine("FAIL 0x" + error.HResult.ToString("X8") + " " + error.Message); }
            finally
            {
                if (added) { dynamic policy = policyObject; policy.Rules.Remove(name); Console.WriteLine("Disabled test rule removed."); }
                Marshal.FinalReleaseComObject(instance);
                if (policyObject != null) Marshal.FinalReleaseComObject(policyObject);
            }
        }
        return failures == 0 ? 0 : 1;
    }
}
