using System;
using BrowserGuardFirewall;
internal static class ReadOnlyFirewallCheck
{
    public static int Main()
    {
        try
        {
            var backend = new WindowsFirewallBackend();
            Console.WriteLine("Existing managed rules: " + backend.GetManagedBrowserPaths().Length);
            backend.VerifyAvailable();
            Console.WriteLine("Firewall COM availability and all profiles: PASS (read only)");
            string edge = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe";
            if (System.IO.File.Exists(edge))
            {
                BrowserPathValidator.Validate(edge);
                Console.WriteLine("Installed Edge path and publisher signature validation: PASS (read only)");
            }
            return 0;
        }
        catch (Exception error) { Console.WriteLine(error.ToString()); return 1; }
    }
}
