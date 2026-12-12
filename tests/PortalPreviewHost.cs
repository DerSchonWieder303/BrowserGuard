using System;
using System.IO;
using System.Threading;
using BrowserGuardFirewall;
internal static class PortalPreviewHost
{
    private static bool locked = true;
    private static string expires;
    private static string unlockMode;
    private static readonly object sync = new object();
    private static Reply Preview(Request request)
    {
        lock (sync)
        {
            bool ok = true; string error = null;
            if (request.Command == "unlock")
            {
                if (request.Pin != "123456") { ok = false; error = "Die PIN ist falsch. (Prüfmodus)"; }
                else
                {
                    locked = false;
                    unlockMode = request.Mode ?? "timed";
                    expires = unlockMode == "untilLock" ? null : DateTime.UtcNow.AddMinutes(request.Minutes).ToString("o");
                }
            }
            else if (request.Command == "lock") { locked = true; expires = null; unlockMode = null; }
            else if (request.Command != "status") { ok = false; error = "Nur Prüfmodus."; }
            return new Reply { Ok = ok, Error = error, Status = new GuardStatus { Configured = true, Healthy = true,
                Locked = locked, ExpiresUtc = expires, UnlockMode = unlockMode, Browsers = new string[0], Message = "Nur Prüfmodus; keine Firewalländerungen." } };
        }
    }
    public static int Main(string[] args)
    {
        if (args.Length != 3) return 2;
        using (BrowserPinServer server = new BrowserPinServer(Preview, args[0]))
        {
            server.Start(); File.WriteAllText(args[1], server.Url);
            DateTime end = DateTime.UtcNow.AddMinutes(15);
            while (!File.Exists(args[2]) && DateTime.UtcNow < end) Thread.Sleep(150);
        }
        return 0;
    }
}
