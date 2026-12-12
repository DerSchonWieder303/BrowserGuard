using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using BrowserGuardFirewall;
internal static class SessionReadOnlyCheck
{
    [DllImport("wtsapi32.dll", EntryPoint = "WTSQuerySessionInformationW", SetLastError = true)]
    private static extern bool WTSQuerySessionInformation(IntPtr server, int session, int infoClass, out IntPtr data, out int size);
    [DllImport("wtsapi32.dll")] private static extern void WTSFreeMemory(IntPtr data);
    public static int Main()
    {
        int session = Process.GetCurrentProcess().SessionId;
        IntPtr data = IntPtr.Zero; int size;
        try
        {
            if (!WTSQuerySessionInformation(IntPtr.Zero, session, 25, out data, out size))
            { Console.WriteLine("WTS query denied/unavailable: " + Marshal.GetLastWin32Error()); return 2; }
            if (size < 20) return 3;
            int level = Marshal.ReadInt32(data, 0), observedSession = Marshal.ReadInt32(data, 8), state = Marshal.ReadInt32(data, 12), flags = Marshal.ReadInt32(data, 16);
            Console.WriteLine("Read-only WTS: level=" + level + ", sessionMatches=" + (observedSession == session) + ", state=" + state + ", flags=" + flags);
            bool expected = level == 1 && observedSession == session && state == 0 && flags == 1;
            bool actual = WindowsSessionGuard.QueryUnlockedActiveSession(session);
            Console.WriteLine("Production session query agrees: " + (expected == actual));
            Console.WriteLine("No Windows lock or firewall operation performed.");
            return expected == actual ? 0 : 1;
        }
        finally { if (data != IntPtr.Zero) WTSFreeMemory(data); }
    }
}
