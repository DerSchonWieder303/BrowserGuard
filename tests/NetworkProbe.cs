using System;
using System.Net.Sockets;
internal static class NetworkProbe
{
    public static int Main(string[] args)
    {
        if (args.Length != 1) return 3;
        try
        {
            using (TcpClient client = new TcpClient())
            {
                var task = client.ConnectAsync(args[0], 443);
                if (!task.Wait(4000)) return 2;
                return client.Connected ? 0 : 2;
            }
        }
        catch { return 2; }
    }
}
