using System;
using System.Net;
using System.Net.Sockets;
internal static class LoopbackProbe
{
    public static int Main(string[] args)
    {
        int port;
        if (args.Length != 1 || !Int32.TryParse(args[0], out port) || port < 1 || port > 65535) return 3;
        try
        {
            using (TcpClient client = new TcpClient())
            {
                client.ReceiveTimeout = 3000; client.SendTimeout = 3000;
                var connection = client.ConnectAsync(IPAddress.Loopback, port);
                if (!connection.Wait(3000) || !client.Connected) return 2;
                using (NetworkStream stream = client.GetStream())
                {
                    stream.WriteByte(0x42); stream.Flush();
                    return stream.ReadByte() == 0x4f ? 0 : 2;
                }
            }
        }
        catch { return 2; }
    }
}
