using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Threading;
using BrowserGuardFirewall;

// Interactive native-messaging frames -> real loopback portal -> fake service.
// Never changes Windows Firewall, a browser profile, registry, or desktop locks.
internal static class NativeBridgeIntegrationTests
{
    private const string Pin = "842951";
    private static int passed, failed;
    private static string assetDirectory;

    [DataContract] private sealed class NativeReply
    {
        [DataMember(Name = "id")] public string Id { get; set; }
        [DataMember(Name = "ok")] public bool Ok { get; set; }
        [DataMember(Name = "error")] public string Error { get; set; }
        [DataMember(Name = "protocol")] public int Protocol { get; set; }
        [DataMember(Name = "configured")] public bool Configured { get; set; }
        [DataMember(Name = "locked")] public bool Locked { get; set; }
        [DataMember(Name = "healthy")] public bool Healthy { get; set; }
        [DataMember(Name = "protectedBrowser")] public bool ProtectedBrowser { get; set; }
        [DataMember(Name = "portalUrl")] public string PortalUrl { get; set; }
    }

    private sealed class BlockingBytes : Stream
    {
        private readonly BlockingCollection<byte> bytes = new BlockingCollection<byte>();
        public override bool CanRead { get { return true; } }
        public override bool CanWrite { get { return true; } }
        public override bool CanSeek { get { return false; } }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position { get { throw new NotSupportedException(); } set { throw new NotSupportedException(); } }
        public void Complete() { if (!bytes.IsAddingCompleted) bytes.CompleteAdding(); }
        public override int Read(byte[] buffer, int offset, int count)
        {
            if (count == 0) return 0;
            byte first;
            if (!bytes.TryTake(out first, 10000))
            {
                if (bytes.IsCompleted) return 0;
                throw new TimeoutException("Native test stream timed out");
            }
            buffer[offset] = first; int read = 1;
            while (read < count && bytes.TryTake(out first)) buffer[offset + read++] = first;
            return read;
        }
        public override void Write(byte[] buffer, int offset, int count) { for (int i = 0; i < count; i++) bytes.Add(buffer[offset + i]); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) { throw new NotSupportedException(); }
        public override void SetLength(long value) { throw new NotSupportedException(); }
        protected override void Dispose(bool disposing) { if (disposing) Complete(); base.Dispose(disposing); }
    }

    private sealed class FakeGateway
    {
        private readonly object sync = new object();
        public bool Configured = true, Healthy = true, Locked = true, Protected = true;
        public bool Unavailable;
        public int UnlockCalls;
        private string mode;
        public void SimulateWindowsLock() { lock (sync) { Locked = true; mode = null; } }
        public Reply Call(Request request)
        {
            lock (sync)
            {
                if (Unavailable) return new Reply { Ok = false, Error = "Test service unavailable" };
                if (request.Command == "unlock")
                {
                    UnlockCalls++;
                    if (request.Pin != Pin) return new Reply { Ok = false, Error = "Test PIN rejected", Status = Snapshot() };
                    Locked = false; mode = request.Mode ?? "timed";
                }
                else if (request.Command == "lock") { Locked = true; mode = null; }
                else if (request.Command != "status") throw new Exception("Unexpected gateway command: " + request.Command);
                return new Reply { Ok = true, Status = Snapshot() };
            }
        }
        private GuardStatus Snapshot()
        {
            return new GuardStatus { Configured = Configured, Healthy = Healthy, Locked = Locked, UnlockMode = mode,
                ExpiresUtc = !Locked && mode == "timed" ? DateTime.UtcNow.AddMinutes(5).ToString("o") : null,
                Browsers = Protected ? new[] { Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "msedge.exe") } : new string[0],
                Message = Locked ? "Test locked" : "Test unlocked" };
        }
    }

    private sealed class RealPortal : INativeBrowserPortal
    {
        private readonly BrowserPinServer server;
        public bool Disposed;
        public string Url { get { return server.Url; } }
        public RealPortal(FakeGateway gateway) { server = new BrowserPinServer(gateway.Call, assetDirectory); }
        public void Start() { server.Start(); }
        public void Dispose() { Disposed = true; server.Dispose(); }
    }
    private sealed class InvalidPortal : INativeBrowserPortal
    {
        public string Value;
        public bool Disposed;
        public string Url { get { return Value; } }
        public void Start() { }
        public void Dispose() { Disposed = true; }
    }

    private sealed class NativeConnection : IDisposable
    {
        public readonly BlockingBytes Input = new BlockingBytes(), Output = new BlockingBytes();
        private readonly Thread host;
        public Exception HostError;
        public NativeConnection(Func<Request, Reply> gateway, Func<INativeBrowserPortal> createPortal)
        {
            host = new Thread(delegate()
            {
                try { NativeBrowserHost.Run(Input, Output, gateway, createPortal); }
                catch (Exception error) { HostError = error; }
                finally { Output.Complete(); }
            }) { IsBackground = true };
            host.Start();
        }
        public NativeReply Send(string json)
        {
            byte[] body = Encoding.UTF8.GetBytes(json), prefix = BitConverter.GetBytes(body.Length);
            Input.Write(prefix, 0, prefix.Length); Input.Write(body, 0, body.Length); Input.Flush();
            return ReadReply(Output);
        }
        public void CloseInput() { Input.Complete(); }
        public bool WaitForExit() { return host.Join(10000); }
        public void Dispose() { CloseInput(); if (!WaitForExit()) throw new Exception("Native host failed to close after EOF"); Input.Dispose(); Output.Dispose(); }
    }

    public static int Main(string[] args)
    {
        assetDirectory = args.Length > 0 ? Path.GetFullPath(args[0]) : Path.Combine(Directory.GetCurrentDirectory(), "portal");
        Run("Native status, real PIN portal, unlock, and simulated Windows relock work end to end", delegate
        {
            FakeGateway gateway = new FakeGateway(); RealPortal portal = null; int created = 0;
            using (NativeConnection native = new NativeConnection(gateway.Call, delegate { created++; portal = new RealPortal(gateway); return portal; }))
            {
                NativeReply locked = native.Send("{\"id\":\"status0\",\"command\":\"status\",\"browser\":\"edge\"}");
                Check(locked.Id == "status0" && locked.Ok && locked.Protocol == 1 && locked.Configured && locked.Healthy && locked.Locked && locked.ProtectedBrowser, "flat native locked status");
                Check(locked.PortalUrl == null && created == 0, "status does not create or expose a portal");
                NativeReply opened = native.Send("{\"id\":\"portal0\",\"command\":\"portal\",\"browser\":\"edge\"}");
                Check(opened.Id == "portal0" && opened.Ok && !String.IsNullOrEmpty(opened.PortalUrl) && created == 1, "portal request creates one server");
                Uri url = new Uri(opened.PortalUrl);
                Check(url.Scheme == "http" && url.Host == "127.0.0.1" && url.Fragment.StartsWith("#token=", StringComparison.Ordinal), "capability URL restricted to local portal");
                string initial = Http(url, "GET", "/api/status", null);
                Check(initial.Contains("\"locked\":true"), "real HTTP portal sees locked status");
                string unlocked = Http(url, "POST", "/api/unlock", "{\"pin\":\"842951\",\"minutes\":0,\"mode\":\"untilLock\"}");
                Check(unlocked.Contains("\"ok\":true") && unlocked.Contains("\"locked\":false") && gateway.UnlockCalls == 1, "correct PIN traverses HTTP only");
                NativeReply nativeUnlocked = native.Send("{\"id\":\"status1\",\"command\":\"status\",\"browser\":\"edge\"}");
                Check(nativeUnlocked.Ok && !nativeUnlocked.Locked && nativeUnlocked.PortalUrl == null, "native bridge observes service unlock without exposing URL in status");
                gateway.SimulateWindowsLock();
                Check(native.Send("{\"id\":\"status2\",\"command\":\"status\",\"browser\":\"edge\"}").Locked, "simulated Windows lock is visible to native bridge");
                Check(Http(url, "GET", "/api/status", null).Contains("\"locked\":true"), "existing PIN page sees relock");
                Check(native.Send("{\"id\":\"portal1\",\"command\":\"portal\",\"browser\":\"edge\"}").PortalUrl == opened.PortalUrl && created == 1, "one persistent native connection reuses its portal");
            }
            Check(portal != null && portal.Disposed, "native stdin EOF disposes the local server");
        });
        Run("Native commands cannot transport a PIN or mutate browser protection", delegate
        {
            FakeGateway gateway = new FakeGateway(); int created = 0;
            using (NativeConnection native = new NativeConnection(gateway.Call, delegate { created++; return new RealPortal(gateway); }))
            {
                foreach (string command in new[] { "unlock", "lock", "setup", "changePin", "setBrowsers" })
                {
                    NativeReply reply = native.Send("{\"id\":\"forbidden\",\"command\":\"" + command + "\",\"pin\":\"842951\",\"browser\":\"edge\"}");
                    Check(!reply.Ok && reply.PortalUrl == null, "native mutation rejected: " + command);
                }
                Check(gateway.UnlockCalls == 0 && gateway.Locked && created == 0, "read-only bridge never forwards forbidden actions");
            }
        });
        Run("Unconfigured, unhealthy, unprotected, and unavailable states never expose a portal", delegate
        {
            foreach (int state in new[] { 0, 1, 2, 3 })
            {
                FakeGateway gateway = new FakeGateway();
                if (state == 0) gateway.Configured = false;
                if (state == 1) gateway.Healthy = false;
                if (state == 2) gateway.Protected = false;
                if (state == 3) gateway.Unavailable = true;
                int created = 0;
                using (NativeConnection native = new NativeConnection(gateway.Call, delegate { created++; return new RealPortal(gateway); }))
                {
                    NativeReply reply = native.Send("{\"id\":\"gate\",\"command\":\"portal\",\"browser\":\"edge\"}");
                    Check(!reply.Ok && reply.PortalUrl == null && created == 0, "unsafe service status does not launch portal: " + state);
                }
            }
        });
        Run("Portal capabilities from foreign origins or missing tokens are rejected", delegate
        {
            foreach (string badUrl in new[] { "https://evil.test/#token=abc", "http://localhost:5000/#token=abc", "http://127.0.0.1:5000/", "http://127.0.0.1:5000/other#token=abc", "http://127.0.0.1:5000/#token=" })
            {
                FakeGateway gateway = new FakeGateway(); InvalidPortal portal = new InvalidPortal { Value = badUrl };
                using (NativeConnection native = new NativeConnection(gateway.Call, delegate { return portal; }))
                {
                    NativeReply reply = native.Send("{\"id\":\"badurl\",\"command\":\"portal\",\"browser\":\"edge\"}");
                    Check(!reply.Ok && reply.PortalUrl == null, "invalid portal URL not returned");
                }
                Check(portal.Disposed, "invalid portal disposed");
            }
        });
        Run("Invalid browser identifiers do not start a portal", delegate
        {
            FakeGateway gateway = new FakeGateway(); int created = 0;
            using (NativeConnection native = new NativeConnection(gateway.Call, delegate { created++; return new RealPortal(gateway); }))
            {
                foreach (string browser in new[] { "", "firefox", "edge.exe", "https://evil.test" })
                {
                    NativeReply reply = native.Send("{\"id\":\"browser\",\"command\":\"portal\",\"browser\":\"" + browser + "\"}");
                    Check(!reply.Ok && reply.PortalUrl == null, "unsupported browser rejected");
                }
                Check(created == 0, "invalid identifiers never create local servers");
            }
        });
        Run("Native origin and framing reject foreign callers, oversized messages, and malformed JSON", delegate
        {
            Check(NativeBrowserHost.IsAllowedOrigin("chrome-extension://" + BrowserBridgeInfo.ExtensionId + "/"), "registered extension origin accepted");
            foreach (string origin in new[] { "", "https://evil.test/", "chrome-extension://otherextension/", "chrome-extension://" + BrowserBridgeInfo.ExtensionId, "chrome-extension://" + BrowserBridgeInfo.ExtensionId + "/extra" })
                Check(!NativeBrowserHost.IsAllowedOrigin(origin), "nonexact origin rejected");
            List<byte[]> invalidFrames = new List<byte[]>();
            foreach (int length in new[] { 0, 1, NativeBrowserHost.MaximumMessageBytes + 1, Int32.MaxValue }) invalidFrames.Add(BitConverter.GetBytes(length));
            invalidFrames.Add(new byte[] { 3, 0, 0 });
            invalidFrames.Add(new byte[] { 20, 0, 0, 0, 123, 125 });
            foreach (byte[] body in new[] { Encoding.UTF8.GetBytes("[]"), Encoding.UTF8.GetBytes("{} {}"), new byte[] { 123, 255, 125 } })
            {
                using (MemoryStream frame = new MemoryStream())
                { byte[] header = BitConverter.GetBytes(body.Length); frame.Write(header, 0, 4); frame.Write(body, 0, body.Length); invalidFrames.Add(frame.ToArray()); }
            }
            foreach (byte[] frame in invalidFrames)
            {
                int gatewayCalls = 0;
                using (MemoryStream input = new MemoryStream(frame))
                using (MemoryStream output = new MemoryStream())
                {
                    NativeBrowserHost.Run(input, output, delegate(Request request) { gatewayCalls++; return new Reply { Ok = false }; },
                        delegate { throw new Exception("Malformed frames may not create a portal"); });
                    output.Position = 0; NativeReply reply = ReadReply(output);
                    Check(!reply.Ok && reply.PortalUrl == null && gatewayCalls == 0, "malformed input is rejected before service access");
                    Check(output.Position == output.Length, "stdout contains exactly one framed error reply");
                }
            }
        });
        Console.WriteLine("RESULT: " + passed + " passed; " + failed + " failed. Real loopback HTTP; fake service only; firewall untouched.");
        return failed == 0 ? 0 : 1;
    }

    private static NativeReply ReadReply(Stream stream)
    {
        byte[] prefix = ReadExact(stream, 4); int count = BitConverter.ToInt32(prefix, 0);
        Check(count > 0 && count <= 32768, "native response frame length");
        using (MemoryStream body = new MemoryStream(ReadExact(stream, count)))
            return (NativeReply)new DataContractJsonSerializer(typeof(NativeReply)).ReadObject(body);
    }
    private static byte[] ReadExact(Stream stream, int count)
    {
        byte[] bytes = new byte[count]; int offset = 0;
        while (offset < count) { int read = stream.Read(bytes, offset, count - offset); if (read == 0) throw new EndOfStreamException(); offset += read; }
        return bytes;
    }
    private static string Http(Uri url, string method, string target, string body)
    {
        string token = Uri.UnescapeDataString(url.Fragment.Substring("#token=".Length));
        string origin = url.GetLeftPart(UriPartial.Authority);
        string headers = method + " " + target + " HTTP/1.1\r\nHost: " + url.Authority + "\r\nConnection: close\r\nSec-Fetch-Site: same-origin\r\nX-BrowserGuard-Token: " + token + "\r\n";
        if (body != null) headers += "Origin: " + origin + "\r\nContent-Type: application/json\r\nContent-Length: " + Encoding.UTF8.GetByteCount(body) + "\r\n";
        using (TcpClient client = new TcpClient())
        {
            client.ReceiveTimeout = 5000; client.SendTimeout = 5000; client.Connect(IPAddress.Loopback, url.Port);
            using (NetworkStream stream = client.GetStream())
            {
                byte[] request = Encoding.UTF8.GetBytes(headers + "\r\n" + (body ?? "")); stream.Write(request, 0, request.Length); stream.Flush();
                using (MemoryStream response = new MemoryStream())
                {
                    byte[] buffer = new byte[4096]; int read;
                    while ((read = stream.Read(buffer, 0, buffer.Length)) > 0) response.Write(buffer, 0, read);
                    string result = Encoding.UTF8.GetString(response.ToArray());
                    Check(result.StartsWith("HTTP/1.1 200 ", StringComparison.Ordinal), "loopback portal request succeeded");
                    return result.Substring(result.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 4);
                }
            }
        }
    }
    private static void Run(string name, Action test)
    {
        try { test(); passed++; Console.WriteLine("PASS " + name); }
        catch (Exception error) { failed++; Console.WriteLine("FAIL " + name + ": " + error.GetType().Name + " " + error.Message); }
    }
    private static void Check(bool success, string message) { if (!success) throw new Exception(message); }
}
