using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using BrowserGuardFirewall;

// Socket-level tests against the actual loopback portal. The gateway is a fake;
// no service installation, Windows Firewall access, or browser profile is used.
internal static class WebPortalTests
{
    private static int passed, failed;
    private static readonly List<Request> calls = new List<Request>();
    private static readonly object sync = new object();
    private static int port;
    private static string origin, token;

    private sealed class Response
    {
        public int Status;
        public string Headers;
        public string Body;
    }

    private static Reply FakeGateway(Request request)
    {
        lock (sync) { calls.Add(new Request { Command = request.Command, Pin = request.Pin, NewPin = request.NewPin,
            Minutes = request.Minutes, Mode = request.Mode, Paths = request.Paths == null ? null : (string[])request.Paths.Clone() }); }
        return new Reply
        {
            Ok = true,
            Status = new GuardStatus
            {
                Configured = true, Healthy = true, Locked = request.Command != "unlock",
                UnlockMode = request.Command == "unlock" ? (request.Mode ?? "timed") : null,
                ExpiresUtc = request.Command == "unlock" && request.Mode != "untilLock" ? DateTime.UtcNow.AddMinutes(request.Minutes).ToString("o") : null,
                Browsers = new string[] { @"C:\Program Files\Browser\browser.exe" }, Message = "Teststatus"
            }
        };
    }

    public static int Main(string[] args)
    {
        using (BrowserPinServer server = args.Length > 0 ? new BrowserPinServer(FakeGateway, args[0]) : new BrowserPinServer(FakeGateway))
        {
            server.Start();
            Uri url = new Uri(server.Url);
            Check(url.Host == "127.0.0.1" && url.Scheme == "http", "portal binds to numeric IPv4 loopback");
            port = url.Port; origin = url.GetLeftPart(UriPartial.Authority);
            token = Uri.UnescapeDataString(url.Fragment.TrimStart('#'));
            if (token.StartsWith("token=", StringComparison.Ordinal)) token = token.Substring(6);
            Check(token.Length >= 22, "capability has at least 128 bits encoded");
            Run("Landing page is local, non-cacheable, and cannot be framed", delegate
            {
                Response page = Send("GET", "/", null, false, false);
                Check(page.Status == 200 && page.Body.IndexOf("Browser", StringComparison.OrdinalIgnoreCase) >= 0, "landing page renders");
                Check(page.Headers.IndexOf("no-store", StringComparison.OrdinalIgnoreCase) >= 0, "do not cache UI or PIN state");
                Check(page.Headers.IndexOf("Content-Security-Policy:", StringComparison.OrdinalIgnoreCase) >= 0, "CSP present");
                Check(page.Headers.IndexOf("frame-ancestors 'none'", StringComparison.OrdinalIgnoreCase) >= 0, "clickjacking protection");
                Check(page.Headers.IndexOf("nosniff", StringComparison.OrdinalIgnoreCase) >= 0, "MIME sniffing forbidden");
                Check(page.Headers.IndexOf("Access-Control-Allow-Origin", StringComparison.OrdinalIgnoreCase) < 0, "no CORS grant");
                Check(!page.Body.Contains(token), "GET HTML must not reveal capability");
            });
            Run("Status requires the capability, including when Origin is absent on normal GET", delegate
            {
                int before = CallCount();
                Check(Send("GET", "/api/status", null, false, false).Status >= 400, "status without token is denied");
                Check(CallCount() == before, "unauthorized status cannot reach service");
                Response state = Send("GET", "/api/status", null, true, false);
                Check(state.Status == 200 && CallCount() == before + 1, "normal same-origin GET without Origin is accepted");
            });
            Run("A valid same-origin POST maps only to unlock and never echoes the PIN", delegate
            {
                int before = CallCount();
                Response reply = Send("POST", "/api/unlock", "{\"pin\":\"842951\",\"minutes\":5,\"Command\":\"setup\",\"Paths\":[\"C:\\\\wrong.exe\"]}", true, true);
                Check(reply.Status == 200 && CallCount() == before + 1, "authorized unlock reaches gateway");
                Request forwarded = LastCall();
                Check(forwarded.Command == "unlock" && forwarded.Pin == "842951" && forwarded.Minutes == 5, "endpoint fixes the command and validated fields");
                Check(forwarded.Paths == null && forwarded.NewPin == null, "extra configuration fields cannot be forwarded");
                Check(!reply.Body.Contains("842951") && !reply.Body.Contains(token), "no secret in response");
            });
            Run("Unsafe requests without Origin, with foreign Origin, or wrong token cannot mutate", delegate
            {
                int before = CallCount();
                Check(Send("POST", "/api/unlock", "{\"pin\":\"842951\",\"minutes\":5}", true, false).Status >= 400, "POST without Origin is rejected");
                Check(SendRaw("POST /api/unlock HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nOrigin: https://evil.test\r\nSec-Fetch-Site: cross-site\r\nX-BrowserGuard-Token: " + token + "\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").Status >= 400, "foreign Origin is rejected even with token");
                Check(SendRaw("POST /api/lock HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nOrigin: " + origin + "\r\nSec-Fetch-Site: same-origin\r\nX-BrowserGuard-Token: wrong-token\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").Status >= 400, "wrong token is rejected");
                Check(CallCount() == before, "no forbidden mutation reaches service");
            });
            Run("Until-lock mode reaches the service without a fabricated timer or session identifier", delegate
            {
                int before = CallCount();
                Response reply = Send("POST", "/api/unlock", "{\"pin\":\"842951\",\"minutes\":0,\"mode\":\"untilLock\",\"ClientSessionId\":99}", true, true);
                Check(reply.Status == 200 && CallCount() == before + 1, "authorized until-lock request reaches gateway");
                Request forwarded = LastCall();
                Check(forwarded.Command == "unlock" && forwarded.Mode == "untilLock" && forwarded.Minutes == 0, "until-lock mode is explicit");
                Check(reply.Body.Contains("\"unlockMode\":\"untilLock\"") && reply.Body.Contains("\"expiresUtc\":null"), "status represents until-lock without deadline");
                Check(!reply.Body.Contains("842951"), "no PIN in result");
                Check(Send("POST", "/api/unlock", "{\"pin\":\"842951\",\"minutes\":5,\"mode\":\"untilLock\"}", true, true).Status >= 400, "contradictory time rejected");
                Check(Send("POST", "/api/unlock", "{\"pin\":\"842951\",\"minutes\":0,\"mode\":\"forever\"}", true, true).Status >= 400, "unrecognized mode rejected");
                Check(CallCount() == before + 1, "invalid modes never reach gateway");
            });
            Run("DNS rebinding, duplicate Host, and ambiguous framing are rejected", delegate
            {
                int before = CallCount();
                string capability = "X-BrowserGuard-Token: " + token + "\r\nSec-Fetch-Site: same-origin\r\n";
                Check(Rejected("GET /api/status HTTP/1.1\r\nHost: evil.test:" + port + "\r\n" + capability + "\r\n"), "foreign Host");
                Check(Rejected("GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nHost: evil.test\r\n" + capability + "\r\n"), "duplicate Host");
                Check(Rejected("POST /api/lock HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nOrigin: " + origin + "\r\n" + capability + "Content-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 20\r\n\r\n{}"), "duplicate Content-Length");
                Check(Rejected("POST /api/lock HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nOrigin: " + origin + "\r\n" + capability + "Transfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}"), "ambiguous chunked framing");
                Check(CallCount() == before, "ambiguous requests cannot reach service");
            });
            Run("GET mutation, admin routes, and oversized JSON cannot reach the gateway", delegate
            {
                int before = CallCount();
                Check(Send("GET", "/api/unlock?pin=842951&minutes=5", null, true, true).Status >= 400, "GET cannot unlock");
                Check(Send("POST", "/api/setup", "{}", true, true).Status >= 400, "no setup route");
                Check(Send("POST", "/api/changePin", "{}", true, true).Status >= 400, "no PIN change route");
                Check(Send("GET", "/../Core.cs", null, false, false).Status >= 400, "no parent directory access");
                Check(Send("GET", "/%2e%2e/Core.cs", null, false, false).Status >= 400, "no encoded parent directory access");
                string oversized = "{\"pin\":\"" + new string('1', 5000) + "\",\"minutes\":5}";
                Check(Rejected("POST /api/unlock HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nOrigin: " + origin +
                    "\r\nSec-Fetch-Site: same-origin\r\nX-BrowserGuard-Token: " + token +
                    "\r\nContent-Type: application/json\r\nContent-Length: " + Encoding.UTF8.GetByteCount(oversized) +
                    "\r\nConnection: close\r\n\r\n" + oversized), "body limit");
                Check(CallCount() == before, "invalid operations are rejected before gateway");
            });
            Run("Lock and status work while malformed body is rejected without side effects", delegate
            {
                int before = CallCount();
                Check(Send("POST", "/api/lock", "{}", true, true).Status == 200, "lock route");
                Check(LastCall().Command == "lock" && CallCount() == before + 1, "fixed lock command");
                Check(Send("POST", "/api/unlock", "{invalid-json", true, true).Status >= 400, "bad JSON");
                Check(CallCount() == before + 1, "bad JSON cannot reach service");
            });
        }
        Console.WriteLine("RESULT: " + passed + " passed; " + failed + " failed. No real firewall used.");
        return failed == 0 ? 0 : 1;
    }

    private static int CallCount() { lock (sync) return calls.Count; }
    private static Request LastCall() { lock (sync) return calls[calls.Count - 1]; }
    private static Response Send(string method, string target, string body, bool withToken, bool withOrigin)
    {
        string payload = body ?? "";
        string headers = method + " " + target + " HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nConnection: close\r\nSec-Fetch-Site: same-origin\r\n";
        if (withToken) headers += "X-BrowserGuard-Token: " + token + "\r\n";
        if (withOrigin) headers += "Origin: " + origin + "\r\n";
        if (body != null) headers += "Content-Type: application/json\r\nContent-Length: " + Encoding.UTF8.GetByteCount(payload) + "\r\n";
        return SendRaw(headers + "\r\n" + payload);
    }
    private static Response SendRaw(string request)
    {
        using (TcpClient client = new TcpClient())
        {
            client.ReceiveTimeout = 5000; client.SendTimeout = 5000;
            client.Connect(IPAddress.Loopback, port);
            using (NetworkStream stream = client.GetStream())
            {
                byte[] bytes = Encoding.UTF8.GetBytes(request); stream.Write(bytes, 0, bytes.Length); stream.Flush();
                using (MemoryStream result = new MemoryStream())
                {
                    byte[] buffer = new byte[4096]; int count;
                    while ((count = stream.Read(buffer, 0, buffer.Length)) > 0) result.Write(buffer, 0, count);
                    string response = Encoding.UTF8.GetString(result.ToArray());
                    if (response.Length == 0) return new Response { Status = 0, Headers = "", Body = "" };
                    int split = response.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                    string[] first = response.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault().Split(' ');
                    return new Response { Status = Int32.Parse(first[1]), Headers = split < 0 ? response : response.Substring(0, split), Body = split < 0 ? "" : response.Substring(split + 4) };
                }
            }
        }
    }
    private static bool Rejected(string request)
    {
        try { int status = SendRaw(request).Status; return status == 0 || status >= 400; }
        catch (IOException) { return true; }
        catch (SocketException) { return true; }
    }
    private static void Run(string name, Action test)
    {
        try { test(); passed++; Console.WriteLine("PASS " + name); }
        catch (Exception error) { failed++; Console.WriteLine("FAIL " + name + ": " + error.Message); }
    }
    private static void Check(bool success, string message) { if (!success) throw new Exception(message); }
}
