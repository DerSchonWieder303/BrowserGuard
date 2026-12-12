using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.Serialization.Json;
using BrowserGuardFirewall;

// Deterministic host/caller selection tests. No browser launch, service install,
// Windows lock, or real firewall mutation occurs in this executable.
internal static class NativeBrowserHostTests
{
    private static int passed, failed;
    private static readonly DateTime Epoch = new DateTime(2026, 12, 12, 12, 0, 0, DateTimeKind.Utc);
    private const string Edge = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe";
    private const string Chrome = @"C:\Program Files\Google\Chrome\Application\chrome.exe";
    private const string PortableChrome = @"C:\Portable\Chrome\chrome.exe";

    private sealed class FakePortal : INativeBrowserPortal
    {
        public int Starts, Disposals;
        public string Url { get { return "http://127.0.0.1:49152/#token=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO12"; } }
        public void Start() { Starts++; }
        public void Dispose() { Disposals++; }
    }

    public static int Main()
    {
        Run("Only the exact fixed extension origin is accepted", delegate
        {
            Check(NativeBrowserHost.IsAllowedOrigin("chrome-extension://phahcjjgebimejjgablkgidoahjmhfpb/"), "correct origin");
            foreach (string value in new[] { null, "", "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/", "https://phahcjjgebimejjgablkgidoahjmhfpb/", "chrome-extension://phahcjjgebimejjgablkgidoahjmhfpb", "chrome-extension://phahcjjgebimejjgablkgidoahjmhfpb/?x=1" }) Check(!NativeBrowserHost.IsAllowedOrigin(value), "reject nonexact origin");
        });
        Run("Direct browser parents and Chromium cmd wrappers resolve their real path", delegate
        {
            Dictionary<int, NativeBrowserProcess> direct = Graph(Edge, false);
            Check(Resolve(direct) == Path.GetFullPath(Edge), "direct Edge caller");
            Dictionary<int, NativeBrowserProcess> wrapped = Graph(Chrome, true);
            Check(Resolve(wrapped) == Path.GetFullPath(Chrome), "Chrome through cmd wrapper");
            wrapped[50].ExecutablePath = @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
            Check(Resolve(wrapped) == null, "arbitrary shell may not inherit a browser ancestor");
        });
        Run("Caller resolution fails for another session, recycled PID, missing ancestor, or cycle", delegate
        {
            Dictionary<int, NativeBrowserProcess> graph = Graph(Edge, false);
            graph[50].SessionId = 8; Check(Resolve(graph) == null, "different Windows session");
            graph = Graph(Edge, false); graph[50].StartedUtc = Epoch.AddSeconds(101); Check(Resolve(graph) == null, "parent created after child indicates recycled PID");
            graph = Graph(Edge, false); graph.Remove(50); Check(Resolve(graph) == null, "missing parent");
            graph = Graph(Edge, true); graph[40].ExecutablePath = @"C:\Windows\System32\cmd.exe"; graph[40].ParentId = 100; Check(Resolve(graph) == null, "parent cycle");
        });
        Run("The caller search is bounded to six ancestors", delegate
        {
            Dictionary<int, NativeBrowserProcess> graph = new Dictionary<int, NativeBrowserProcess>();
            graph[100] = Info(100, 101, @"C:\BrowserGuardBridge.exe", 100);
            for (int id = 101; id <= 106; id++) graph[id] = Info(id, id + 1, @"C:\Windows\System32\cmd.exe", 200 - id);
            graph[107] = Info(107, 1, Edge, 1);
            Check(Resolve(graph) == null, "browser beyond maximum depth");
            graph[106] = Info(106, 1, Edge, 1);
            Check(Resolve(graph) == Path.GetFullPath(Edge), "browser at sixth ancestor");
        });
        Run("A different Chrome installation is not marked protected by filename alone", delegate
        {
            Reply service = ServiceState(true, true, true, PortableChrome);
            Reply filtered = BrowserCallerResolver.RestrictStatusToCaller(service, Chrome);
            Check(filtered.Status.Browsers.Length == 0, "installed Chrome is not the selected portable Chrome");
            Check(service.Status.Browsers.SequenceEqual(new[] { PortableChrome }), "service configuration remains unchanged");
            FakePortal portal = new FakePortal();
            NativeBrowserReply status = Call("status", "chrome", filtered, portal);
            Check(status.Ok && !status.ProtectedBrowser && status.Configured && status.Healthy, "reachable but unselected status is data");
            NativeBrowserReply denied = Call("portal", "chrome", filtered, portal);
            Check(!denied.Ok && denied.PortalUrl == null && portal.Starts == 0, "unselected installation gets no portal capability");
        });
        Run("Exact selected path is protected and filtering does not change grant state", delegate
        {
            Reply service = ServiceState(true, false, true, Chrome, Edge);
            service.Status.UnlockMode = "untilLock";
            Reply filtered = BrowserCallerResolver.RestrictStatusToCaller(service, Chrome.ToUpperInvariant());
            Check(filtered.Status.Browsers.SequenceEqual(new[] { Chrome }), "case-insensitive exact path selected");
            Check(service.Status.Browsers.Length == 2 && filtered.Status.UnlockMode == "untilLock" && !filtered.Status.Locked && filtered.Status.Healthy, "only the selection indicator changes");
            FakePortal portal = new FakePortal();
            NativeBrowserReply status = Call("status", "chrome", filtered, portal);
            Check(status.Ok && status.ProtectedBrowser && status.PortalUrl == null && portal.Starts == 0, "status does not create portal");
            NativeBrowserReply opened = Call("portal", "chrome", filtered, portal);
            Check(opened.Ok && opened.ProtectedBrowser && opened.PortalUrl == portal.Url && portal.Starts == 1 && portal.Disposals == 1, "portal starts once and closes at EOF");
        });
        Run("Reachable unconfigured or unhealthy status remains readable; portal stays denied", delegate
        {
            foreach (Reply service in new[] { ServiceState(false, false, true, Edge), ServiceState(true, false, false, Edge) })
            {
                FakePortal portal = new FakePortal();
                NativeBrowserReply status = Call("status", "edge", service, portal);
                Check(status.Ok && status.Configured == service.Status.Configured && status.Healthy == service.Status.Healthy, "status flags preserved");
                NativeBrowserReply denied = Call("portal", "edge", service, portal);
                Check(!denied.Ok && !String.IsNullOrEmpty(denied.Error) && portal.Starts == 0, "portal requires configured healthy state");
            }
            NativeBrowserReply unavailable = Call("status", "edge", new Reply { Ok = false }, new FakePortal());
            Check(!unavailable.Ok && !unavailable.Healthy && unavailable.PortalUrl == null, "unreachable service fails safely");
        });
        Run("The native protocol never forwards PIN/admin actions to the gateway", delegate
        {
            int calls = 0;
            foreach (string command in new[] { "unlock", "setup", "changePin", "setBrowsers", "lock", "shutdown" })
            {
                NativeBrowserReply rejected = Exchange(new NativeBrowserRequest { Id = "deny", Command = command, Browser = "edge" }, delegate(Request request) { calls++; return ServiceState(true, true, true, Edge); }, new FakePortal());
                Check(!rejected.Ok && rejected.PortalUrl == null, "forbidden native command " + command);
            }
            Check(calls == 0, "no service command was forwarded");
        });
        Console.WriteLine("RESULT: " + passed + " passed; " + failed + " failed. No real firewall or browser changes.");
        return failed == 0 ? 0 : 1;
    }

    private static NativeBrowserProcess Info(int id, int parent, string path, int seconds)
    {
        return new NativeBrowserProcess { Id = id, ParentId = parent, SessionId = 7, ExecutablePath = path, StartedUtc = Epoch.AddSeconds(seconds) };
    }
    private static Dictionary<int, NativeBrowserProcess> Graph(string browser, bool wrapper)
    {
        Dictionary<int, NativeBrowserProcess> graph = new Dictionary<int, NativeBrowserProcess>();
        graph[100] = Info(100, 50, @"C:\BrowserGuardBridge.exe", 100);
        graph[50] = Info(50, wrapper ? 40 : 1, wrapper ? @"C:\Windows\System32\cmd.exe" : browser, wrapper ? 50 : 1);
        if (wrapper) graph[40] = Info(40, 1, browser, 1);
        return graph;
    }
    private static string Resolve(Dictionary<int, NativeBrowserProcess> graph)
    {
        return BrowserCallerResolver.ResolveBrowserPath(100, 7, delegate(int id) { NativeBrowserProcess value; return graph.TryGetValue(id, out value) ? value : null; });
    }
    private static Reply ServiceState(bool configured, bool locked, bool healthy, params string[] browsers)
    {
        return new Reply { Ok = true, Status = new GuardStatus { Configured = configured, Locked = locked, Healthy = healthy, Browsers = browsers } };
    }
    private static NativeBrowserReply Call(string command, string browser, Reply service, FakePortal portal)
    {
        return Exchange(new NativeBrowserRequest { Id = "unit-case", Command = command, Browser = browser }, delegate(Request request) { Check(request.Command == "status" && request.Pin == null, "native transport is read-only"); return service; }, portal);
    }
    private static NativeBrowserReply Exchange(NativeBrowserRequest request, Func<Request, Reply> gateway, FakePortal portal)
    {
        using (MemoryStream input = new MemoryStream())
        using (MemoryStream output = new MemoryStream())
        {
            byte[] body;
            using (MemoryStream json = new MemoryStream()) { new DataContractJsonSerializer(typeof(NativeBrowserRequest)).WriteObject(json, request); body = json.ToArray(); }
            byte[] prefix = BitConverter.GetBytes(body.Length);
            input.Write(prefix, 0, prefix.Length); input.Write(body, 0, body.Length); input.Position = 0;
            Check(NativeBrowserHost.Run(input, output, gateway, delegate { return portal; }) == 0, "native stream completes at EOF");
            output.Position = 0; byte[] length = new byte[4]; Check(output.Read(length, 0, 4) == 4, "framed response prefix");
            int count = BitConverter.ToInt32(length, 0); Check(count > 0 && count <= NativeBrowserHost.MaximumMessageBytes && output.Length == count + 4, "exactly one response frame");
            byte[] response = new byte[count]; Check(output.Read(response, 0, count) == count, "complete response body");
            using (MemoryStream json = new MemoryStream(response)) return (NativeBrowserReply)new DataContractJsonSerializer(typeof(NativeBrowserReply)).ReadObject(json);
        }
    }
    private static void Run(string name, Action test)
    {
        try { test(); passed++; Console.WriteLine("PASS " + name); }
        catch (Exception error) { failed++; Console.WriteLine("FAIL " + name + ": " + error.Message); }
    }
    private static void Check(bool value, string message) { if (!value) throw new Exception(message); }
}
