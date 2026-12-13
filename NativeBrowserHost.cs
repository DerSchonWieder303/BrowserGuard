using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Runtime.InteropServices;
using System.Text;
using System.Xml;

namespace BrowserGuardFirewall
{
    public static class BrowserBridgeInfo
    {
        public const string HostName = "com.browserguard.bridge";
        public const string ExtensionId = "phahcjjgebimejjgablkgidoahjmhfpb";
        public const string AllowedOrigin = "chrome-extension://" + ExtensionId + "/";
        public const string NativeManifestName = "browserguard-native-host.json";
        public const string BackupManifestName = "browserguard-native-host.json.update-backup";
    }

    [DataContract]
    public sealed class NativeBrowserRequest
    {
        [DataMember(Name = "id")] public string Id { get; set; }
        [DataMember(Name = "command")] public string Command { get; set; }
        [DataMember(Name = "browser")] public string Browser { get; set; }
    }

    [DataContract]
    public sealed class NativeBrowserReply
    {
        public NativeBrowserReply() { AppVersion = ProductInfo.Version; }
        [DataMember(Name = "appVersion")] public string AppVersion { get; set; }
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

    public interface INativeBrowserPortal : IDisposable
    {
        string Url { get; }
        void Start();
    }

    // Narrow, user-process bridge: it may inspect status or create the existing
    // local PIN page, but cannot transport a PIN or issue service mutations.
    public static class NativeBrowserHost
    {
        public const int ProtocolVersion = 1;
        public const int MaximumMessageBytes = 32768;

        public static bool IsAllowedOrigin(string origin)
        {
            return String.Equals(origin, BrowserBridgeInfo.AllowedOrigin, StringComparison.Ordinal);
        }

        public static int Run(Stream input, Stream output, Func<Request, Reply> gateway)
        {
            if (gateway == null) throw new ArgumentNullException("gateway");
            return Run(input, output, gateway, delegate { return new LocalPortal(gateway); });
        }

        // The injected factory is used by tests. Production always wraps the
        // same BrowserPinServer as the Windows application.
        public static int Run(Stream input, Stream output, Func<Request, Reply> gateway, Func<INativeBrowserPortal> portalFactory)
        {
            if (input == null || output == null || gateway == null || portalFactory == null) throw new ArgumentNullException();
            using (HostSession session = new HostSession(gateway, portalFactory))
            {
                while (true)
                {
                    byte[] message;
                    try
                    {
                        message = ReadFrame(input);
                        if (message == null) return 0;
                    }
                    catch (Exception)
                    {
                        TryWrite(output, Failure(null, "Ungültige oder unvollständige Nachricht an Browser Guard."));
                        return 1;
                    }
                    NativeBrowserReply response;
                    try
                    {
                        NativeBrowserRequest request = ParseRequest(message);
                        response = session.Handle(request);
                    }
                    catch (Exception)
                    {
                        response = Failure(null, "Die Anfrage an Browser Guard ist ungültig.");
                    }
                    finally { Array.Clear(message, 0, message.Length); }
                    if (!TryWrite(output, response)) return 1;
                }
            }
        }

        private static NativeBrowserRequest ParseRequest(byte[] data)
        {
            string text = new UTF8Encoding(false, true).GetString(data).Trim();
            if (text.Length < 2 || text[0] != '{' || text[text.Length - 1] != '}') throw new InvalidDataException();
            XmlDictionaryReaderQuotas quotas = new XmlDictionaryReaderQuotas
            {
                MaxDepth = 16, MaxStringContentLength = MaximumMessageBytes,
                MaxArrayLength = MaximumMessageBytes, MaxBytesPerRead = 4096,
                MaxNameTableCharCount = MaximumMessageBytes
            };
            using (XmlDictionaryReader reader = JsonReaderWriterFactory.CreateJsonReader(data, 0, data.Length, new UTF8Encoding(false, true), quotas, null))
            {
                NativeBrowserRequest request = (NativeBrowserRequest)new DataContractJsonSerializer(typeof(NativeBrowserRequest)).ReadObject(reader);
                // A frame contains exactly one JSON object, never concatenated JSON.
                while (reader.Read()) if (reader.NodeType != XmlNodeType.Whitespace && reader.NodeType != XmlNodeType.SignificantWhitespace) throw new InvalidDataException();
                return request;
            }
        }

        private static byte[] ReadFrame(Stream stream)
        {
            int first = stream.ReadByte();
            if (first < 0) return null;
            byte[] header = new byte[4]; header[0] = (byte)first;
            ReadExactly(stream, header, 1, 3);
            uint length = (uint)header[0] | ((uint)header[1] << 8) | ((uint)header[2] << 16) | ((uint)header[3] << 24);
            if (length < 2 || length > MaximumMessageBytes) throw new InvalidDataException();
            byte[] body = new byte[(int)length];
            ReadExactly(stream, body, 0, body.Length);
            return body;
        }

        private static void ReadExactly(Stream stream, byte[] buffer, int offset, int count)
        {
            while (count > 0)
            {
                int received = stream.Read(buffer, offset, count);
                if (received <= 0) throw new EndOfStreamException();
                offset += received; count -= received;
            }
        }

        private static bool TryWrite(Stream stream, NativeBrowserReply response)
        {
            try
            {
                byte[] data;
                using (MemoryStream buffer = new MemoryStream())
                {
                    new DataContractJsonSerializer(typeof(NativeBrowserReply)).WriteObject(buffer, response);
                    data = buffer.ToArray();
                }
                if (data.Length > MaximumMessageBytes) return false;
                int length = data.Length;
                byte[] header = new[] { (byte)length, (byte)(length >> 8), (byte)(length >> 16), (byte)(length >> 24) };
                stream.Write(header, 0, header.Length);
                stream.Write(data, 0, data.Length);
                stream.Flush();
                return true;
            }
            catch (Exception) { return false; }
        }

        private static NativeBrowserReply Failure(string id, string message)
        {
            return new NativeBrowserReply { Id = id, Ok = false, Error = message, Protocol = ProtocolVersion };
        }

        private static bool ValidId(string id)
        {
            return !String.IsNullOrEmpty(id) && id.Length <= 128 && id.All(character => !Char.IsControl(character));
        }

        private static bool BrowserIsProtected(GuardStatus status, string browser)
        {
            string executable = browser == "edge" ? "msedge.exe" : "chrome.exe";
            if (status.Browsers == null) return false;
            foreach (string path in status.Browsers)
            {
                try { if (String.Equals(Path.GetFileName(path), executable, StringComparison.OrdinalIgnoreCase)) return true; }
                catch (Exception) { }
            }
            return false;
        }

        private static bool IsLocalPortalUrl(string value)
        {
            Uri url;
            if (String.IsNullOrEmpty(value) || value.Length > 512 || !Uri.TryCreate(value, UriKind.Absolute, out url)) return false;
            if (url.Scheme != "http" || url.Host != "127.0.0.1" || url.Port <= 0 || url.Port > 65535 || url.AbsolutePath != "/" || !String.IsNullOrEmpty(url.UserInfo) || !String.IsNullOrEmpty(url.Query)) return false;
            string fragment = url.Fragment;
            if (!fragment.StartsWith("#token=", StringComparison.Ordinal)) return false;
            string capability = fragment.Substring(7);
            return capability.Length >= 32 && capability.Length <= 128 && capability.All(character => (character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '_' || character == '-');
        }

        private sealed class HostSession : IDisposable
        {
            private readonly Func<Request, Reply> gateway;
            private readonly Func<INativeBrowserPortal> portalFactory;
            private INativeBrowserPortal portal;
            public HostSession(Func<Request, Reply> gateway, Func<INativeBrowserPortal> portalFactory)
            {
                this.gateway = gateway; this.portalFactory = portalFactory;
            }

            public NativeBrowserReply Handle(NativeBrowserRequest request)
            {
                if (request == null || !ValidId(request.Id)) return Failure(null, "Eine gültige Anfragekennung fehlt.");
                if (request.Command != "status" && request.Command != "portal") return Failure(request.Id, "Diese Aktion ist über die Browser-Verbindung nicht erlaubt.");
                if (request.Browser != "edge" && request.Browser != "chrome") return Failure(request.Id, "Dieser Browser wird von der Browser-Verbindung nicht unterstützt.");
                Reply reply;
                try { reply = gateway(new Request { Command = "status" }); }
                catch (Exception) { reply = null; }
                GuardStatus status = reply == null ? null : reply.Status;
                NativeBrowserReply response = new NativeBrowserReply
                {
                    Id = request.Id, Protocol = ProtocolVersion,
                    Configured = status != null && status.Configured,
                    Locked = status != null && status.Locked,
                    Healthy = status != null && status.Healthy,
                    ProtectedBrowser = status != null && BrowserIsProtected(status, request.Browser)
                };
                if (reply == null || !reply.Ok || status == null)
                {
                    response.Error = "Der Browser-Guard-Dienst ist nicht erreichbar oder konnte nicht sicher geprüft werden.";
                    return response;
                }
                // A successful status probe is data, including an unconfigured,
                // unselected, or unhealthy state. Only creating a portal is gated.
                if (request.Command == "status") { response.Ok = true; return response; }
                if (!status.Configured) response.Error = "Browser Guard ist noch nicht eingerichtet. Bitte zuerst die Windows-Anwendung öffnen.";
                else if (!status.Healthy) response.Error = "Der Browser-Guard-Schutz ist derzeit nicht bestätigt. Bitte die Windows-Anwendung prüfen.";
                else if (!response.ProtectedBrowser) response.Error = "Dieser Browser ist in Browser Guard nicht ausgewählt.";
                if (response.Error != null) return response;
                if (request.Command == "portal")
                {
                    try
                    {
                        if (portal == null)
                        {
                            INativeBrowserPortal candidate = null;
                            try
                            {
                                candidate = portalFactory();
                                if (candidate == null) throw new InvalidOperationException();
                                candidate.Start();
                                if (!IsLocalPortalUrl(candidate.Url)) throw new InvalidOperationException();
                                portal = candidate; candidate = null;
                            }
                            finally { if (candidate != null) { try { candidate.Dispose(); } catch { } } }
                        }
                        if (!IsLocalPortalUrl(portal.Url)) throw new InvalidOperationException();
                        response.PortalUrl = portal.Url;
                    }
                    catch (Exception)
                    {
                        response.Error = "Die lokale PIN-Seite konnte nicht geöffnet werden. Bitte Browser Guard starten und erneut versuchen.";
                        return response;
                    }
                }
                response.Ok = true;
                return response;
            }

            public void Dispose()
            {
                INativeBrowserPortal current = portal; portal = null;
                if (current != null) { try { current.Dispose(); } catch { } }
            }
        }

        private sealed class LocalPortal : INativeBrowserPortal
        {
            private readonly BrowserPinServer server;
            public LocalPortal(Func<Request, Reply> gateway) { server = new BrowserPinServer(gateway); }
            public string Url { get { return server.Url; } }
            public void Start() { server.Start(); }
            public void Dispose() { server.Dispose(); }
        }
    }

    public sealed class NativeBrowserProcess
    {
        public int Id { get; set; }
        public int ParentId { get; set; }
        public int SessionId { get; set; }
        public string ExecutablePath { get; set; }
        public DateTime StartedUtc { get; set; }
    }

    public static class BrowserCallerResolver
    {
        public static string ResolveCurrentBrowserPath()
        {
            try
            {
                Dictionary<int, int> parents = SnapshotParents();
                using (Process current = Process.GetCurrentProcess())
                {
                    int currentId = current.Id;
                    int sessionId = current.SessionId;
                    return ResolveBrowserPath(currentId, sessionId, delegate(int id) { return InspectProcess(id, parents); });
                }
            }
            catch { return null; }
        }

        // Injectable process inspection makes PID reuse, session boundaries, and
        // wrapper-process behavior testable without inspecting unrelated processes.
        public static string ResolveBrowserPath(int processId, int sessionId, Func<int, NativeBrowserProcess> inspect)
        {
            if (processId <= 0 || sessionId <= 0 || inspect == null) return null;
            try
            {
                NativeBrowserProcess child = inspect(processId);
                if (child == null || child.Id != processId || child.SessionId != sessionId) return null;
                HashSet<int> seen = new HashSet<int>(); seen.Add(processId);
                for (int depth = 0; depth < 6; depth++)
                {
                    int parentId = child.ParentId;
                    if (parentId <= 0 || !seen.Add(parentId)) return null;
                    NativeBrowserProcess parent = inspect(parentId);
                    if (parent == null || parent.Id != parentId || parent.SessionId != sessionId || parent.StartedUtc > child.StartedUtc || String.IsNullOrWhiteSpace(parent.ExecutablePath) || !Path.IsPathRooted(parent.ExecutablePath)) return null;
                    string executable = Path.GetFileName(parent.ExecutablePath);
                    if (String.Equals(executable, "msedge.exe", StringComparison.OrdinalIgnoreCase) || String.Equals(executable, "chrome.exe", StringComparison.OrdinalIgnoreCase)) return Path.GetFullPath(parent.ExecutablePath);
                    // Chromium may launch Windows native hosts through cmd.exe.
                    // Do not infer a browser from arbitrary shells/ancestor apps.
                    if (!String.Equals(executable, "cmd.exe", StringComparison.OrdinalIgnoreCase)) return null;
                    child = parent;
                }
            }
            catch { }
            return null;
        }

        internal static Reply RestrictStatusToCaller(Reply reply, string callerPath)
        {
            if (reply == null || reply.Status == null) return reply;
            GuardStatus status = reply.Status;
            List<string> selected = new List<string>();
            if (!String.IsNullOrWhiteSpace(callerPath) && status.Browsers != null)
            {
                foreach (string path in status.Browsers)
                {
                    try { if (String.Equals(Path.GetFullPath(path), Path.GetFullPath(callerPath), StringComparison.OrdinalIgnoreCase)) selected.Add(path); }
                    catch { }
                }
            }
            // Return a copy: never change the service's configured browsers or
            // the scope of any PIN grant, just this bridge's selection indicator.
            return new Reply
            {
                Ok = reply.Ok, Error = reply.Error,
                Status = new GuardStatus
                {
                    Configured = status.Configured, Locked = status.Locked,
                    Healthy = status.Healthy, Message = status.Message,
                    ExpiresUtc = status.ExpiresUtc, UnlockMode = status.UnlockMode,
                    CooldownUntilUtc = status.CooldownUntilUtc,
                    Browsers = selected.ToArray()
                }
            };
        }

        private static NativeBrowserProcess InspectProcess(int id, Dictionary<int, int> parents)
        {
            int parentId;
            if (!parents.TryGetValue(id, out parentId)) return null;
            using (Process process = Process.GetProcessById(id))
            {
                IntPtr handle = OpenProcess(0x1000, false, (uint)id); // QUERY_LIMITED_INFORMATION
                if (handle == IntPtr.Zero) return null;
                try
                {
                    StringBuilder path = new StringBuilder(32768); int length = path.Capacity;
                    if (!QueryFullProcessImageName(handle, 0, path, ref length)) return null;
                    return new NativeBrowserProcess { Id = id, ParentId = parentId, SessionId = process.SessionId, ExecutablePath = path.ToString(), StartedUtc = process.StartTime.ToUniversalTime() };
                }
                finally { CloseHandle(handle); }
            }
        }

        private static Dictionary<int, int> SnapshotParents()
        {
            IntPtr snapshot = CreateToolhelp32Snapshot(2, 0); // TH32CS_SNAPPROCESS
            if (snapshot == new IntPtr(-1)) throw new InvalidOperationException();
            try
            {
                Dictionary<int, int> parents = new Dictionary<int, int>();
                ProcessEntry entry = new ProcessEntry { Size = (uint)Marshal.SizeOf(typeof(ProcessEntry)) };
                if (!Process32First(snapshot, ref entry)) throw new InvalidOperationException();
                do
                {
                    if (entry.ProcessId > 0 && entry.ProcessId <= Int32.MaxValue && entry.ParentProcessId <= Int32.MaxValue) parents[(int)entry.ProcessId] = (int)entry.ParentProcessId;
                    if (parents.Count > 100000) throw new InvalidOperationException();
                    entry.Size = (uint)Marshal.SizeOf(typeof(ProcessEntry));
                } while (Process32Next(snapshot, ref entry));
                return parents;
            }
            finally { CloseHandle(snapshot); }
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct ProcessEntry
        {
            public uint Size, Usage, ProcessId;
            public UIntPtr DefaultHeap;
            public uint ModuleId, Threads, ParentProcessId;
            public int BasePriority;
            public uint Flags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string ExecutableFile;
        }
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint processId);
        [DllImport("kernel32.dll", EntryPoint = "Process32FirstW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool Process32First(IntPtr snapshot, ref ProcessEntry entry);
        [DllImport("kernel32.dll", EntryPoint = "Process32NextW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool Process32Next(IntPtr snapshot, ref ProcessEntry entry);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, uint processId);
        [DllImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder path, ref int length);
        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr handle);
    }

    public static class NativeBrowserHostProgram
    {
        public static int Main(string[] args)
        {
            // Chromium provides the exact calling extension origin as argument 0.
            // Optional --parent-window is deliberately unused: no native UI launches.
            if (args == null || args.Length == 0 || !NativeBrowserHost.IsAllowedOrigin(args[0])) return 1;
            if (File.Exists(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, BrowserBridgeInfo.BackupManifestName))) return 1;
            string browserPath = BrowserCallerResolver.ResolveCurrentBrowserPath();
            if (String.IsNullOrWhiteSpace(browserPath)) return 1;
            try
            {
                using (Stream input = Console.OpenStandardInput())
                using (Stream output = Console.OpenStandardOutput())
                    return NativeBrowserHost.Run(input, output, delegate(Request request)
                    {
                        Reply reply = Gateway.Call(request);
                        return request != null && request.Command == "status" ? BrowserCallerResolver.RestrictStatusToCaller(reply, browserPath) : reply;
                    });
            }
            catch (Exception) { return 1; }
        }
    }
}
