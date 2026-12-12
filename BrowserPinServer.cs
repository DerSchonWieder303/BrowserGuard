using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace BrowserGuardFirewall
{
    // Runs as the signed-in desktop user. The privileged Windows service keeps
    // its existing named-pipe authorization and never accepts HTTP commands.
    public sealed class BrowserPinServer : IDisposable
    {
        private readonly Func<Request, Reply> gateway;
        private readonly string assetDirectory;
        private readonly string token;
        private readonly HashSet<TcpClient> clients = new HashSet<TcpClient>();
        private readonly SemaphoreSlim capacity = new SemaphoreSlim(4, 4);
        private TcpListener listener;
        private Thread accepting;
        private volatile bool stopping;
        private int port;
        public string Url { get; private set; }
        public string Origin { get { return "http://127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture); } }

        public BrowserPinServer(Func<Request, Reply> gateway) : this(gateway, null) { }
        public BrowserPinServer(Func<Request, Reply> gateway, string assetDirectory)
        {
            if (gateway == null) throw new ArgumentNullException("gateway");
            this.gateway = gateway; this.assetDirectory = assetDirectory;
            byte[] random = new byte[32];
            using (RandomNumberGenerator generator = RandomNumberGenerator.Create()) generator.GetBytes(random);
            token = Convert.ToBase64String(random).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }

        public void Start()
        {
            if (listener != null) throw new InvalidOperationException("PIN-Seite wurde bereits gestartet.");
            listener = new TcpListener(IPAddress.Loopback, 0);
            listener.ExclusiveAddressUse = true;
            listener.Start(8);
            port = ((IPEndPoint)listener.LocalEndpoint).Port;
            Url = Origin + "/#token=" + token;
            accepting = new Thread(AcceptLoop) { IsBackground = true, Name = "BrowserGuard local PIN page" };
            accepting.Start();
        }

        private void AcceptLoop()
        {
            while (!stopping)
            {
                TcpClient client = null;
                try
                {
                    client = listener.AcceptTcpClient();
                    if (!capacity.Wait(0)) { client.Close(); continue; }
                    lock (clients) { clients.Add(client); }
                    TcpClient accepted = client;
                    ThreadPool.QueueUserWorkItem(delegate { Serve(accepted); });
                }
                catch { if (client != null) client.Close(); if (!stopping) Thread.Sleep(100); }
            }
        }

        private sealed class HttpRequest
        {
            public string Method, Target;
            public readonly Dictionary<string, string> Headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            public byte[] Body;
        }
        private sealed class HttpFailure : Exception
        {
            public int Status;
            public HttpFailure(int status, string message) : base(message) { Status = status; }
        }

        private void Serve(TcpClient client)
        {
            try
            {
                client.ReceiveTimeout = 4000; client.SendTimeout = 4000;
                using (NetworkStream stream = client.GetStream())
                {
                    try { Dispatch(stream, ReadRequest(stream)); }
                    catch (HttpFailure error) { WriteJson(stream, error.Status, new PortalReply { Ok = false, Error = error.Message }); }
                    catch (Exception) { WriteJson(stream, 503, new PortalReply { Ok = false, Error = "Die lokale PIN-Seite ist derzeit nicht verfügbar. Öffne Browser Guard und prüfe den Dienststatus." }); }
                }
            }
            catch { }
            finally { client.Close(); lock (clients) { clients.Remove(client); } capacity.Release(); }
        }

        private HttpRequest ReadRequest(Stream stream)
        {
            List<byte> bytes = new List<byte>();
            while (true)
            {
                int next = stream.ReadByte();
                if (next < 0) throw new HttpFailure(400, "Unvollständige Anfrage.");
                if ((next < 32 && next != 9 && next != 10 && next != 13) || next > 126) throw new HttpFailure(400, "Ungültige Anfrage.");
                bytes.Add((byte)next);
                if (bytes.Count > 16384) throw new HttpFailure(431, "Anfragekopf zu groß.");
                int count = bytes.Count;
                if (count >= 4 && bytes[count - 4] == 13 && bytes[count - 3] == 10 && bytes[count - 2] == 13 && bytes[count - 1] == 10) break;
            }
            string[] lines = Encoding.ASCII.GetString(bytes.ToArray()).Split(new[] { "\r\n" }, StringSplitOptions.None);
            string[] first = lines[0].Split(' ');
            if (first.Length != 3 || first[2] != "HTTP/1.1" || first[1].Length > 2048 || !first[1].StartsWith("/", StringComparison.Ordinal)) throw new HttpFailure(400, "Ungültige Anfragezeile.");
            HttpRequest request = new HttpRequest { Method = first[0], Target = first[1] };
            if (request.Method != "GET" && request.Method != "POST") throw new HttpFailure(405, "Methode nicht erlaubt.");
            for (int i = 1; i < lines.Length - 2; i++)
            {
                int colon = lines[i].IndexOf(':');
                if (colon < 1 || lines[i][0] == ' ' || lines[i][0] == '\t') throw new HttpFailure(400, "Ungültiger Anfragekopf.");
                string key = lines[i].Substring(0, colon);
                foreach (char c in key) if (!(Char.IsLetterOrDigit(c) || c == '-')) throw new HttpFailure(400, "Ungültiger Anfragekopf.");
                if (request.Headers.ContainsKey(key)) throw new HttpFailure(400, "Doppelte Anfrageköpfe sind nicht erlaubt.");
                request.Headers.Add(key, lines[i].Substring(colon + 1).Trim());
            }
            string host;
            if (!request.Headers.TryGetValue("Host", out host) || host != "127.0.0.1:" + port.ToString(CultureInfo.InvariantCulture)) throw new HttpFailure(403, "Nur die lokale PIN-Adresse ist erlaubt.");
            if (request.Headers.ContainsKey("Transfer-Encoding") || request.Headers.ContainsKey("Expect")) throw new HttpFailure(400, "Nicht unterstützte Anfragekodierung.");
            int length = 0; string lengthText;
            if (request.Headers.TryGetValue("Content-Length", out lengthText))
            {
                if (!Int32.TryParse(lengthText, NumberStyles.None, CultureInfo.InvariantCulture, out length) || length < 0) throw new HttpFailure(400, "Ungültige Anfragegröße.");
                if (length > 4096) throw new HttpFailure(413, "Anfrage zu groß.");
            }
            if (request.Method == "GET" && length != 0) throw new HttpFailure(400, "GET darf keinen Anfrageinhalt enthalten.");
            if (request.Method == "POST")
            {
                string contentType;
                if (!request.Headers.ContainsKey("Content-Length")) throw new HttpFailure(411, "Anfragegröße fehlt.");
                if (!request.Headers.TryGetValue("Content-Type", out contentType) || !String.Equals(contentType.Split(';')[0].Trim(), "application/json", StringComparison.OrdinalIgnoreCase)) throw new HttpFailure(415, "JSON-Anfrage erforderlich.");
            }
            request.Body = new byte[length]; int received = 0;
            while (received < length) { int read = stream.Read(request.Body, received, length - received); if (read == 0) throw new HttpFailure(400, "Unvollständiger Anfrageinhalt."); received += read; }
            return request;
        }

        private void Dispatch(Stream stream, HttpRequest request)
        {
            if (request.Target.StartsWith("/api/", StringComparison.Ordinal))
            {
                RequireBrowserRequest(request);
                Request action;
                if (request.Method == "GET" && request.Target == "/api/status") action = new Request { Command = "status" };
                else if (request.Method == "POST" && request.Target == "/api/unlock")
                {
                    PortalUnlock input;
                    try
                    {
                        string json = new UTF8Encoding(false, true).GetString(request.Body).Trim();
                        if (!json.StartsWith("{", StringComparison.Ordinal) || !json.EndsWith("}", StringComparison.Ordinal)) throw new FormatException();
                        using (MemoryStream body = new MemoryStream(request.Body)) input = (PortalUnlock)new DataContractJsonSerializer(typeof(PortalUnlock)).ReadObject(body);
                    }
                    catch { throw new HttpFailure(400, "Ungültige Freigabeanfrage."); }
                    if (input == null || !PinSecurity.IsValidPin(input.Pin)) throw new HttpFailure(400, "Die PIN muss aus sechs Ziffern bestehen.");
                    string mode = input.Mode ?? "timed";
                    if (mode != "timed" && mode != "untilLock") throw new HttpFailure(400, "Bitte eine gültige Freigabeart wählen.");
                    if (mode == "untilLock")
                    {
                        if (input.Minutes != 0) throw new HttpFailure(400, "Die Freigabe bis zur Windows-Sperre hat keine feste Dauer.");
                    }
                    else if (input.Minutes != 5 && input.Minutes != 15 && input.Minutes != 30 && input.Minutes != 60) throw new HttpFailure(400, "Bitte 5, 15, 30 oder 60 Minuten wählen.");
                    action = new Request { Command = "unlock", Pin = input.Pin, Minutes = input.Minutes, Mode = mode };
                    input.Pin = null;
                }
                else if (request.Method == "POST" && request.Target == "/api/lock")
                {
                    if (Encoding.UTF8.GetString(request.Body).Trim() != "{}") throw new HttpFailure(400, "Ungültige Sperranfrage.");
                    action = new Request { Command = "lock" };
                }
                else throw new HttpFailure(404, "Diese Aktion ist nicht verfügbar.");
                Reply reply;
                try { reply = gateway(action); }
                finally { action.Pin = null; Array.Clear(request.Body, 0, request.Body.Length); }
                WriteJson(stream, reply != null && reply.Ok ? 200 : 400, ToPortalReply(reply));
                return;
            }
            if (request.Method != "GET") throw new HttpFailure(405, "Methode nicht erlaubt.");
            string file, type;
            switch (request.Target)
            {
                case "/": file = "index.html"; type = "text/html; charset=utf-8"; break;
                case "/app.js": file = "app.js"; type = "text/javascript; charset=utf-8"; break;
                case "/style.css": file = "style.css"; type = "text/css; charset=utf-8"; break;
                case "/favicon.png": file = "favicon.png"; type = "image/png"; break;
                case "/logo.png": file = "logo.png"; type = "image/png"; break;
                default: throw new HttpFailure(404, "Seite nicht gefunden.");
            }
            byte[] content;
            if (assetDirectory != null) content = File.ReadAllBytes(Path.Combine(assetDirectory, file));
            else using (Stream asset = Assembly.GetExecutingAssembly().GetManifestResourceStream("portal." + file))
            {
                if (asset == null) throw new HttpFailure(503, "Die PIN-Seite fehlt in dieser Installation.");
                using (MemoryStream buffer = new MemoryStream()) { asset.CopyTo(buffer); content = buffer.ToArray(); }
            }
            WriteResponse(stream, 200, type, content);
        }

        private void RequireBrowserRequest(HttpRequest request)
        {
            string supplied, origin, site;
            if (!request.Headers.TryGetValue("X-BrowserGuard-Token", out supplied) || !SameToken(supplied)) throw new HttpFailure(403, "Öffne die PIN-Seite über Browser Guard erneut.");
            bool hasOrigin = request.Headers.TryGetValue("Origin", out origin);
            if ((hasOrigin && !String.Equals(origin, Origin, StringComparison.Ordinal)) || (!hasOrigin && request.Method == "POST")) throw new HttpFailure(403, "Fremde Webseiten dürfen die PIN-Freigabe nicht aufrufen.");
            if (!request.Headers.TryGetValue("Sec-Fetch-Site", out site) || site != "same-origin") throw new HttpFailure(403, "Die PIN-Seite muss lokal geöffnet werden.");
        }
        private bool SameToken(string supplied)
        {
            if (supplied == null || supplied.Length != token.Length) return false;
            int difference = 0; for (int i = 0; i < token.Length; i++) difference |= supplied[i] ^ token[i];
            return difference == 0;
        }

        [DataContract] private sealed class PortalUnlock
        {
            [DataMember(Name = "pin")] public string Pin { get; set; }
            [DataMember(Name = "minutes")] public int Minutes { get; set; }
            [DataMember(Name = "mode", EmitDefaultValue = false)] public string Mode { get; set; }
        }
        [DataContract] private sealed class PortalReply
        {
            [DataMember(Name = "ok")] public bool Ok;
            [DataMember(Name = "error")] public string Error;
            [DataMember(Name = "state")] public PortalState State;
        }
        [DataContract] private sealed class PortalState
        {
            [DataMember(Name = "configured")] public bool Configured;
            [DataMember(Name = "locked")] public bool Locked;
            [DataMember(Name = "healthy")] public bool Healthy;
            [DataMember(Name = "expiresUtc")] public string ExpiresUtc;
            [DataMember(Name = "unlockMode")] public string UnlockMode;
            [DataMember(Name = "cooldownUntilUtc")] public string CooldownUntilUtc;
            [DataMember(Name = "message")] public string Message;
        }
        private static PortalReply ToPortalReply(Reply reply)
        {
            if (reply == null) return new PortalReply { Ok = false, Error = "Der Browser-Guard-Dienst antwortet nicht." };
            GuardStatus state = reply.Status;
            return new PortalReply { Ok = reply.Ok, Error = reply.Error, State = state == null ? null : new PortalState {
                Configured = state.Configured, Locked = state.Locked, Healthy = state.Healthy, ExpiresUtc = state.ExpiresUtc, UnlockMode = state.UnlockMode,
                CooldownUntilUtc = state.CooldownUntilUtc, Message = state.Message } };
        }
        private static void WriteJson(Stream stream, int status, PortalReply value)
        {
            using (MemoryStream buffer = new MemoryStream())
            {
                new DataContractJsonSerializer(typeof(PortalReply)).WriteObject(buffer, value);
                WriteResponse(stream, status, "application/json; charset=utf-8", buffer.ToArray());
            }
        }
        private static void WriteResponse(Stream stream, int status, string contentType, byte[] content)
        {
            string header = "HTTP/1.1 " + status.ToString(CultureInfo.InvariantCulture) + (status == 200 ? " OK" : " Error") + "\r\n" +
                "Content-Type: " + contentType + "\r\nContent-Length: " + content.Length.ToString(CultureInfo.InvariantCulture) + "\r\nConnection: close\r\n" +
                "Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n" +
                "Cross-Origin-Opener-Policy: same-origin\r\nCross-Origin-Resource-Policy: same-origin\r\n" +
                "Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'\r\n\r\n";
            byte[] encoded = Encoding.ASCII.GetBytes(header);
            stream.Write(encoded, 0, encoded.Length); stream.Write(content, 0, content.Length); stream.Flush();
        }
        public void Dispose()
        {
            if (stopping) return; stopping = true;
            if (listener != null) listener.Stop();
            lock (clients) { foreach (TcpClient client in clients) { try { client.Close(); } catch { } } }
            if (accepting != null) accepting.Join(1000);
        }
    }
}
