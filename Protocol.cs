using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.Principal;
using System.Text;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;
using Microsoft.Win32;

namespace BrowserGuardFirewall
{
    [DataContract]
    public sealed class Request
    {
        [DataMember] public string Command { get; set; }
        [DataMember] public string Pin { get; set; }
        [DataMember] public string NewPin { get; set; }
        [DataMember] public string ConfirmPin { get; set; }
        [DataMember] public int Minutes { get; set; }
        [DataMember] public string Mode { get; set; }
        [DataMember] public string[] Paths { get; set; }
    }

    [DataContract]
    public sealed class Reply
    {
        [DataMember] public bool Ok { get; set; }
        [DataMember] public string Error { get; set; }
        [DataMember] public GuardStatus Status { get; set; }
    }

    public static class WireProtocol
    {
        public const int Limit = 32768;
        public static void Write<T>(Stream stream, T value)
        {
            byte[] data;
            using (MemoryStream buffer = new MemoryStream())
            {
                new DataContractJsonSerializer(typeof(T)).WriteObject(buffer, value);
                data = buffer.ToArray();
            }
            if (data.Length > Limit) throw new InvalidDataException("Nachricht zu groß.");
            byte[] length = BitConverter.GetBytes(data.Length);
            stream.Write(length, 0, length.Length);
            stream.Write(data, 0, data.Length);
            stream.Flush();
        }

        private static byte[] ReadBytes(Stream stream, int count)
        {
            byte[] result = new byte[count];
            int offset = 0;
            while (offset < count)
            {
                int received = stream.Read(result, offset, count - offset);
                if (received == 0) throw new EndOfStreamException();
                offset += received;
            }
            return result;
        }

        public static T Read<T>(Stream stream)
        {
            int length = BitConverter.ToInt32(ReadBytes(stream, 4), 0);
            if (length < 2 || length > Limit) throw new InvalidDataException("Ungültige Nachrichtengröße.");
            byte[] data = ReadBytes(stream, length);
            int first = 0, last = data.Length - 1;
            while (first <= last && (data[first] == 32 || data[first] == 9 || data[first] == 10 || data[first] == 13)) first++;
            while (last >= first && (data[last] == 32 || data[last] == 9 || data[last] == 10 || data[last] == 13)) last--;
            if (first > last || data[first] != (byte)'{' || data[last] != (byte)'}') throw new InvalidDataException("Eine JSON-Objektnachricht wird erwartet.");
            using (MemoryStream buffer = new MemoryStream(data))
            {
                return (T)new DataContractJsonSerializer(typeof(T)).ReadObject(buffer);
            }
        }

        public static T ReadBounded<T>(Stream stream, int milliseconds)
        {
            Task<T> reading = Task.Run(() => Read<T>(stream));
            if (!reading.Wait(milliseconds))
            {
                stream.Dispose();
                throw new TimeoutException("Zeitüberschreitung beim Lesen.");
            }
            return reading.GetAwaiter().GetResult();
        }

        public static void WriteBounded<T>(Stream stream, T value, int milliseconds)
        {
            Task writing = Task.Run(() => Write(stream, value));
            if (!writing.Wait(milliseconds))
            {
                stream.Dispose();
                throw new TimeoutException("Zeitüberschreitung beim Schreiben.");
            }
            writing.GetAwaiter().GetResult();
        }
    }

    public static class Gateway
    {
        public const string PipeName = "BrowserGuardFirewall.v1";
        public const string ServiceName = "BrowserGuardFirewall";
        public static Reply Call(Request request)
        {
            try
            {
                using (NamedPipeClientStream pipe = new NamedPipeClientStream(".", PipeName,
                    PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation))
                {
                    pipe.Connect(2000);
                    VerifyServiceIdentity(pipe);
                    WireProtocol.WriteBounded(pipe, request, 3000);
                    return WireProtocol.ReadBounded<Reply>(pipe, 12000);
                }
            }
            catch (Exception)
            {
                return new Reply { Ok = false, Error = "Der Browser-Guard-Dienst ist nicht erreichbar oder konnte nicht sicher geprüft werden. Installiere zuerst die Einrichtung und prüfe danach den Dienststatus." };
            }
        }

        // Never send a PIN to an unprivileged process that squats on the pipe name.
        private static void VerifyServiceIdentity(NamedPipeClientStream pipe)
        {
            uint processId;
            if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out processId))
                throw new UnauthorizedAccessException();
            IntPtr manager = OpenSCManager(null, null, 1);
            if (manager == IntPtr.Zero) throw new UnauthorizedAccessException();
            IntPtr service = IntPtr.Zero;
            try
            {
                service = OpenService(manager, ServiceName, 4);
                if (service == IntPtr.Zero) throw new UnauthorizedAccessException();
                ServiceStatusProcess status;
                int needed;
                if (!QueryServiceStatusEx(service, 0, out status, Marshal.SizeOf(typeof(ServiceStatusProcess)), out needed) || status.State != 4 || status.ProcessId != processId)
                    throw new UnauthorizedAccessException();
                string expected = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                    "BrowserGuard Firewall", "BrowserGuardService.exe");
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + ServiceName))
                {
                    if (key == null || !String.Equals(Convert.ToString(key.GetValue("ImagePath")), "\"" + expected + "\"", StringComparison.OrdinalIgnoreCase)
                        || !String.Equals(Convert.ToString(key.GetValue("ObjectName")), "LocalSystem", StringComparison.OrdinalIgnoreCase))
                        throw new UnauthorizedAccessException();
                }
            }
            finally
            {
                if (service != IntPtr.Zero) CloseServiceHandle(service);
                CloseServiceHandle(manager);
            }
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
        [StructLayout(LayoutKind.Sequential)]
        private struct ServiceStatusProcess
        {
            public uint Type, State, ControlsAccepted, Win32ExitCode, ServiceSpecificExitCode,
                CheckPoint, WaitHint, ProcessId, ServiceFlags;
        }
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenSCManager(string machine, string database, uint access);
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenService(IntPtr manager, string name, uint access);
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool QueryServiceStatusEx(IntPtr service, int level, out ServiceStatusProcess status, int size, out int needed);
        [DllImport("advapi32.dll")]
        private static extern bool CloseServiceHandle(IntPtr handle);
    }

    public sealed class RequestHandler
    {
        private readonly GuardEngine engine;
        public RequestHandler(GuardEngine engine) { this.engine = engine; }
        public Reply Handle(Request request, bool administrator)
        {
            // Session-aware unlocks require an identity established by the server.
            return Handle(request, administrator, -1);
        }
        public Reply Handle(Request request, bool administrator, int clientSessionId)
        {
            return Handle(request, administrator, clientSessionId, engine.SessionEpoch);
        }
        public Reply Handle(Request request, bool administrator, int clientSessionId, long requestEpoch)
        {
            try
            {
                if (request == null || String.IsNullOrEmpty(request.Command))
                    throw new InvalidOperationException("Ungültige Anfrage.");
                GuardStatus state;
                switch (request.Command)
                {
                    case "status": state = engine.GetStatus(); break;
                    case "lock": state = engine.Lock(); break;
                    case "setup":
                        RequireAdministrator(administrator);
                        if (request.Pin != request.ConfirmPin) throw new InvalidOperationException("Die PIN-Wiederholung stimmt nicht überein.");
                        state = engine.Setup(request.Pin, request.Paths); break;
                    case "unlock": state = engine.Unlock(request.Pin, request.Minutes, request.Mode, clientSessionId, requestEpoch); break;
                    case "setBrowsers":
                        RequireAdministrator(administrator);
                        state = engine.UpdateBrowsers(request.Pin, request.Paths); break;
                    case "changePin":
                        if (request.NewPin != request.ConfirmPin) throw new InvalidOperationException("Die PIN-Wiederholung stimmt nicht überein.");
                        state = engine.ChangePin(request.Pin, request.NewPin); break;
                    default: throw new InvalidOperationException("Unbekannte Aktion.");
                }
                return new Reply { Ok = true, Status = state };
            }
            catch (GuardException error) { return Failure(error.Message); }
            catch (InvalidOperationException error) { return Failure(error.Message); }
            catch (Exception) { return Failure("Die Aktion konnte nicht abgeschlossen werden. Bitte prüfe den Dienst und die Windows-Firewall."); }
        }
        private Reply Failure(string message)
        {
            GuardStatus status = null;
            try { status = engine.GetStatus(); } catch { }
            return new Reply { Ok = false, Error = message, Status = status };
        }
        private static void RequireAdministrator(bool administrator)
        {
            if (!administrator) throw new InvalidOperationException("Für die Ersteinrichtung und Änderungen an der Browserauswahl sind Administratorrechte erforderlich. Starte die Oberfläche über 'Als Administrator einrichten'.");
        }
    }
}
