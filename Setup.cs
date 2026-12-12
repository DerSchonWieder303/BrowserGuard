using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

namespace BrowserGuardFirewall
{
    public sealed class SetupWindow : Form
    {
        private readonly string target = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "BrowserGuard Firewall");
        private readonly string data = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "BrowserGuardFirewall");
        private readonly Label info;
        private readonly Button install, remove, open;
        private readonly CheckBox erase;
        private static readonly string[] payloadFiles = {
            "BrowserGuard.exe", "BrowserGuardService.exe", "BrowserGuardUpdate.exe", "BrowserGuardBridge.exe",
            "ANLEITUNG.txt", "PRUEFBERICHT.txt", "ERWEITERUNG.txt",
            "extension/manifest.json", "extension/background.js", "extension/popup.html", "extension/popup.js", "extension/popup.css",
            "extension/icons/icon16.png", "extension/icons/icon32.png", "extension/icons/icon48.png", "extension/icons/icon128.png"
        };
        private const string NativeManifest = "browserguard-native-host.json";

        public SetupWindow()
        {
            Text = "Browser Guard Firewall · Einrichtung " + ProductInfo.Version;
            Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            ClientSize = new Size(690, 540);
            MinimumSize = new Size(706, 579);
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = Color.FromArgb(244, 247, 251);
            Font = new Font("Segoe UI", 10);
            Panel header = new Panel { Dock = DockStyle.Top, Height = 108, BackColor = Color.FromArgb(20, 45, 70) };
            header.Controls.Add(new Label { Text = "Browser Guard Firewall", ForeColor = Color.White, Font = new Font("Segoe UI Semibold", 24), AutoSize = true, Location = new Point(26, 18) });
            header.Controls.Add(new Label { Text = "Einrichtung ohne Store · Windows 10 / 11", ForeColor = Color.FromArgb(189, 215, 232), AutoSize = true, Location = new Point(29, 65) });
            Controls.Add(header);
            Controls.Add(new Label { Location = new Point(28, 132), Size = new Size(632, 88), Text = "Der Hintergrunddienst sperrt die ausgewählten Browser und gibt sie nach PIN-Eingabe zeitlich frei. Andere Programme bleiben unverändert.\r\n\r\nNach der Installation legst du die PIN und die Browser in der Oberfläche fest." });
            install = Button("Installieren / aktualisieren", 28, 234, 300);
            install.BackColor = Color.FromArgb(0, 115, 115); install.ForeColor = Color.White; install.FlatStyle = FlatStyle.Flat;
            install.Click += async delegate { await Perform(Install, "Installation abgeschlossen. PIN und Browser in der Oberfläche einrichten. Für automatische PIN-Weiterleitung ERWEITERUNG.txt lesen und den installierten extension-Ordner in Edge/Chrome laden."); };
            open = Button("Oberfläche öffnen", 346, 234, 312);
            open.Click += delegate { try { Process.Start(Path.Combine(target, "BrowserGuard.exe")); } catch (Exception error) { MessageBox.Show(this, error.Message, "Öffnen nicht möglich"); } };
            erase = new CheckBox { Location = new Point(30, 308), Size = new Size(628, 26), Text = "Bei Deinstallation auch PIN und Browserauswahl löschen" };
            Controls.Add(erase);
            remove = Button("Deinstallieren", 28, 344, 300);
            remove.Click += async delegate
            {
                if (MessageBox.Show(this, "Der Dienst und seine Sperrregeln werden entfernt. Die ausgewählten Browser haben danach wieder ihren normalen Netzwerkzugriff." + (erase.Checked ? "\r\nPIN und Browserauswahl werden ebenfalls gelöscht." : "\r\nPIN und Browserauswahl bleiben für eine spätere Neuinstallation erhalten."), "Browser Guard deinstallieren?", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
                bool eraseData = erase.Checked;
                await Perform(delegate { Uninstall(eraseData); }, "Browser Guard wurde entfernt. Andere Firewall-Regeln wurden nicht verändert.");
            };
            info = new Label { Location = new Point(28, 412), Size = new Size(630, 72), ForeColor = Color.FromArgb(55, 74, 90), Text = "Bereit. Die Installation benötigt Administratorrechte. Beim Installieren werden noch keine Browser gesperrt." };
            Controls.Add(info);
            Controls.Add(new Label { Location = new Point(28, 494), Size = new Size(630, 34), ForeColor = Color.DimGray, Text = "Nur ausgewählte EXE-Pfade · keine Store-Anmeldung · lokale PIN-Verarbeitung" });
        }
        private Button Button(string text, int x, int y, int width)
        {
            Button button = new Button { Text = text, Location = new Point(x, y), Size = new Size(width, 46), FlatStyle = FlatStyle.Flat };
            Controls.Add(button); return button;
        }
        private async Task Perform(Action operation, string success)
        {
            install.Enabled = remove.Enabled = open.Enabled = false;
            info.Text = "Bitte warten …";
            try { await Task.Run(operation); info.Text = success; }
            catch (Exception error) { info.Text = "Vorgang fehlgeschlagen: " + error.Message; }
            finally { install.Enabled = remove.Enabled = open.Enabled = true; }
        }
        private void Install()
        {
            RequireAdmin(); RejectReparse(target); RejectReparse(data);
            RequireClosedInterface();
            ValidateExistingState(target);
            ValidateExistingState(data);
            foreach (string directory in new[] { Path.Combine(target, "extension"), Path.Combine(target, "extension", "icons") })
            { RejectReparse(directory); ValidateExistingState(directory); }
            VerifyBridgeRegistration();
            bool existing = ServiceExists();
            if (existing) VerifyServicePath();
            Directory.CreateDirectory(target); ProtectDirectory(target, true);
            foreach (string directory in new[] { Path.Combine(target, "extension"), Path.Combine(target, "extension", "icons") })
            { Directory.CreateDirectory(directory); ProtectDirectory(directory, true); }
            Directory.CreateDirectory(data); ProtectDirectory(data, false);
            foreach (string name in new[] { "config.json", "config.json.bak", "config.json.tmp" })
            {
                string path = Path.Combine(data, name);
                RejectReparse(path);
                if (File.Exists(path)) ProtectFile(path, false);
            }
            Dictionary<string, byte[]> payload = LoadPayload();
            Dictionary<string, byte[]> previous = new Dictionary<string, byte[]>();
            foreach (string file in payloadFiles) { string path = Path.Combine(target, file); RejectReparse(path); if (File.Exists(path)) previous[file] = File.ReadAllBytes(path); }
            bool created = false;
            try
            {
                if (existing) StopService();
                foreach (KeyValuePair<string, byte[]> pair in payload)
                {
                    string path = Path.Combine(target, pair.Key);
                    File.WriteAllBytes(path, pair.Value);
                    ProtectFile(path);
                }
                string updateSource = Path.Combine(target, "update-source.json");
                RejectReparse(updateSource);
                if (!File.Exists(updateSource)) File.WriteAllText(updateSource, "{\"repository\":\"" + ProductInfo.DefaultRepository + "\"}", new UTF8Encoding(false));
                ProtectFile(updateSource);
                if (!existing)
                {
                    RunSc("create", Gateway.ServiceName, "binPath=", Quote(Path.Combine(target, "BrowserGuardService.exe")), "start=", "auto", "obj=", "LocalSystem", "DisplayName=", "Browser Guard Firewall");
                    created = true;
                }
                RunSc("description", Gateway.ServiceName, "Lokale zeitgesteuerte Browser-Netzwerksperre mit PIN. Verwaltet ausschließlich BrowserGuardFirewall-Regeln.");
                RunSc("failure", Gateway.ServiceName, "reset=", "86400", "actions=", "restart/5000/restart/5000/restart/5000");
                RunSc("failureflag", Gateway.ServiceName, "1");
                using (ServiceController controller = new ServiceController(Gateway.ServiceName)) { controller.Start(); controller.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(30)); }
                CreateShortcuts();
                RegisterBridge();
            }
            catch
            {
                try { if (ServiceExists()) StopService(); } catch { }
                foreach (string file in payloadFiles)
                {
                    string path = Path.Combine(target, file);
                    if (previous.ContainsKey(file)) { File.WriteAllBytes(path, previous[file]); ProtectFile(path); }
                    else if (File.Exists(path)) File.Delete(path);
                }
                if (created) { try { RunSc("delete", Gateway.ServiceName); } catch { } }
                else if (existing) { try { using (ServiceController controller = new ServiceController(Gateway.ServiceName)) { controller.Start(); } } catch { } }
                throw;
            }
        }
        private void Uninstall(bool eraseData)
        {
            RequireAdmin(); RejectReparse(target); RejectReparse(data);
            RequireClosedInterface();
            foreach (string file in payloadFiles) RejectReparse(Path.Combine(target, file));
            if (ServiceExists()) { VerifyServicePath(); StopService(); }
            new WindowsFirewallBackend().RemoveManagedRules();
            if (ServiceExists()) RunSc("delete", Gateway.ServiceName);
            RemoveShortcuts();
            UnregisterBridge();
            foreach (string file in payloadFiles)
            {
                string path = Path.Combine(target, file); RejectReparse(path);
                if (File.Exists(path)) File.Delete(path);
            }
            string updateSource = Path.Combine(target, "update-source.json"); RejectReparse(updateSource);
            if (File.Exists(updateSource)) File.Delete(updateSource);
            if (eraseData && Directory.Exists(data))
            {
                foreach (string name in new[] { "config.json", "config.json.bak", "config.json.tmp" })
                {
                    string path = Path.Combine(data, name); RejectReparse(path);
                    if (File.Exists(path)) File.Delete(path);
                }
                if (Directory.GetFileSystemEntries(data).Length == 0) Directory.Delete(data);
            }
            foreach (string directory in new[] { Path.Combine(target, "extension", "icons"), Path.Combine(target, "extension") })
            { RejectReparse(directory); if (Directory.Exists(directory) && Directory.GetFileSystemEntries(directory).Length == 0) Directory.Delete(directory); }
            if (Directory.Exists(target) && Directory.GetFileSystemEntries(target).Length == 0) Directory.Delete(target);
        }
        private void RequireClosedInterface()
        {
            foreach (string name in new[] { "BrowserGuard", "BrowserGuardBridge" })
            foreach (Process process in Process.GetProcessesByName(name))
            {
                using (process)
                {
                    string image;
                    try { image = process.MainModule.FileName; } catch { continue; }
                    if (String.Equals(image, Path.Combine(target, name + ".exe"), StringComparison.OrdinalIgnoreCase))
                        throw new InvalidOperationException("Bitte Browser Guard vollständig beenden und Edge/Chrome schließen oder die Browser-Guard-Erweiterung vorübergehend deaktivieren. Ist die manuelle PIN-Seite aktiv, im Browser-Guard-Symbol neben der Uhr 'Beenden' wählen.");
                }
            }
        }
        [DataContract]
        private sealed class BridgeManifest
        {
            [DataMember(Name = "name")] public string Name = BrowserBridgeInfo.HostName;
            [DataMember(Name = "description")] public string Description = "Browser Guard: lokale PIN-Freigabe";
            [DataMember(Name = "path")] public string Path;
            [DataMember(Name = "type")] public string Type = "stdio";
            [DataMember(Name = "allowed_origins")] public string[] Origins = { "chrome-extension://" + BrowserBridgeInfo.ExtensionId + "/" };
        }
        private static readonly string[] bridgeKeys = {
            @"SOFTWARE\Google\Chrome\NativeMessagingHosts\" + BrowserBridgeInfo.HostName,
            @"SOFTWARE\Microsoft\Edge\NativeMessagingHosts\" + BrowserBridgeInfo.HostName
        };
        private void VerifyBridgeRegistration()
        {
            string expected = Path.Combine(target, NativeManifest);
            RejectReparse(expected);
            foreach (RegistryView view in new[] { RegistryView.Registry32, RegistryView.Registry64 })
            using (RegistryKey machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
            foreach (string path in bridgeKeys)
            using (RegistryKey key = machine.OpenSubKey(path))
            {
                if (key == null) continue;
                object actual = key.GetValue("", null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (actual != null && (!(actual is string) || key.GetValueKind("") != RegistryValueKind.String || !String.Equals((string)actual, expected, StringComparison.OrdinalIgnoreCase)))
                    throw new InvalidOperationException("Die Browser-Guard-Browseranbindung ist bereits mit einer anderen Installation verbunden. Es wurde nichts überschrieben.");
            }
        }
        private void RegisterBridge()
        {
            VerifyBridgeRegistration();
            string manifest = Path.Combine(target, NativeManifest);
            byte[] previous = File.Exists(manifest) ? File.ReadAllBytes(manifest) : null;
            var added = new List<KeyValuePair<RegistryView, string>>();
            try
            {
                using (MemoryStream buffer = new MemoryStream())
                {
                    new DataContractJsonSerializer(typeof(BridgeManifest)).WriteObject(buffer, new BridgeManifest { Path = Path.Combine(target, "BrowserGuardBridge.exe") });
                    File.WriteAllBytes(manifest, buffer.ToArray()); ProtectFile(manifest);
                }
                foreach (RegistryView view in new[] { RegistryView.Registry32, RegistryView.Registry64 })
                using (RegistryKey machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
                foreach (string path in bridgeKeys)
                using (RegistryKey key = machine.CreateSubKey(path))
                {
                    if (key.GetValue("") == null) added.Add(new KeyValuePair<RegistryView, string>(view, path));
                    key.SetValue("", manifest, RegistryValueKind.String);
                }
            }
            catch
            {
                foreach (KeyValuePair<RegistryView, string> pair in added)
                using (RegistryKey machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, pair.Key))
                using (RegistryKey key = machine.OpenSubKey(pair.Value, true))
                { if (key != null && String.Equals(Convert.ToString(key.GetValue("")), manifest, StringComparison.OrdinalIgnoreCase)) key.DeleteValue("", false); }
                if (previous != null) { File.WriteAllBytes(manifest, previous); ProtectFile(manifest); }
                else if (File.Exists(manifest)) File.Delete(manifest);
                throw;
            }
        }
        private void UnregisterBridge()
        {
            string manifest = Path.Combine(target, NativeManifest);
            RejectReparse(manifest);
            foreach (RegistryView view in new[] { RegistryView.Registry32, RegistryView.Registry64 })
            using (RegistryKey machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view))
            foreach (string path in bridgeKeys)
            using (RegistryKey key = machine.OpenSubKey(path, true))
            {
                if (key != null && String.Equals(Convert.ToString(key.GetValue("")), manifest, StringComparison.OrdinalIgnoreCase)) key.DeleteValue("", false);
            }
            if (File.Exists(manifest)) File.Delete(manifest);
        }
        private void CreateShortcuts()
        {
            string directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "Browser Guard");
            RejectReparse(directory); Directory.CreateDirectory(directory);
            object shellObject = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell", true));
            try
            {
                dynamic shell = shellObject;
                foreach (string name in new[] { "Browser Guard Firewall", "Browser Guard PIN im Browser" })
                {
                    string path = Path.Combine(directory, name + ".lnk"); RejectReparse(path);
                    object linkObject = shell.CreateShortcut(path);
                    try
                    {
                        dynamic link = linkObject;
                        link.TargetPath = Path.Combine(target, "BrowserGuard.exe");
                        link.Arguments = name.EndsWith("Browser", StringComparison.Ordinal) ? "--browser-pin" : "";
                        link.WorkingDirectory = target; link.IconLocation = Path.Combine(target, "BrowserGuard.exe") + ",0";
                        link.Description = name; link.Save();
                    }
                    finally { if (Marshal.IsComObject(linkObject)) Marshal.FinalReleaseComObject(linkObject); }
                }
            }
            finally { if (Marshal.IsComObject(shellObject)) Marshal.FinalReleaseComObject(shellObject); }
        }
        private static void RemoveShortcuts()
        {
            string directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "Browser Guard");
            RejectReparse(directory);
            foreach (string name in new[] { "Browser Guard Firewall.lnk", "Browser Guard PIN im Browser.lnk" })
            {
                string path = Path.Combine(directory, name); RejectReparse(path);
                if (File.Exists(path)) File.Delete(path);
            }
            if (Directory.Exists(directory) && Directory.GetFileSystemEntries(directory).Length == 0) Directory.Delete(directory);
        }
        internal static Dictionary<string, byte[]> LoadPayload()
        {
            Dictionary<string, byte[]> result = new Dictionary<string, byte[]>(StringComparer.Ordinal);
            using (Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload.zip"))
            {
                if (stream == null) throw new InvalidDataException("Installationspaket fehlt.");
                using (ZipArchive archive = new ZipArchive(stream, ZipArchiveMode.Read))
                {
                    foreach (ZipArchiveEntry entry in archive.Entries)
                    {
                        if (Array.IndexOf(payloadFiles, entry.FullName) < 0 || result.ContainsKey(entry.FullName) || entry.Length > 10 * 1024 * 1024)
                            throw new InvalidDataException("Ungültiger Paketinhalt.");
                        using (Stream content = entry.Open()) using (MemoryStream copy = new MemoryStream()) { content.CopyTo(copy); result[entry.FullName] = copy.ToArray(); }
                    }
                }
            }
            if (result.Count != payloadFiles.Length) throw new InvalidDataException("Unvollständiges Installationspaket.");
            return result;
        }
        private static void ProtectDirectory(string path, bool usersRead)
        {
            DirectorySecurity security = new DirectorySecurity();
            security.SetAccessRuleProtection(true, false);
            security.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            foreach (WellKnownSidType sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
                security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null), FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            if (usersRead) security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.ReadAndExecute, inherit, PropagationFlags.None, AccessControlType.Allow));
            new DirectoryInfo(path).SetAccessControl(security);
        }
        private static void ProtectFile(string path) { ProtectFile(path, true); }
        private static void ProtectFile(string path, bool usersRead)
        {
            FileSecurity security = new FileSecurity();
            security.SetAccessRuleProtection(true, false);
            security.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            foreach (WellKnownSidType sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
                security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null), FileSystemRights.FullControl, AccessControlType.Allow));
            if (usersRead) security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.ReadAndExecute, AccessControlType.Allow));
            new FileInfo(path).SetAccessControl(security);
        }
        private static void ValidateExistingState(string directory)
        {
            if (!Directory.Exists(directory)) return;
            ValidateSecurity(new DirectoryInfo(directory).GetAccessControl(), directory);
            foreach (string path in Directory.GetFiles(directory))
            {
                RejectReparse(path);
                ValidateSecurity(new FileInfo(path).GetAccessControl(), path);
            }
        }
        private static void ValidateSecurity(FileSystemSecurity security, string path)
        {
            SecurityIdentifier owner = (SecurityIdentifier)security.GetOwner(typeof(SecurityIdentifier));
            if (!Trusted(owner)) throw new UnauthorizedAccessException("Ein vorhandener Browser-Guard-Ordner gehört nicht Administratoren oder SYSTEM. Bitte prüfe ihn vor der Installation: " + path);
            FileSystemRights write = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteAttributes |
                FileSystemRights.WriteExtendedAttributes | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
                FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType == AccessControlType.Allow && (rule.FileSystemRights & write) != 0 && !Trusted((SecurityIdentifier)rule.IdentityReference))
                    throw new UnauthorizedAccessException("Ein vorhandener Browser-Guard-Ordner oder eine Datei ist für normale Benutzer beschreibbar. Bitte prüfe zuerst: " + path);
            }
        }
        private static bool Trusted(SecurityIdentifier sid)
        {
            return sid.IsWellKnown(WellKnownSidType.LocalSystemSid) || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid);
        }
        private static void RejectReparse(string path)
        {
            string current = Path.GetFullPath(path);
            while (!String.IsNullOrEmpty(current))
            {
                if ((Directory.Exists(current) || File.Exists(current)) && (File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Verknüpfungen im Installationspfad werden nicht unterstützt.");
                current = Path.GetDirectoryName(current);
            }
        }
        private static void RequireAdmin()
        {
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
            { if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) throw new UnauthorizedAccessException("Administratorrechte erforderlich."); }
        }
        private static bool ServiceExists()
        {
            using (RegistryKey key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + Gateway.ServiceName)) { return key != null; }
        }
        private void VerifyServicePath()
        {
            using (RegistryKey key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + Gateway.ServiceName))
            {
                string actual = key == null ? "" : Convert.ToString(key.GetValue("ImagePath"));
                string expected = Quote(Path.Combine(target, "BrowserGuardService.exe"));
                if (!String.Equals(actual, expected, StringComparison.OrdinalIgnoreCase) || !String.Equals(Convert.ToString(key.GetValue("ObjectName")), "LocalSystem", StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("Ein gleichnamiger Dienst gehört zu einer anderen Installation. Es wurde nichts übernommen.");
            }
        }
        private static void StopService()
        {
            using (ServiceController controller = new ServiceController(Gateway.ServiceName))
            {
                if (controller.Status == ServiceControllerStatus.Stopped) return;
                if (controller.Status != ServiceControllerStatus.StopPending) controller.Stop();
                controller.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
            }
        }
        private static string Quote(string value)
        {
            StringBuilder output = new StringBuilder("\""); int slashes = 0;
            foreach (char c in value)
            {
                if (c == '\\') { slashes++; continue; }
                if (c == '"') { output.Append('\\', slashes * 2 + 1); output.Append('"'); slashes = 0; continue; }
                output.Append('\\', slashes); slashes = 0; output.Append(c);
            }
            output.Append('\\', slashes * 2); return output.Append('"').ToString();
        }
        private static void RunSc(params string[] args)
        {
            StringBuilder arguments = new StringBuilder();
            foreach (string arg in args) { if (arguments.Length > 0) arguments.Append(' '); arguments.Append(Quote(arg)); }
            ProcessStartInfo start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "sc.exe"), arguments.ToString()) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
            using (Process process = Process.Start(start))
            {
                string output = process.StandardOutput.ReadToEnd(); string error = process.StandardError.ReadToEnd();
                if (!process.WaitForExit(30000)) { process.Kill(); throw new System.TimeoutException("Zeitüberschreitung bei der Dienstverwaltung."); }
                if (process.ExitCode != 0) throw new InvalidOperationException("Dienstverwaltung: " + output.Trim() + " " + error.Trim());
            }
        }
    }
    public static class SetupProgram
    {
        [STAThread]
        public static void Main()
        {
            Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new SetupWindow());
        }
    }
}
