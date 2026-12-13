using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace BrowserGuardFirewall
{
    internal static class UpdateUiShutdown
    {
        internal static readonly int SignalId = (int)RegisterWindowMessage("BrowserGuard.UpdateShutdown.v1");
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern uint RegisterWindowMessage(string name);
    }

    public sealed class UpdatesWindow : Form
    {
        private readonly UpdateSourceStore source = new UpdateSourceStore();
        private readonly TextBox repository = new TextBox();
        private readonly Label info = new Label();
        private readonly Button check = new Button(), save = new Button(), install = new Button(), details = new Button(), elevate = new Button();
        private ReleaseUpdate latest;
        private bool busy;
        public UpdatesWindow()
        {
            Text = "Browser Guard · Updates " + ProductInfo.Version;
            Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            Font = new Font("Segoe UI", 10); BackColor = Color.FromArgb(242, 247, 248);
            ClientSize = new Size(700, 390); FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false; StartPosition = FormStartPosition.CenterParent;
            Controls.Add(new Label { Text = "Updates über GitHub", Location = new Point(26, 22), Size = new Size(650, 37), Font = new Font("Segoe UI Semibold", 21), ForeColor = Color.FromArgb(16, 51, 70) });
            Controls.Add(new Label { Text = "Installierte Version " + ProductInfo.Version + " · Öffentliche GitHub Releases", Location = new Point(29, 68), Size = new Size(640, 25), ForeColor = Color.DimGray });
            Controls.Add(new Label { Text = "Update-Quelle · Benutzername/Repository", Location = new Point(28, 110), Size = new Size(630, 24) });
            repository.SetBounds(28, 141, 450, 30); repository.ReadOnly = !UpdateFileSecurity.IsAdministrator(); Controls.Add(repository);
            Configure(save, "Quelle speichern", 491, 137, 180); save.Enabled = !repository.ReadOnly;
            save.Click += delegate
            {
                try { source.Save(repository.Text); repository.Text = source.Read().FullName; latest = null; install.Enabled = details.Enabled = false; info.Text = "Update-Quelle gespeichert. Prüfe jetzt die verfügbaren Releases."; }
                catch (Exception error) { info.Text = error.Message; }
            };
            Configure(elevate, "Quelle als Administrator ändern", 28, 182, 300);
            elevate.Visible = repository.ReadOnly;
            elevate.Click += delegate
            {
                try { Process.Start(new ProcessStartInfo { FileName = Application.ExecutablePath, Arguments = "--updates", UseShellExecute = true, Verb = "runas" }); Close(); }
                catch (Win32Exception error) { info.Text = error.NativeErrorCode == 1223 ? "Administratorfreigabe abgebrochen." : error.Message; }
            };
            info.SetBounds(28, 230, 640, 64); info.ForeColor = Color.FromArgb(55, 74, 90); Controls.Add(info);
            Configure(check, "Auf Updates prüfen", 28, 316, 200); check.Click += async delegate { await Check(); };
            Configure(details, "Release ansehen", 240, 316, 180); details.Enabled = false;
            details.Click += delegate { if (latest != null) Process.Start(new ProcessStartInfo { FileName = latest.ReleasePage.AbsoluteUri, UseShellExecute = true }); };
            Configure(install, "Update installieren", 432, 316, 238); install.Enabled = false;
            install.BackColor = Color.FromArgb(16, 51, 70); install.ForeColor = Color.White;
            install.Click += delegate { Install(); };
            try { repository.Text = source.Read().FullName; info.Text = "Die Prüfung verändert deine Browser-Sperre nicht. Eine Installation benötigt deine Windows-Administratorfreigabe."; }
            catch (Exception error) { info.Text = error.Message; }
        }
        private void Configure(Button button, string text, int x, int y, int width)
        { button.Text = text; button.SetBounds(x, y, width, 40); button.FlatStyle = FlatStyle.Flat; Controls.Add(button); }
        private async Task Check()
        {
            if (busy) return; busy = true; check.Enabled = save.Enabled = install.Enabled = details.Enabled = false;
            info.Text = "Prüfe GitHub Releases …";
            try
            {
                UpdateRepository selected = source.Read();
                latest = await Task.Run(() => new GitHubUpdateClient().CheckLatest(selected));
                if (IsDisposed) return;
                info.Text = latest.Available ? "Version " + latest.Version.ToString(3) + " ist verfügbar aus " + selected.FullName + ". Nach deiner Administratorfreigabe wird das Update geprüft und automatisch installiert. Browser Guard schließt dafür vorübergehend; PIN und Browserauswahl bleiben erhalten." : "Browser Guard ist aktuell. Neueste stabile GitHub-Version: " + latest.Version.ToString(3) + ".";
                install.Enabled = latest.Available; details.Enabled = true;
            }
            catch (Exception error) { if (!IsDisposed) { latest = null; info.Text = error.Message; } }
            finally { busy = false; if (!IsDisposed) { check.Enabled = true; save.Enabled = !repository.ReadOnly; } }
        }
        private void Install()
        {
            if (latest == null || !latest.Available) return;
            try
            {
                string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "BrowserGuard Firewall", "BrowserGuardUpdate.exe");
                if (!File.Exists(path)) throw new InvalidOperationException("Bitte Version " + ProductInfo.Version + " zuerst mit der Installations-EXE installieren. Danach ist die integrierte Update-Installation verfügbar.");
                info.Text = "Die geschützte Update-Anwendung lädt und prüft das Update. Anschließend wird es automatisch installiert. Browser Guard wird jetzt für die Aktualisierung geschlossen.";
                using (Process started = Process.Start(new ProcessStartInfo { FileName = path, Arguments = "--auto-update", UseShellExecute = true, Verb = "runas" }))
                { if (started == null) throw new InvalidOperationException("Die Update-Anwendung konnte nicht gestartet werden."); }
                // Closing the GUI and local portal releases their binaries for setup.
                // The separate Windows service continues to enforce its firewall rules.
                Application.Exit();
            }
            catch (Win32Exception error) { info.Text = error.NativeErrorCode == 1223 ? "Update abgebrochen. Die installierte Version bleibt erhalten." : error.Message; }
            catch (Exception error) { info.Text = error.Message; }
        }

        protected override void WndProc(ref Message message)
        {
            if (UpdateUiShutdown.SignalId != 0 && message.Msg == UpdateUiShutdown.SignalId)
            {
                // This window may be a modal child of the tray application.
                // The update signal requests the whole GUI process to leave.
                Application.Exit();
                message.Result = IntPtr.Zero;
                return;
            }
            base.WndProc(ref message);
        }
    }

    public sealed class ElevatedUpdateWindow : Form
    {
        private readonly Label info = new Label();
        private readonly Button download = new Button();
        private readonly UpdateRepository repository;
        private ReleaseUpdate latest;
        private bool busy;
        private readonly bool automatic;
        public ElevatedUpdateWindow(bool automatic = false)
        {
            this.automatic = automatic;
            Text = "Browser Guard · Update installieren";
            Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            Font = new Font("Segoe UI", 10); ClientSize = new Size(660, 300);
            StartPosition = FormStartPosition.CenterScreen; BackColor = Color.FromArgb(242, 247, 248);
            FormBorderStyle = FormBorderStyle.FixedDialog; MaximizeBox = false;
            Controls.Add(new Label { Text = "Browser Guard aktualisieren", Location = new Point(25, 22), Size = new Size(610, 42), Font = new Font("Segoe UI Semibold", 20) });
            info.SetBounds(27, 85, 600, 115); Controls.Add(info);
            download.Text = "Update prüfen und automatisch installieren"; download.SetBounds(27, 225, 602, 44); download.Enabled = false;
            download.BackColor = Color.FromArgb(16, 51, 70); download.ForeColor = Color.White; download.FlatStyle = FlatStyle.Flat; Controls.Add(download);
            download.Click += async delegate { await DownloadAndStart(); };
            try { repository = new UpdateSourceStore().Read(); }
            catch (Exception error) { info.Text = error.Message; }
            Shown += async delegate { if (repository != null) await Check(); };
            FormClosing += delegate(object sender, FormClosingEventArgs e) { if (busy && e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; info.Text = "Bitte den laufenden Download oder die geöffnete Installation abschließen."; } };
        }
        private async Task Check()
        {
            info.Text = "Quelle: " + repository.FullName + "\r\nPrüfe das neueste stabile Release erneut …";
            try
            {
                latest = await Task.Run(() => new GitHubUpdateClient().CheckLatest(repository));
                if (IsDisposed) return;
                info.Text = latest.Available ? "Quelle: " + repository.FullName + "\r\nNeue Version: " + latest.Version.ToString(3) + "\r\nDownload und SHA-256-Prüfung erfolgen im geschützten Update-Ordner. Danach wird automatisch installiert. Browser Guard schließt vorübergehend; PIN und Browserauswahl bleiben erhalten." : "Für diese Installation ist kein neueres stabiles Release vorhanden.";
                download.Enabled = latest.Available;
                if (automatic && latest.Available) await DownloadAndStart();
            }
            catch (Exception error) { if (!IsDisposed) info.Text = error.Message; }
        }
        private async Task DownloadAndStart()
        {
            if (busy || latest == null || !latest.Available) return;
            busy = true; download.Enabled = false;
            info.Text = "Lade Version " + latest.Version.ToString(3) + " von " + repository.FullName + " und prüfe die SHA-256-Prüfsumme …";
            string staging = null, installer = null;
            bool handedOff = false;
            try
            {
                staging = UpdateFileSecurity.CreateStagingDirectory();
                installer = await Task.Run(() => new GitHubUpdateClient().DownloadInstaller(latest, staging));
                File.SetAccessControl(installer, UpdateFileSecurity.FileAcl(false));
                using (FileStream held = new FileStream(installer, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    info.Text = "Prüfung erfolgreich. Das Update wird jetzt automatisch installiert. Diese Update-Anwendung wird dafür geschlossen; PIN und Browserauswahl bleiben erhalten.";
                    using (Process process = Process.Start(new ProcessStartInfo { FileName = installer, Arguments = "--auto-update", WorkingDirectory = staging, UseShellExecute = true }))
                    { if (process == null) throw new InvalidOperationException("Der Installer konnte nicht gestartet werden."); }
                    handedOff = true;
                }
                // Exit before setup replaces this helper. The installer remains
                // protected by the administrator-only staging directory.
                busy = false; Application.Exit();
            }
            catch (Exception error) { info.Text = "Update nicht ausgeführt: " + error.Message; }
            finally
            {
                if (!handedOff && installer != null) { try { File.Delete(installer); } catch { } }
                if (!handedOff && staging != null) { try { if (Directory.Exists(staging) && Directory.GetFileSystemEntries(staging).Length == 0) Directory.Delete(staging); } catch { } }
                busy = false; if (!IsDisposed) download.Enabled = latest.Available;
            }
        }
    }
    public static class UpdateProgram
    {
        [STAThread] public static void Main(string[] args)
        {
            if (!UpdateFileSecurity.IsAdministrator()) return;
            Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
            bool automatic = Array.Exists(args, delegate(string argument) { return String.Equals(argument, "--auto-update", StringComparison.OrdinalIgnoreCase); });
            Application.Run(new ElevatedUpdateWindow(automatic));
        }
    }
}
