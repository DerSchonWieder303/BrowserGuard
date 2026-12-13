using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Principal;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace BrowserGuardFirewall
{
    public static class GuiProgram
    {
        [STAThread]
        public static void Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            if (args.Any(a => String.Equals(a, "--updates", StringComparison.OrdinalIgnoreCase))) { Application.Run(new UpdatesWindow()); return; }
            bool preview = args.Any(a => String.Equals(a, "--preview", StringComparison.OrdinalIgnoreCase));
            bool browserMode = args.Any(a => String.Equals(a, "--browser-pin", StringComparison.OrdinalIgnoreCase));
            Func<Request, Reply> gateway = preview ? new Func<Request, Reply>(PreviewGateway.Call) : new Func<Request, Reply>(Gateway.Call);
            Application.Run(new MainForm(gateway, preview, browserMode));
        }
    }

    internal sealed class BrowserEntry
    {
        public string Name;
        public string Path;
        public override string ToString() { return Name; }
    }

    internal sealed class ShieldMark : Control
    {
        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            e.Graphics.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            using (var shield = new SolidBrush(Color.FromArgb(98, 222, 194)))
            using (var ink = new SolidBrush(Color.FromArgb(16, 51, 70)))
            using (var pen = new Pen(Color.FromArgb(16, 51, 70), 3.5f))
            {
                e.Graphics.FillPolygon(shield, new PointF[] { new PointF(23, 2), new PointF(43, 10), new PointF(40, 31), new PointF(34, 41), new PointF(23, 49), new PointF(12, 41), new PointF(6, 31), new PointF(3, 10) });
                e.Graphics.DrawArc(pen, 16, 15, 14, 17, 180, 180);
                e.Graphics.FillRectangle(ink, 13, 24, 20, 15);
                using (var mint = new SolidBrush(Color.FromArgb(98, 222, 194))) e.Graphics.FillEllipse(mint, 21, 28, 4, 4);
            }
        }
    }

    public sealed class MainForm : Form
    {
        private static readonly Color Ink = Color.FromArgb(16, 51, 70);
        private static readonly Color Muted = Color.FromArgb(84, 105, 117);
        private static readonly Color Teal = Color.FromArgb(0, 124, 106);
        private static readonly Color Canvas = Color.FromArgb(241, 246, 247);
        private readonly Func<Request, Reply> call;
        private readonly bool preview;
        private readonly bool administrator;
        private readonly CheckedListBox browserList = new CheckedListBox();
        private readonly Label browserPath = new Label();
        private readonly Label stateTitle = new Label();
        private readonly Label stateText = new Label();
        private readonly Label countdown = new Label();
        private readonly Label feedback = new Label();
        private readonly Label connectionText = new Label();
        private readonly TextBox pin = new TextBox();
        private readonly TextBox setupPin = new TextBox();
        private readonly TextBox setupConfirm = new TextBox();
        private readonly TextBox oldPin = new TextBox();
        private readonly TextBox newPin = new TextBox();
        private readonly TextBox newConfirm = new TextBox();
        private readonly ComboBox minutes = new ComboBox();
        private readonly Button refresh = new Button();
        private readonly Button unlock = new Button();
        private readonly Button lockNow = new Button();
        private readonly Button browse = new Button();
        private readonly Button saveBrowsers = new Button();
        private readonly Button setup = new Button();
        private readonly Button changePin = new Button();
        private readonly Button elevate = new Button();
        private readonly Button browserPin = new Button();
        private readonly Button updates = new Button();
        private BrowserPinServer portal;
        private NotifyIcon tray;
        private bool exitRequested;
        private readonly Panel setupCard = new Panel();
        private readonly Panel unlockCard = new Panel();
        private readonly Panel changeCard = new Panel();
        private readonly Timer timer = new Timer();
        private GuardStatus lastStatus;
        private bool busy;
        private bool connected;
        private bool browserEdited;
        private int ticks;

        public MainForm(Func<Request, Reply> gateway, bool isPreview, bool browserMode = false)
        {
            call = gateway;
            preview = isPreview;
            administrator = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
            Text = "Browser Guard · PIN-Webschutz " + ProductInfo.Version;
            Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            StartPosition = FormStartPosition.CenterScreen;
            Size = new Size(1080, 880);
            MinimumSize = new Size(970, 790);
            Font = new Font("Segoe UI", 10f);
            BackColor = Canvas;
            AutoScaleMode = AutoScaleMode.Dpi;
            BuildLayout();
            DiscoverBrowsers();
            Shown += async delegate { if (browserMode) { OpenBrowserPin(); if (tray != null) Hide(); } await RefreshStatus(); };
            timer.Interval = 1000;
            timer.Tick += async delegate { RenderCountdown(); ticks++; if (ticks % 5 == 0 && !busy) await RefreshStatus(); };
            timer.Start();
            FormClosing += delegate(object sender, FormClosingEventArgs e)
            {
                if (!exitRequested && portal != null && tray != null && e.CloseReason == CloseReason.UserClosing)
                { e.Cancel = true; Hide(); }
            };
            FormClosed += delegate { timer.Stop(); timer.Dispose(); ClearPins(); if (portal != null) portal.Dispose(); if (tray != null) tray.Dispose(); };
        }

        protected override void WndProc(ref Message message)
        {
            if (UpdateUiShutdown.SignalId != 0 && message.Msg == UpdateUiShutdown.SignalId)
            {
                // Update shutdown must close the process, including tray mode,
                // rather than being interpreted as the ordinary hide-to-tray X.
                exitRequested = true;
                Close();
                message.Result = IntPtr.Zero;
                return;
            }
            base.WndProc(ref message);
        }

        private void BuildLayout()
        {
            var root = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3, Margin = Padding.Empty };
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 104));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 39));
            Controls.Add(root);
            var header = new Panel { Dock = DockStyle.Fill, BackColor = Ink, Margin = Padding.Empty };
            header.Controls.Add(new ShieldMark { Location = new Point(26, 19), Size = new Size(48, 52), BackColor = Ink });
            var title = TextLabel("Browser Guard", 23, FontStyle.Bold, Color.White);
            title.Location = new Point(86, 13); title.Size = new Size(360, 40); header.Controls.Add(title);
            var subtitle = TextLabel("PIN-Webschutz für Windows", 10, FontStyle.Regular, Color.FromArgb(188, 218, 223));
            subtitle.Location = new Point(88, 55); subtitle.Size = new Size(380, 22); header.Controls.Add(subtitle);
            var badge = TextLabel(preview ? "VORSCHAU · KEIN SCHUTZ" : administrator ? "ADMINISTRATOR-MODUS" : "OHNE STORE", 9, FontStyle.Bold, Color.FromArgb(112, 228, 201));
            badge.TextAlign = ContentAlignment.MiddleRight; badge.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            badge.Location = new Point(720, 11); badge.Size = new Size(290, 28); header.Controls.Add(badge);
            header.SizeChanged += delegate { badge.Left = Math.Max(500, header.ClientSize.Width - badge.Width - 24); };
            ConfigureButton(browserPin, "PIN-Seite im Browser öffnen", false); browserPin.Size = new Size(246, 36); browserPin.Top = 50; browserPin.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            browserPin.Click += delegate { OpenBrowserPin(); }; header.Controls.Add(browserPin);
            header.SizeChanged += delegate { browserPin.Left = header.ClientSize.Width - browserPin.Width - 24; };
            ConfigureButton(updates, "GitHub-Updates", false); updates.Size = new Size(150, 36); updates.Top = 50; updates.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            updates.Click += delegate { using (UpdatesWindow window = new UpdatesWindow()) window.ShowDialog(this); }; header.Controls.Add(updates);
            header.SizeChanged += delegate { updates.Left = header.ClientSize.Width - browserPin.Width - updates.Width - 36; };
            root.Controls.Add(header, 0, 0);

            var scroll = new Panel { Dock = DockStyle.Fill, AutoScroll = true, Padding = new Padding(25, 22, 25, 12), Margin = Padding.Empty };
            root.Controls.Add(scroll, 0, 1);
            var body = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 2, RowCount = 4, Margin = Padding.Empty, Padding = Padding.Empty };
            body.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 49));
            body.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 51));
            scroll.Controls.Add(body);
            var state = Card(112);
            state.Margin = new Padding(0, 0, 0, 18);
            stateTitle.Font = new Font("Segoe UI", 18f, FontStyle.Bold); stateTitle.ForeColor = Ink;
            stateTitle.Location = new Point(22, 14); stateTitle.Size = new Size(640, 33); state.Controls.Add(stateTitle);
            stateText.ForeColor = Muted; stateText.Location = new Point(24, 52); stateText.Size = new Size(720, 24); state.Controls.Add(stateText);
            countdown.Font = new Font("Segoe UI", 10f, FontStyle.Bold); countdown.ForeColor = Teal; countdown.Location = new Point(24, 79); countdown.Size = new Size(710, 24); state.Controls.Add(countdown);
            ConfigureButton(refresh, "Status prüfen", false); refresh.Size = new Size(132, 38); refresh.Location = new Point(810, 36); refresh.Anchor = AnchorStyles.Top | AnchorStyles.Right; refresh.Click += async delegate { await RefreshStatus(); }; state.Controls.Add(refresh);
            state.SizeChanged += delegate { refresh.Left = state.ClientSize.Width - refresh.Width - 22; stateTitle.Width = Math.Max(250, refresh.Left - 34); stateText.Width = Math.Max(250, refresh.Left - 34); };
            body.Controls.Add(state, 0, 0); body.SetColumnSpan(state, 2);

            var browsers = Card(356); browsers.Margin = new Padding(0, 0, 10, 16);
            var browserTitle = TextLabel("Geschützte Browser", 15, FontStyle.Bold, Ink); browserTitle.SetBounds(20, 17, 380, 30); browsers.Controls.Add(browserTitle);
            var browserDesc = TextLabel("Diese Browser erhalten nur nach PIN-Freigabe\nZugang zum Internet.", 9.5f, FontStyle.Regular, Muted); browserDesc.SetBounds(21, 55, 390, 46); browsers.Controls.Add(browserDesc);
            browserList.CheckOnClick = true; browserList.BorderStyle = BorderStyle.None; browserList.BackColor = Color.FromArgb(248, 251, 251); browserList.ForeColor = Ink; browserList.IntegralHeight = false; browserList.SetBounds(22, 112, 390, 104); browserList.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right; browserList.ItemCheck += delegate { browserEdited = true; };
            browserList.SelectedIndexChanged += delegate { var item = browserList.SelectedItem as BrowserEntry; browserPath.Text = item == null ? "" : item.Path; };
            browsers.Controls.Add(browserList);
            browserPath.Font = new Font("Segoe UI", 8); browserPath.ForeColor = Muted; browserPath.SetBounds(22, 222, 390, 34); browserPath.AutoEllipsis = true; browserPath.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right; browsers.Controls.Add(browserPath);
            ConfigureButton(browse, "Browser hinzufügen …", false); browse.SetBounds(22, 265, 186, 36); browse.Click += delegate { SelectBrowser(); }; browsers.Controls.Add(browse);
            var extensionSetup = new Button();
            ConfigureButton(extensionSetup, "PIN-Weiterleitung einrichten", false); extensionSetup.SetBounds(216, 265, 218, 36);
            extensionSetup.Click += delegate
            {
                try { Process.Start(new ProcessStartInfo { FileName = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "ERWEITERUNG.txt"), UseShellExecute = true }); }
                catch { ShowFeedback("Die Anleitung fehlt. Lade in Edge/Chrome den installierten extension-Ordner als entpackte Erweiterung. Die Schritte stehen auch im GitHub-Release.", true); }
            };
            browsers.Controls.Add(extensionSetup);
            ConfigureButton(saveBrowsers, "Auswahl speichern", true); saveBrowsers.SetBounds(22, 309, 186, 36); saveBrowsers.Click += async delegate { await SaveBrowsers(); }; browsers.Controls.Add(saveBrowsers);
            ConfigureButton(elevate, "Als Administrator einrichten", false); elevate.SetBounds(216, 309, 218, 36); elevate.Click += delegate { RelaunchElevated(); }; browsers.Controls.Add(elevate);
            body.Controls.Add(browsers, 0, 1);

            var right = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 1, Margin = new Padding(10, 0, 0, 16) };
            unlockCard.Dock = DockStyle.Top; unlockCard.Height = 234; unlockCard.BackColor = Color.White; unlockCard.Padding = Padding.Empty; unlockCard.Margin = Padding.Empty;
            var unlockTitle = TextLabel("Internet vorübergehend freigeben", 15, FontStyle.Bold, Ink); unlockTitle.SetBounds(20, 17, 420, 30); unlockCard.Controls.Add(unlockTitle);
            var unlockDesc = TextLabel("Zeitlich begrenzt oder bis zur nächsten Windows-Sperre.", 9.5f, FontStyle.Regular, Muted); unlockDesc.SetBounds(21, 54, 420, 25); unlockCard.Controls.Add(unlockDesc);
            AddPin(unlockCard, pin, "Deine PIN", 22, 90, 233);
            var durationLabel = TextLabel("Freigabedauer", 9, FontStyle.Bold, Ink); durationLabel.SetBounds(269, 90, 160, 22); unlockCard.Controls.Add(durationLabel);
            minutes.DropDownStyle = ComboBoxStyle.DropDownList; minutes.Items.AddRange(new object[] { "5 Minuten", "15 Minuten", "30 Minuten", "60 Minuten", "Bis zur PC-Sperre" }); minutes.SelectedIndex = 0; minutes.SetBounds(270, 114, 160, 32); unlockCard.Controls.Add(minutes);
            ConfigureButton(unlock, "Mit PIN freigeben", true); unlock.SetBounds(22, 174, 218, 39); unlock.Click += async delegate { await Unlock(); }; unlockCard.Controls.Add(unlock);
            ConfigureButton(lockNow, "Sofort sperren", false); lockNow.SetBounds(251, 174, 180, 39); lockNow.Click += async delegate { await Lock(); }; unlockCard.Controls.Add(lockNow);
            pin.KeyDown += async delegate(object sender, KeyEventArgs e) { if (e.KeyCode == Keys.Enter && unlock.Enabled) { e.SuppressKeyPress = true; await Unlock(); } };
            right.Controls.Add(unlockCard, 0, 0);

            setupCard.Dock = DockStyle.Top; setupCard.Height = 234; setupCard.BackColor = Color.White; setupCard.Margin = Padding.Empty;
            var setupTitle = TextLabel("Browser Guard einrichten", 15, FontStyle.Bold, Ink); setupTitle.SetBounds(20, 17, 420, 30); setupCard.Controls.Add(setupTitle);
            var setupDesc = TextLabel("Wähle die Browser links und lege sechs Ziffern als PIN fest.", 9.5f, FontStyle.Regular, Muted); setupDesc.SetBounds(21, 54, 420, 26); setupCard.Controls.Add(setupDesc);
            AddPin(setupCard, setupPin, "Neue PIN", 22, 90, 197); AddPin(setupCard, setupConfirm, "PIN wiederholen", 232, 90, 197);
            ConfigureButton(setup, "PIN einrichten und sperren", true); setup.SetBounds(22, 174, 260, 39); setup.Click += async delegate { await Setup(); }; setupCard.Controls.Add(setup);
            right.Controls.Add(setupCard, 0, 1);
            var setupHint = TextLabel("Administratorrechte sind nur für Einrichtung und Browserauswahl nötig.\nDie tägliche PIN-Freigabe funktioniert auch mit einem Standardkonto.", 9, FontStyle.Regular, Muted); setupHint.Height = 60; setupHint.Dock = DockStyle.Top; setupHint.Margin = new Padding(4, 14, 0, 0); right.Controls.Add(setupHint, 0, 2);
            body.Controls.Add(right, 1, 1);

            changeCard.Dock = DockStyle.Top; changeCard.Height = 154; changeCard.BackColor = Color.White; changeCard.Margin = new Padding(0, 0, 0, 14);
            var changeTitle = TextLabel("PIN ändern", 13, FontStyle.Bold, Ink); changeTitle.SetBounds(20, 10, 180, 26); changeCard.Controls.Add(changeTitle);
            AddPin(changeCard, oldPin, "Bisherige PIN", 22, 43, 170); AddPin(changeCard, newPin, "Neue PIN · sechs Ziffern", 207, 43, 185); AddPin(changeCard, newConfirm, "Neue PIN wiederholen", 407, 43, 185);
            ConfigureButton(changePin, "PIN ändern", false); changePin.SetBounds(615, 67, 144, 36); changePin.Click += async delegate { await ChangePin(); }; changeCard.Controls.Add(changePin);
            var changeHint = TextLabel("Die PIN wird nur als gesalzener Prüfwert gespeichert.", 8.5f, FontStyle.Regular, Muted); changeHint.SetBounds(22, 116, 800, 22); changeCard.Controls.Add(changeHint);
            body.Controls.Add(changeCard, 0, 2); body.SetColumnSpan(changeCard, 2);

            feedback.Font = new Font("Segoe UI", 10f, FontStyle.Bold); feedback.ForeColor = Teal; feedback.AutoSize = false; feedback.Dock = DockStyle.Top; feedback.Height = 46; feedback.Margin = new Padding(2, 0, 0, 0);
            body.Controls.Add(feedback, 0, 3); body.SetColumnSpan(feedback, 2);
            var foot = new Panel { Dock = DockStyle.Fill, BackColor = Color.FromArgb(230, 239, 241), Margin = Padding.Empty };
            connectionText.ForeColor = Muted; connectionText.Font = new Font("Segoe UI", 8.5f); connectionText.SetBounds(25, 8, 1020, 26); connectionText.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right; foot.Controls.Add(connectionText); root.Controls.Add(foot, 0, 2);
            stateTitle.Text = preview ? "Vorschau der Anwendung" : "Verbindung wird geprüft …";
            stateText.Text = "Browser Guard arbeitet lokal auf diesem Windows-PC.";
            UpdateEnabled();
        }

        private static Panel Card(int height)
        {
            return new Panel { Dock = DockStyle.Top, Height = height, BackColor = Color.White, Margin = Padding.Empty, Padding = Padding.Empty };
        }

        private static Label TextLabel(string text, float size, FontStyle style, Color color)
        {
            return new Label { Text = text, Font = new Font("Segoe UI", size, style), ForeColor = color, AutoSize = false, BackColor = Color.Transparent };
        }

        private static void ConfigureButton(Button button, string text, bool primary)
        {
            button.Text = text; button.FlatStyle = FlatStyle.Flat; button.FlatAppearance.BorderSize = primary ? 0 : 1;
            button.FlatAppearance.BorderColor = Color.FromArgb(181, 202, 208); button.BackColor = primary ? Ink : Color.White;
            button.ForeColor = primary ? Color.White : Ink; button.Font = new Font("Segoe UI", 9f, FontStyle.Bold); button.Cursor = Cursors.Hand;
        }

        private static void AddPin(Control parent, TextBox input, string label, int x, int y, int width)
        {
            var caption = TextLabel(label, 9f, FontStyle.Bold, Ink); caption.SetBounds(x, y, width, 22); parent.Controls.Add(caption);
            input.UseSystemPasswordChar = true; input.MaxLength = 6; input.Font = new Font("Segoe UI", 15); input.BorderStyle = BorderStyle.FixedSingle;
            input.SetBounds(x, y + 24, width, 35); input.AccessibleName = label; input.ShortcutsEnabled = false;
            input.KeyPress += delegate(object sender, KeyPressEventArgs e) { if (!Char.IsControl(e.KeyChar) && (e.KeyChar < '0' || e.KeyChar > '9')) e.Handled = true; };
            parent.Controls.Add(input);
        }

        private void DiscoverBrowsers()
        {
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string pfx86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            AddInstalled("Microsoft Edge", Path.Combine(pfx86, @"Microsoft\Edge\Application\msedge.exe"));
            AddInstalled("Microsoft Edge", Path.Combine(pf, @"Microsoft\Edge\Application\msedge.exe"));
            AddInstalled("Google Chrome", Path.Combine(pf, @"Google\Chrome\Application\chrome.exe"));
            AddInstalled("Google Chrome", Path.Combine(pfx86, @"Google\Chrome\Application\chrome.exe"));
            AddInstalled("Google Chrome", Path.Combine(local, @"Google\Chrome\Application\chrome.exe"));
            AddInstalled("Mozilla Firefox", Path.Combine(pf, @"Mozilla Firefox\firefox.exe"));
            AddInstalled("Mozilla Firefox", Path.Combine(pfx86, @"Mozilla Firefox\firefox.exe"));
            AddInstalled("Brave", Path.Combine(pf, @"BraveSoftware\Brave-Browser\Application\brave.exe"));
            AddInstalled("Brave", Path.Combine(local, @"BraveSoftware\Brave-Browser\Application\brave.exe"));
            AddInstalled("Vivaldi", Path.Combine(local, @"Vivaldi\Application\vivaldi.exe"));
            AddInstalled("Vivaldi", Path.Combine(pf, @"Vivaldi\Application\vivaldi.exe"));
            AddInstalled("Opera", Path.Combine(local, @"Programs\Opera\opera.exe"));
            AddInstalled("Opera", Path.Combine(pf, @"Opera\opera.exe"));
            browserEdited = false;
        }

        private void AddInstalled(string name, string path)
        {
            if (File.Exists(path)) AddBrowser(name, path, true);
        }

        private void AddBrowser(string name, string path, bool check)
        {
            foreach (BrowserEntry existing in browserList.Items) if (String.Equals(existing.Path, path, StringComparison.OrdinalIgnoreCase)) return;
            browserList.Items.Add(new BrowserEntry { Name = name, Path = path }, check);
        }

        private string[] SelectedBrowsers()
        {
            return browserList.CheckedItems.Cast<BrowserEntry>().Select(b => b.Path).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        }

        private void SelectBrowser()
        {
            using (var dialog = new OpenFileDialog { Title = "Browser-Programm auswählen", Filter = "Browser-Programme (*.exe)|*.exe", CheckFileExists = true, Multiselect = false })
            {
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                string exe = Path.GetFileName(dialog.FileName).ToLowerInvariant();
                string[] allowed = { "msedge.exe", "chrome.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe" };
                if (!allowed.Contains(exe)) { ShowFeedback("Bitte wähle die EXE-Datei eines unterstützten Browsers aus.", true); return; }
                AddBrowser(Path.GetFileNameWithoutExtension(dialog.FileName), dialog.FileName, true); browserEdited = true;
                ShowFeedback("Browser hinzugefügt. Speichere die Auswahl mit deiner PIN.", false);
            }
        }

        private async Task RefreshStatus()
        {
            if (busy) return;
            busy = true; UpdateEnabled();
            try
            {
                Reply reply = await Task.Run(() => call(new Request { Command = "status" }));
                if (IsDisposed) return;
                if (reply == null || !reply.Ok || reply.Status == null) { MarkDisconnected(reply == null ? null : reply.Error); return; }
                connected = true; lastStatus = reply.Status; RenderStatus();
            }
            catch (Exception ex) { if (!IsDisposed) MarkDisconnected(ex.Message); }
            finally { busy = false; if (!IsDisposed) UpdateEnabled(); }
        }

        private void MarkDisconnected(string detail)
        {
            connected = false;
            setupCard.Visible = true; unlockCard.Visible = false; changeCard.Visible = false;
            stateTitle.Text = "Windows-Dienst nicht erreichbar"; stateTitle.ForeColor = Color.FromArgb(166, 70, 32);
            stateText.Text = "Starte BrowserGuard-Installation.exe einmal als Administrator. Prüfe danach den Status.";
            countdown.Text = "Die Anwendung kann ohne laufenden Dienst keinen Schutz bestätigen.";
            connectionText.Text = String.IsNullOrWhiteSpace(detail) ? "Keine Verbindung zum lokalen Browser-Guard-Dienst." : "Verbindung: " + detail.Replace("\r", " ").Replace("\n", " ");
        }

        private void RenderStatus()
        {
            if (lastStatus == null) return;
            bool configured = lastStatus.Configured;
            setupCard.Visible = !configured; unlockCard.Visible = configured; changeCard.Visible = configured;
            stateTitle.ForeColor = lastStatus.Healthy && configured ? (lastStatus.Locked ? Teal : Ink) : Color.FromArgb(166, 70, 32);
            stateTitle.Text = !configured ? "Noch nicht eingerichtet" : !lastStatus.Healthy ? "Schutz muss geprüft werden" : lastStatus.Locked ? "Browser sind gesperrt" : "Internet ist vorübergehend freigegeben";
            stateText.Text = !configured ? "Wähle deine Browser und richte eine eigene PIN ein." : String.IsNullOrWhiteSpace(lastStatus.Message) ? "Der Schutz gilt für die ausgewählten Browser auf diesem Windows-PC." : lastStatus.Message;
            connectionText.Text = preview ? "VORSCHAU: Bedienelemente verwenden Beispieldaten. Es werden keine Firewall-Regeln geändert." : "Lokaler Windows-Dienst verbunden  ·  Keine Store-Anbindung  ·  Andere Programme bleiben unabhängig";
            if (!browserEdited && lastStatus.Browsers != null)
            {
                foreach (string path in lastStatus.Browsers) AddBrowser(Path.GetFileNameWithoutExtension(path), path, true);
                for (int i = 0; i < browserList.Items.Count; i++)
                {
                    var item = (BrowserEntry)browserList.Items[i];
                    browserList.SetItemChecked(i, lastStatus.Browsers.Contains(item.Path, StringComparer.OrdinalIgnoreCase));
                }
                browserEdited = false;
            }
            RenderCountdown();
        }

        private void RenderCountdown()
        {
            if (!connected || lastStatus == null) return;
            DateTime expires;
            DateTime cooldown;
            if (DateTime.TryParse(lastStatus.CooldownUntilUtc, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out cooldown) && cooldown > DateTime.UtcNow)
            {
                countdown.Text = "Zu viele Fehlversuche. Neue PIN-Eingabe in " + Math.Ceiling((cooldown - DateTime.UtcNow).TotalSeconds).ToString("0", CultureInfo.InvariantCulture) + " Sekunden.";
                return;
            }
            if (lastStatus.Configured && lastStatus.Healthy && !lastStatus.Locked && lastStatus.UnlockMode == "untilLock")
            { countdown.Text = "Freigegeben bis zur nächsten Windows-Sperre. Danach ist die PIN erneut erforderlich."; }
            else if (lastStatus.Configured && !lastStatus.Locked && DateTime.TryParse(lastStatus.ExpiresUtc, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out expires))
            {
                var left = expires - DateTime.UtcNow;
                countdown.Text = left.TotalSeconds > 0 ? "Automatische Sperre in " + ((int)left.TotalMinutes).ToString("00", CultureInfo.InvariantCulture) + ":" + left.Seconds.ToString("00", CultureInfo.InvariantCulture) + " Minuten · bis " + expires.ToLocalTime().ToString("HH:mm", CultureInfo.CurrentCulture) + " Uhr" : "Freigabe abgelaufen. Der Sperrstatus wird aktualisiert …";
            }
            else countdown.Text = lastStatus.Configured ? "Zum Freigeben sind deine PIN und eine Freigabedauer erforderlich." : administrator ? "Die Einrichtung startet den Schutz für die ausgewählten Browser." : "Klicke für die erste Einrichtung auf „Als Administrator einrichten“.";
        }

        private void UpdateEnabled()
        {
            bool configured = lastStatus != null && lastStatus.Configured;
            refresh.Enabled = !busy; browse.Enabled = !busy && (administrator || preview); browserList.Enabled = !busy && (administrator || preview);
            setup.Enabled = !busy && connected && !configured && (administrator || preview);
            unlock.Enabled = !busy && connected && configured;
            lockNow.Enabled = !busy && connected && configured;
            saveBrowsers.Enabled = !busy && connected && configured && (administrator || preview);
            changePin.Enabled = !busy && connected && configured;
            elevate.Visible = !administrator && !preview; elevate.Enabled = !busy;
        }

        private bool CheckPin(string value)
        {
            if (value == null || value.Length != 6 || value.Any(c => c < '0' || c > '9')) { ShowFeedback("Bitte gib eine PIN aus genau sechs Ziffern ein.", true); return false; }
            return true;
        }

        private async Task SendAction(Request request, string success)
        {
            if (busy) return;
            busy = true; UpdateEnabled(); ShowFeedback("Einen Moment …", false);
            try
            {
                Reply reply = await Task.Run(() => call(request));
                if (IsDisposed) return;
                if (reply == null) { ShowFeedback("Der Windows-Dienst hat nicht geantwortet. Bitte prüfe den Status.", true); return; }
                if (!reply.Ok) { ShowFeedback(String.IsNullOrWhiteSpace(reply.Error) ? "Die Aktion konnte nicht ausgeführt werden." : reply.Error, true); if (reply.Status != null) { lastStatus = reply.Status; RenderStatus(); } return; }
                if (reply.Status != null) { connected = true; lastStatus = reply.Status; RenderStatus(); }
                ShowFeedback(success, false);
            }
            catch (Exception ex) { if (!IsDisposed) { MarkDisconnected(ex.Message); ShowFeedback("Keine Verbindung zum Windows-Dienst. Bitte prüfe die Installation.", true); } }
            finally { request.Pin = null; request.NewPin = null; request.ConfirmPin = null; busy = false; if (!IsDisposed) { ClearPins(); UpdateEnabled(); } }
            await RefreshStatus();
        }

        private async Task Setup()
        {
            if (!CheckPin(setupPin.Text)) return;
            if (setupPin.Text != setupConfirm.Text) { ShowFeedback("Die beiden PIN-Eingaben stimmen nicht überein.", true); return; }
            string[] paths = SelectedBrowsers(); if (paths.Length == 0) { ShowFeedback("Wähle zuerst mindestens einen Browser aus.", true); return; }
            browserEdited = false;
            await SendAction(new Request { Command = "setup", Pin = setupPin.Text, ConfirmPin = setupConfirm.Text, Paths = paths }, "Browser Guard ist eingerichtet. Die ausgewählten Browser sind gesperrt.");
        }

        private async Task Unlock()
        {
            if (!CheckPin(pin.Text)) return;
            int[] durations = { 5, 15, 30, 60, 0 };
            int duration = durations[Math.Max(0, Math.Min(4, minutes.SelectedIndex))];
            string mode = duration == 0 ? "untilLock" : "timed";
            await SendAction(new Request { Command = "unlock", Pin = pin.Text, Minutes = duration, Mode = mode }, mode == "untilLock" ? "Die ausgewählten Browser sind bis zur nächsten Windows-Sperre freigegeben." : "Die ausgewählten Browser sind für " + duration + " Minuten freigegeben.");
        }

        private async Task Lock()
        {
            await SendAction(new Request { Command = "lock" }, "Die ausgewählten Browser sind jetzt gesperrt.");
        }

        private async Task SaveBrowsers()
        {
            if (!CheckPin(pin.Text)) { ShowFeedback("Gib zum Speichern deine PIN im Freigabefeld rechts ein.", true); pin.Focus(); return; }
            string[] paths = SelectedBrowsers(); if (paths.Length == 0) { ShowFeedback("Wähle mindestens einen Browser aus.", true); return; }
            await SendAction(new Request { Command = "setBrowsers", Pin = pin.Text, Paths = paths }, "Die Browserauswahl ist gespeichert.");
            browserEdited = false;
        }

        private async Task ChangePin()
        {
            if (!CheckPin(oldPin.Text) || !CheckPin(newPin.Text)) return;
            if (newPin.Text != newConfirm.Text) { ShowFeedback("Die beiden neuen PIN-Eingaben stimmen nicht überein.", true); return; }
            await SendAction(new Request { Command = "changePin", Pin = oldPin.Text, NewPin = newPin.Text, ConfirmPin = newConfirm.Text }, "Deine PIN wurde geändert.");
        }

        private void RelaunchElevated()
        {
            try
            {
                Process.Start(new ProcessStartInfo { FileName = Application.ExecutablePath, UseShellExecute = true, Verb = "runas", WorkingDirectory = AppDomain.CurrentDomain.BaseDirectory });
                exitRequested = true; Close();
            }
            catch (Win32Exception ex) { ShowFeedback(ex.NativeErrorCode == 1223 ? "Administratorfreigabe abgebrochen. Es wurde nichts geändert." : "Administrator-Modus konnte nicht geöffnet werden: " + ex.Message, true); }
            catch (Exception ex) { ShowFeedback("Administrator-Modus konnte nicht geöffnet werden: " + ex.Message, true); }
        }

        private void OpenBrowserPin()
        {
            try
            {
                if (portal == null)
                {
                    BrowserPinServer created = new BrowserPinServer(call);
                    try { created.Start(); } catch { created.Dispose(); throw; }
                    portal = created;
                    ContextMenuStrip menu = new ContextMenuStrip();
                    menu.Items.Add("PIN-Seite im Browser öffnen", null, delegate { OpenBrowserPin(); });
                    menu.Items.Add("Windows-Oberfläche öffnen", null, delegate { Show(); WindowState = FormWindowState.Normal; Activate(); });
                    menu.Items.Add("Beenden", null, delegate { exitRequested = true; Close(); });
                    tray = new NotifyIcon { Icon = Icon, Text = "Browser Guard · lokale PIN-Seite", Visible = true, ContextMenuStrip = menu };
                    tray.DoubleClick += delegate { Show(); WindowState = FormWindowState.Normal; Activate(); };
                }
                Process.Start(new ProcessStartInfo { FileName = portal.Url, UseShellExecute = true });
                ShowFeedback("Die PIN-Seite ist im Browser geöffnet. Beim Schließen bleibt sie über das Browser-Guard-Symbol neben der Uhr erreichbar.", false);
            }
            catch (Exception error)
            {
                if (tray == null && portal != null) { portal.Dispose(); portal = null; }
                ShowFeedback("Die PIN-Seite konnte nicht geöffnet werden: " + error.Message, true);
            }
        }

        private void ShowFeedback(string message, bool error)
        {
            feedback.ForeColor = error ? Color.FromArgb(163, 46, 52) : Teal;
            feedback.Text = message;
        }

        private void ClearPins()
        {
            pin.Clear(); setupPin.Clear(); setupConfirm.Clear(); oldPin.Clear(); newPin.Clear(); newConfirm.Clear();
        }
    }

    internal static class PreviewGateway
    {
        private static readonly GuardStatus State = new GuardStatus { Configured = true, Locked = true, Healthy = true, Browsers = new string[0], Message = "Vorschau: Die PIN-Oberfläche ist bereit. Es wird kein echter Schutz aktiviert." };
        internal static Reply Call(Request request)
        {
            if (request.Command != "status") return new Reply { Ok = false, Error = "Dies ist eine Vorschau. Es werden keine Änderungen am Windows-PC vorgenommen.", Status = State };
            return new Reply { Ok = true, Status = State };
        }
    }
}
