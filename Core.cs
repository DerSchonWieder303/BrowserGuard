using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;

namespace BrowserGuardFirewall
{
    public sealed class GuardException : Exception
    {
        public GuardException(string message) : base(message) { }
        public GuardException(string message, Exception inner) : base(message, inner) { }
    }

    [DataContract]
    public sealed class GuardStatus
    {
        [DataMember] public bool Configured { get; set; }
        [DataMember] public bool Locked { get; set; }
        [DataMember] public string ExpiresUtc { get; set; }
        [DataMember] public string UnlockMode { get; set; }
        [DataMember] public string CooldownUntilUtc { get; set; }
        [DataMember] public string[] Browsers { get; set; }
        [DataMember] public bool Healthy { get; set; }
        [DataMember] public string Message { get; set; }
    }

    public interface IFirewallBackend
    {
        void VerifyAvailable();
        string[] GetManagedBrowserPaths();
        void ApplyLocked(string[] browserPaths);
        void ApplyUnlocked(string[] browserPaths);
        void VerifyLocked(string[] browserPaths);
        void VerifyUnlocked(string[] browserPaths);
    }

    [DataContract]
    internal sealed class PinCredential
    {
        [DataMember] public string Algorithm { get; set; }
        [DataMember] public int Iterations { get; set; }
        [DataMember] public string Salt { get; set; }
        [DataMember] public string Hash { get; set; }
    }

    [DataContract]
    internal sealed class GuardConfiguration
    {
        [DataMember] public int Version { get; set; }
        [DataMember] public PinCredential Credential { get; set; }
        [DataMember] public string[] BrowserPaths { get; set; }
        [DataMember] public int FailedAttempts { get; set; }
        [DataMember] public string CooldownUntilUtc { get; set; }
    }

    public sealed class GuardEngine
    {
        public static readonly string DefaultConfigPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "BrowserGuardFirewall", "config.json");
        private readonly object sync = new object();
        private readonly string configPath;
        private readonly IFirewallBackend backend;
        private readonly Func<DateTime> utcNow;
        private readonly Func<string, string> validateBrowserPath;
        private readonly bool secureStorage;
        private readonly IWindowsSessionGuard sessions;
        private GuardConfiguration configuration;
        private bool initialized;
        private bool corruptConfiguration;
        private bool healthy = true;
        private string healthMessage = "Bitte Browser Guard einrichten.";
        private DateTime? expiresUtc;
        private long grantDeadlineTicks;
        private string unlockMode;
        private int grantSessionId = -1;
        private long grantEpoch;
        private string[] recoveryPaths = new string[0];
        public long SessionEpoch { get { return sessions.Epoch; } }

        public GuardEngine(string configPath, IFirewallBackend backend)
            : this(configPath, backend, delegate { return DateTime.UtcNow; }, BrowserPathValidator.Validate, true, new WindowsSessionGuard()) { }

        public GuardEngine(string configPath, IFirewallBackend backend, IWindowsSessionGuard sessions)
            : this(configPath, backend, delegate { return DateTime.UtcNow; }, BrowserPathValidator.Validate, true, sessions) { }

        // Explicit test/development constructor: no ACL changes at an injected scratch location.
        // Production must use the two-argument constructor, which restricts the storage ACL.
        public GuardEngine(string configPath, IFirewallBackend backend, Func<DateTime> utcNow, Func<string, string> validateBrowserPath)
            : this(configPath, backend, utcNow, validateBrowserPath, false, new WindowsSessionGuard(delegate { return false; })) { }

        public GuardEngine(string configPath, IFirewallBackend backend, Func<DateTime> utcNow, Func<string, string> validateBrowserPath, IWindowsSessionGuard sessions)
            : this(configPath, backend, utcNow, validateBrowserPath, false, sessions) { }

        private GuardEngine(string configPath, IFirewallBackend backend, Func<DateTime> utcNow, Func<string, string> validateBrowserPath, bool secureStorage, IWindowsSessionGuard sessions)
        {
            if (String.IsNullOrWhiteSpace(configPath)) throw new ArgumentException("Konfigurationspfad fehlt.");
            if (backend == null || utcNow == null || validateBrowserPath == null || sessions == null) throw new ArgumentNullException();
            this.configPath = Path.GetFullPath(configPath);
            this.backend = backend;
            this.utcNow = utcNow;
            this.validateBrowserPath = validateBrowserPath;
            this.secureStorage = secureStorage;
            this.sessions = sessions;
        }

        public void Initialize()
        {
            lock (sync)
            {
                if (initialized) return;
                initialized = true;
                RevokeGrant(); // No grant survives service restart or reboot.
                Exception readError = null;
                try
                {
                    EnsureStorage();
                    if (File.Exists(configPath)) configuration = ReadConfiguration();
                }
                catch (Exception error)
                {
                    corruptConfiguration = true;
                    readError = error;
                }
                try
                {
                    recoveryPaths = backend.GetManagedBrowserPaths() ?? new string[0];
                    if (configuration == null && recoveryPaths.Length > 0) corruptConfiguration = true;
                    string[] paths = configuration == null ? recoveryPaths : configuration.BrowserPaths;
                    backend.ApplyLocked(paths);
                    backend.VerifyAvailable();
                    backend.VerifyLocked(paths);
                    if (corruptConfiguration)
                    {
                        MarkUnhealthy("Die geschützte Konfiguration fehlt oder ist beschädigt. Vorhandene Browser-Guard-Regeln wurden gesperrt. Bitte die Installation als Administrator prüfen.", readError);
                    }
                    else
                    {
                        healthy = true;
                        healthMessage = configuration == null ? "Bitte eine sechsstellige PIN und die zu sperrenden Browser festlegen." : "Die ausgewählten Browser sind gesperrt.";
                    }
                }
                catch (Exception error)
                {
                    MarkUnhealthy(corruptConfiguration ? "Konfiguration beschädigt und Firewall-Sperre nicht bestätigt." : "Die Firewall-Sperre konnte nicht bestätigt werden.", error);
                }
            }
        }

        public GuardStatus Setup(string pin, string[] browserPaths)
        {
            lock (sync)
            {
                EnsureInitialized();
                EnsureConfigurationUsable();
                if (configuration != null) throw new GuardException("Browser Guard ist bereits eingerichtet.");
                ValidatePin(pin);
                string[] paths = ValidatePaths(browserPaths);
                GuardConfiguration next = new GuardConfiguration { Version = 1, Credential = PinSecurity.Create(pin), BrowserPaths = paths, FailedAttempts = 0, CooldownUntilUtc = null };
                RevokeGrant();
                try
                {
                    backend.ApplyLocked(paths);
                    backend.VerifyAvailable();
                    backend.VerifyLocked(paths);
                    WriteConfiguration(next);
                    configuration = next;
                    recoveryPaths = paths;
                    MarkHealthy("Browser Guard wurde eingerichtet. Die ausgewählten Browser sind gesperrt.");
                }
                catch (Exception error)
                {
                    recoveryPaths = paths;
                    RestoreLocked(paths);
                    MarkUnhealthy("Die Einrichtung konnte nicht vollständig abgeschlossen werden.", error);
                    throw new GuardException(healthMessage, error);
                }
                return StatusSnapshot();
            }
        }

        public GuardStatus Unlock(string pin, int minutes)
        {
            // Legacy engine-only API for timed callers/tests. The named-pipe handler
            // always uses the session-aware overload and never guesses a user session.
            return UnlockInternal(pin, minutes, "timed", -1, false, sessions.Epoch);
        }

        public GuardStatus Unlock(string pin, int minutes, string mode, int clientSessionId)
        {
            return UnlockInternal(pin, minutes, mode, clientSessionId, true, sessions.Epoch);
        }

        // The pipe server captures this epoch before reading/authenticating a queued
        // request. It is never supplied by client JSON or by the browser portal.
        public GuardStatus Unlock(string pin, int minutes, string mode, int clientSessionId, long requestEpoch)
        {
            return UnlockInternal(pin, minutes, mode, clientSessionId, true, requestEpoch);
        }

        private GuardStatus UnlockInternal(string pin, int minutes, string mode, int clientSessionId, bool enforceSession, long requestEpoch)
        {
            // Capture before waiting for sync/PBKDF2. A lock notification advances
            // this independent epoch immediately, even while authentication holds sync.
            lock (sync)
            {
                RequireConfigured();
                string requestedMode = String.IsNullOrEmpty(mode) ? "timed" : mode;
                if (requestedMode != "timed" && requestedMode != "untilLock") throw new GuardException("Unbekannte Freigabeart.");
                if (requestedMode == "untilLock" && minutes != 0) throw new GuardException("Für die Freigabe bis zur Windows-Sperre darf keine Zeitgrenze angegeben werden.");
                if (requestedMode == "timed" && minutes != 5 && minutes != 15 && minutes != 30 && minutes != 60) throw new GuardException("Bitte 5, 15, 30 oder 60 Minuten wählen.");
                EnsureUnlockSession(requestEpoch, clientSessionId, enforceSession || requestedMode == "untilLock");
                Authenticate(pin);
                EnsureUnlockSession(requestEpoch, clientSessionId, enforceSession || requestedMode == "untilLock");
                try
                {
                    backend.VerifyAvailable();
                    EnsureUnlockSession(requestEpoch, clientSessionId, enforceSession || requestedMode == "untilLock");
                    backend.ApplyUnlocked(configuration.BrowserPaths);
                    backend.VerifyUnlocked(configuration.BrowserPaths);
                    EnsureUnlockSession(requestEpoch, clientSessionId, enforceSession || requestedMode == "untilLock");
                    unlockMode = requestedMode;
                    grantSessionId = enforceSession ? clientSessionId : -1;
                    grantEpoch = requestEpoch;
                    expiresUtc = requestedMode == "timed" ? Now().AddMinutes(minutes) : (DateTime?)null;
                    grantDeadlineTicks = requestedMode == "timed" ? Stopwatch.GetTimestamp() + (long)(minutes * 60.0 * Stopwatch.Frequency) : 0;
                    MarkHealthy(requestedMode == "untilLock" ? "Die ausgewählten Browser sind bis zur nächsten Windows-Sperre freigegeben." : "Die Browser-Guard-Sperre ist vorübergehend aufgehoben. Andere Firewall-Regeln bleiben wirksam.");
                }
                catch (Exception error)
                {
                    RevokeGrant();
                    RestoreLocked(configuration.BrowserPaths);
                    MarkUnhealthy("Die Freigabe wurde nicht bestätigt; die Sperre wurde erneut angefordert.", error);
                    throw new GuardException(healthMessage, error);
                }
                return StatusSnapshot();
            }
        }

        public GuardStatus Lock()
        {
            // Never wait behind a PIN check before invalidating in-flight grants.
            sessions.InvalidateAll();
            lock (sync)
            {
                EnsureInitialized();
                RevokeGrant();
                string[] paths = PathsForRecovery();
                try
                {
                    backend.ApplyLocked(paths);
                    backend.VerifyAvailable();
                    backend.VerifyLocked(paths);
                    if (corruptConfiguration) MarkUnhealthy("Die Firewall-Regeln sind gesperrt, aber die geschützte Konfiguration muss als Administrator repariert werden.", null);
                    else MarkHealthy(configuration == null ? "Browser Guard ist noch nicht eingerichtet." : "Die ausgewählten Browser sind gesperrt.");
                }
                catch (Exception error)
                {
                    MarkUnhealthy("Die Firewall-Sperre konnte nicht bestätigt werden.", error);
                    throw new GuardException(healthMessage, error);
                }
                return StatusSnapshot();
            }
        }

        public GuardStatus ChangePin(string pin, string newPin)
        {
            lock (sync)
            {
                RequireConfigured();
                Authenticate(pin);
                ValidatePin(newPin);
                PinCredential newCredential = PinSecurity.Create(newPin);
                RevokeGrant();
                try
                {
                    backend.ApplyLocked(configuration.BrowserPaths);
                    backend.VerifyAvailable();
                    backend.VerifyLocked(configuration.BrowserPaths);
                    GuardConfiguration next = CopyConfiguration();
                    next.Credential = newCredential;
                    next.FailedAttempts = 0;
                    next.CooldownUntilUtc = null;
                    WriteConfiguration(next);
                    configuration = next;
                    MarkHealthy("Die PIN wurde geändert. Die ausgewählten Browser sind gesperrt.");
                }
                catch (Exception error)
                {
                    RestoreLocked(configuration.BrowserPaths);
                    MarkUnhealthy("Die PIN-Änderung konnte nicht vollständig abgeschlossen werden.", error);
                    throw new GuardException(healthMessage, error);
                }
                return StatusSnapshot();
            }
        }

        public GuardStatus UpdateBrowsers(string pin, string[] browserPaths)
        {
            lock (sync)
            {
                RequireConfigured();
                Authenticate(pin);
                string[] paths = ValidatePaths(browserPaths);
                string[] combined = configuration.BrowserPaths.Concat(paths).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
                RevokeGrant();
                try
                {
                    // Block both sets first. Only after durable configuration is committed
                    // may the old, explicitly deselected Browser Guard rules be removed.
                    backend.ApplyLocked(combined);
                    backend.VerifyAvailable();
                    backend.VerifyLocked(combined);
                    GuardConfiguration next = CopyConfiguration();
                    next.BrowserPaths = paths;
                    WriteConfiguration(next);
                    configuration = next;
                    recoveryPaths = paths;
                    backend.ApplyLocked(paths);
                    backend.VerifyLocked(paths);
                    MarkHealthy("Die Browserauswahl wurde gespeichert. Die ausgewählten Browser sind gesperrt.");
                }
                catch (Exception error)
                {
                    RestoreLocked(configuration.BrowserPaths);
                    MarkUnhealthy("Die Browserauswahl konnte nicht vollständig übernommen werden.", error);
                    throw new GuardException(healthMessage, error);
                }
                return StatusSnapshot();
            }
        }

        public void Tick()
        {
            lock (sync)
            {
                EnsureInitialized();
                TickInternal();
            }
        }

        private void TickInternal()
        {
            bool expired = unlockMode == "timed" && expiresUtc.HasValue && (Now() >= expiresUtc.Value || Stopwatch.GetTimestamp() >= grantDeadlineTicks);
            bool invalidated = unlockMode != null && sessions.Epoch != grantEpoch;
            bool sessionUnavailable = false;
            if (unlockMode != null && grantSessionId > 0)
            {
                try { sessionUnavailable = !sessions.IsUnlockedActiveSession(grantSessionId); }
                catch { sessionUnavailable = true; }
            }
            bool mustRevoke = expired || invalidated || sessionUnavailable;
            if (mustRevoke) RevokeGrant();
            string[] paths = PathsForRecovery();
            try
            {
                if (unlockMode == null)
                {
                    if (mustRevoke || !healthy) backend.ApplyLocked(paths);
                    backend.VerifyAvailable();
                    backend.VerifyLocked(paths);
                }
                else
                {
                    backend.VerifyAvailable();
                    backend.VerifyUnlocked(paths);
                }
                if (corruptConfiguration) MarkUnhealthy("Vorhandene Browser-Guard-Regeln sind gesperrt. Die Konfiguration fehlt oder ist beschädigt.", null);
                else if (mustRevoke || !healthy) MarkHealthy(configuration == null ? "Browser Guard ist noch nicht eingerichtet." : (unlockMode == "untilLock" ? "Die ausgewählten Browser sind bis zur nächsten Windows-Sperre freigegeben." : (unlockMode == "timed" ? "Die Browser-Guard-Sperre ist vorübergehend aufgehoben." : "Die ausgewählten Browser sind gesperrt.")));
            }
            catch (Exception error)
            {
                // A failed health check always revokes the grant. Retrying on every
                // subsequent tick repairs transient failures without reporting success.
                RevokeGrant();
                RestoreLocked(paths);
                MarkUnhealthy("Der Schutz konnte nicht bestätigt werden. Die Sperre wird erneut versucht.", error);
            }
        }

        public GuardStatus GetStatus()
        {
            lock (sync)
            {
                EnsureInitialized();
                TickInternal();
                return StatusSnapshot();
            }
        }

        private GuardStatus StatusSnapshot()
        {
            DateTime? cooldown = Cooldown();
            return new GuardStatus
            {
                Configured = configuration != null && !corruptConfiguration,
                Locked = configuration != null && unlockMode == null && healthy && !corruptConfiguration,
                ExpiresUtc = expiresUtc.HasValue ? Format(expiresUtc.Value) : null,
                UnlockMode = unlockMode,
                CooldownUntilUtc = cooldown.HasValue && cooldown.Value > Now() ? Format(cooldown.Value) : null,
                Browsers = configuration != null ? (string[])configuration.BrowserPaths.Clone() : (string[])recoveryPaths.Clone(),
                Healthy = healthy && !corruptConfiguration,
                Message = healthMessage
            };
        }

        private void Authenticate(string pin)
        {
            DateTime? cooldown = Cooldown();
            if (cooldown.HasValue && cooldown.Value > Now()) throw new GuardException("Zu viele falsche PIN-Eingaben. Bitte bis " + cooldown.Value.ToLocalTime().ToString("HH:mm:ss") + " warten.");
            bool correct = PinSecurity.Verify(pin, configuration.Credential);
            GuardConfiguration next = CopyConfiguration();
            if (!correct)
            {
                next.FailedAttempts++;
                next.CooldownUntilUtc = null;
                if (next.FailedAttempts >= 5)
                {
                    next.FailedAttempts = 0;
                    next.CooldownUntilUtc = Format(Now().AddSeconds(60));
                }
            }
            else
            {
                next.FailedAttempts = 0;
                next.CooldownUntilUtc = null;
            }
            try { WriteConfiguration(next); configuration = next; }
            catch (Exception error)
            {
                RevokeGrant();
                RestoreLocked(configuration.BrowserPaths);
                MarkUnhealthy("Die geschützte Konfiguration konnte nicht gespeichert werden.", error);
                throw new GuardException(healthMessage, error);
            }
            if (!correct) throw new GuardException(next.CooldownUntilUtc == null ? "Die PIN ist falsch." : "Die PIN ist falsch. Nach fünf Fehlversuchen gilt eine Sperre von 60 Sekunden.");
        }

        private GuardConfiguration CopyConfiguration()
        {
            return new GuardConfiguration { Version = configuration.Version, Credential = configuration.Credential, BrowserPaths = (string[])configuration.BrowserPaths.Clone(), FailedAttempts = configuration.FailedAttempts, CooldownUntilUtc = configuration.CooldownUntilUtc };
        }

        private void RevokeGrant()
        {
            expiresUtc = null;
            unlockMode = null;
            grantSessionId = -1;
            grantDeadlineTicks = 0;
            grantEpoch = 0;
        }

        private void EnsureUnlockSession(long expectedEpoch, int clientSessionId, bool enforceSession)
        {
            if (sessions.Epoch != expectedEpoch) throw new GuardException("Windows wurde während der PIN-Prüfung gesperrt oder die Sitzung geändert. Bitte nach dem Entsperren die PIN erneut eingeben.");
            if (enforceSession)
            {
                bool allowed = false;
                try { allowed = clientSessionId > 0 && sessions.IsUnlockedActiveSession(clientSessionId); } catch { }
                if (!allowed) throw new GuardException("Eine Freigabe ist nur in einer aktiven, entsperrten Windows-Sitzung möglich.");
            }
            if (sessions.Epoch != expectedEpoch) throw new GuardException("Die Windows-Sitzung wurde geändert. Bitte die PIN erneut eingeben.");
        }

        private void RequireConfigured()
        {
            EnsureInitialized();
            EnsureConfigurationUsable();
            if (configuration == null) throw new GuardException("Bitte Browser Guard zuerst als Administrator einrichten.");
        }

        private void EnsureInitialized()
        {
            if (!initialized) throw new GuardException("Der Browser-Guard-Dienst wurde noch nicht initialisiert.");
        }

        private void EnsureConfigurationUsable()
        {
            if (corruptConfiguration) throw new GuardException("Die geschützte Konfiguration fehlt oder ist beschädigt. Ein erneutes Einrichten ist gesperrt; bitte die Installation als Administrator prüfen.");
        }

        private static void ValidatePin(string pin)
        {
            if (!PinSecurity.IsValidPin(pin)) throw new GuardException("Die PIN muss aus genau sechs Ziffern (0–9) bestehen.");
        }

        private string[] ValidatePaths(string[] browserPaths)
        {
            if (browserPaths == null || browserPaths.Length == 0 || browserPaths.Length > 20) throw new GuardException("Bitte mindestens einen und höchstens 20 Browser auswählen.");
            List<string> paths = new List<string>();
            foreach (string input in browserPaths)
            {
                string path;
                try { path = validateBrowserPath(input); }
                catch (GuardException) { throw; }
                catch (Exception error) { throw new GuardException("Der Browserpfad konnte nicht geprüft werden.", error); }
                if (String.IsNullOrWhiteSpace(path) || !Path.IsPathRooted(path)) throw new GuardException("Ein Browserpfad ist ungültig.");
                path = Path.GetFullPath(path);
                if (!paths.Contains(path, StringComparer.OrdinalIgnoreCase)) paths.Add(path);
            }
            return paths.ToArray();
        }

        private string[] PathsForRecovery()
        {
            return configuration == null ? recoveryPaths : configuration.BrowserPaths;
        }

        private void RestoreLocked(string[] paths)
        {
            try { backend.ApplyLocked(paths); backend.VerifyLocked(paths); }
            catch (Exception) { /* The original error remains visible; the timer retries. */ }
        }

        private void MarkHealthy(string message) { healthy = true; healthMessage = message; }
        private void MarkUnhealthy(string message, Exception error)
        {
            healthy = false;
            healthMessage = message + (error == null || String.IsNullOrWhiteSpace(error.Message) ? "" : " " + error.Message);
        }
        private DateTime Now() { return utcNow().ToUniversalTime(); }
        private static string Format(DateTime value) { return value.ToUniversalTime().ToString("o", System.Globalization.CultureInfo.InvariantCulture); }
        private DateTime? Cooldown()
        {
            DateTime value;
            return configuration != null && DateTime.TryParse(configuration.CooldownUntilUtc, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out value) ? value.ToUniversalTime() : (DateTime?)null;
        }

        private GuardConfiguration ReadConfiguration()
        {
            FileInfo file = new FileInfo(configPath);
            if (file.Length == 0 || file.Length > 65536) throw new GuardException("Die Konfigurationsdatei hat eine ungültige Größe.");
            GuardConfiguration saved;
            using (FileStream stream = new FileStream(configPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                saved = (GuardConfiguration)new DataContractJsonSerializer(typeof(GuardConfiguration)).ReadObject(stream);
            }
            if (saved == null || saved.Version != 1 || !PinSecurity.IsValidCredential(saved.Credential) || saved.BrowserPaths == null || saved.BrowserPaths.Length == 0 || saved.BrowserPaths.Length > 20 || saved.FailedAttempts < 0 || saved.FailedAttempts > 4) throw new GuardException("Die Konfiguration ist unvollständig oder ungültig.");
            if (saved.BrowserPaths.Any(path => String.IsNullOrWhiteSpace(path) || !Path.IsPathRooted(path) || !String.Equals(path, Path.GetFullPath(path), StringComparison.OrdinalIgnoreCase))) throw new GuardException("Die gespeicherten Browserpfade sind ungültig.");
            if (!String.IsNullOrEmpty(saved.CooldownUntilUtc))
            {
                DateTime until;
                if (!DateTime.TryParse(saved.CooldownUntilUtc, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out until)) throw new GuardException("Die Fehlversuchssperre ist beschädigt.");
            }
            return saved;
        }

        private void EnsureStorage()
        {
            string directory = Path.GetDirectoryName(configPath);
            if (String.IsNullOrEmpty(directory)) throw new GuardException("Konfigurationsverzeichnis fehlt.");
            bool existed = Directory.Exists(directory);
            // An unprivileged user can pre-create a folder below ProgramData.
            // Never adopt such a folder/configuration by merely tightening its ACL:
            // an attacker could retain an already-open write handle to its files.
            if (secureStorage && existed) VerifyTrustedDirectory(directory);
            if (!secureStorage) { Directory.CreateDirectory(directory); return; }
            if (!existed) Directory.CreateDirectory(directory, SecureDirectoryAcl());
            DirectoryInfo current = new DirectoryInfo(directory);
            while (current != null)
            {
                if ((current.Attributes & FileAttributes.ReparsePoint) != 0) throw new GuardException("Das Konfigurationsverzeichnis darf keine Verknüpfung sein.");
                current = current.Parent;
            }
            Directory.SetAccessControl(directory, SecureDirectoryAcl());
            if (File.Exists(configPath))
            {
                VerifyTrustedFile(configPath);
                SecureFile(configPath);
            }
        }

        private static DirectorySecurity SecureDirectoryAcl()
        {
            DirectorySecurity security = new DirectorySecurity();
            security.SetAccessRuleProtection(true, false);
            SecurityIdentifier admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            SecurityIdentifier system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            security.SetOwner(system);
            InheritanceFlags inheritance = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            security.AddAccessRule(new FileSystemAccessRule(admins, FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow));
            return security;
        }

        private static bool IsTrustedIdentity(IdentityReference identity)
        {
            string value = identity.Value;
            return value == "S-1-5-18" || value == "S-1-5-32-544";
        }

        private static void VerifyTrustedAcl(FileSystemSecurity security)
        {
            if (!IsTrustedIdentity(security.GetOwner(typeof(SecurityIdentifier)))) throw new GuardException("Der geschützte Speicher hat einen nicht vertrauenswürdigen Besitzer. Bitte die Installation als Administrator prüfen.");
            FileSystemRights writeRights = FileSystemRights.Write | FileSystemRights.Modify | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType == AccessControlType.Allow && (rule.FileSystemRights & writeRights) != 0 && !IsTrustedIdentity(rule.IdentityReference)) throw new GuardException("Der geschützte Speicher war für andere Benutzer beschreibbar. Vorhandene Daten werden nicht als vertrauenswürdig übernommen.");
            }
        }

        private static void VerifyTrustedDirectory(string path)
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new GuardException("Das Konfigurationsverzeichnis darf keine Verknüpfung sein.");
            VerifyTrustedAcl(Directory.GetAccessControl(path, AccessControlSections.Owner | AccessControlSections.Access));
        }

        private static void VerifyTrustedFile(string path)
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new GuardException("Die Konfigurationsdatei darf keine Verknüpfung sein.");
            VerifyTrustedAcl(File.GetAccessControl(path, AccessControlSections.Owner | AccessControlSections.Access));
        }

        private void SecureFile(string path)
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new GuardException("Die Konfigurationsdatei darf keine Verknüpfung sein.");
            FileSecurity security = new FileSecurity();
            security.SetAccessRuleProtection(true, false);
            security.SetOwner(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null));
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, AccessControlType.Allow));
            File.SetAccessControl(path, security);
        }

        private void WriteConfiguration(GuardConfiguration saved)
        {
            EnsureStorage();
            string directory = Path.GetDirectoryName(configPath);
            string temporary = Path.Combine(directory, ".config-" + Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                using (FileStream stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                {
                    new DataContractJsonSerializer(typeof(GuardConfiguration)).WriteObject(stream, saved);
                    stream.Flush(true);
                }
                if (secureStorage) SecureFile(temporary);
                if (File.Exists(configPath)) File.Replace(temporary, configPath, null);
                else File.Move(temporary, configPath);
                if (secureStorage) SecureFile(configPath);
            }
            finally
            {
                if (File.Exists(temporary)) File.Delete(temporary);
            }
        }
    }

    internal static class PinSecurity
    {
        private const int Iterations = 210000;
        internal static bool IsValidPin(string pin) { return pin != null && pin.Length == 6 && pin.All(character => character >= '0' && character <= '9'); }
        internal static PinCredential Create(string pin)
        {
            byte[] salt = new byte[16];
            using (RandomNumberGenerator random = RandomNumberGenerator.Create()) random.GetBytes(salt);
            return new PinCredential { Algorithm = "PBKDF2-SHA256", Iterations = Iterations, Salt = Convert.ToBase64String(salt), Hash = Convert.ToBase64String(Derive(pin, salt)) };
        }
        internal static bool IsValidCredential(PinCredential credential)
        {
            if (credential == null || credential.Algorithm != "PBKDF2-SHA256" || credential.Iterations != Iterations) return false;
            try { return Convert.FromBase64String(credential.Salt).Length == 16 && Convert.FromBase64String(credential.Hash).Length == 32; }
            catch (Exception) { return false; }
        }
        internal static bool Verify(string pin, PinCredential credential)
        {
            if (!IsValidPin(pin) || !IsValidCredential(credential)) return false;
            byte[] expected = Convert.FromBase64String(credential.Hash);
            byte[] actual = Derive(pin, Convert.FromBase64String(credential.Salt));
            int difference = expected.Length ^ actual.Length;
            for (int index = 0; index < expected.Length; index++) difference |= expected[index] ^ actual[index];
            Array.Clear(actual, 0, actual.Length);
            return difference == 0;
        }
        private static byte[] Derive(string pin, byte[] salt)
        {
            using (Rfc2898DeriveBytes derive = new Rfc2898DeriveBytes(pin, salt, Iterations, HashAlgorithmName.SHA256))
                return derive.GetBytes(32);
        }
    }

    public static class BrowserPathValidator
    {
        private static readonly Dictionary<string, string[]> Publishers = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
        {
            { "msedge.exe", new[] { "Microsoft Corporation" } },
            { "chrome.exe", new[] { "Google LLC", "Google Inc" } },
            { "firefox.exe", new[] { "Mozilla Corporation" } },
            { "brave.exe", new[] { "Brave Software Inc", "Brave Software Inc." } },
            { "vivaldi.exe", new[] { "Vivaldi Technologies AS" } },
            { "opera.exe", new[] { "Opera Norway AS", "Opera Software AS", "Opera Software ASA" } }
        };

        public static string Validate(string input)
        {
            if (String.IsNullOrWhiteSpace(input) || !Path.IsPathRooted(input)) throw new GuardException("Bitte den vollständigen Pfad einer Browser-EXE auswählen.");
            string path = Path.GetFullPath(input);
            if (path.StartsWith("\\\\", StringComparison.Ordinal) || path.IndexOf(':', 2) >= 0) throw new GuardException("Bitte eine lokale Browser-EXE ohne alternative Datenströme auswählen.");
            string[] publishers;
            if (!Publishers.TryGetValue(Path.GetFileName(path), out publishers)) throw new GuardException("Erlaubt sind Microsoft Edge, Chrome, Firefox, Brave, Vivaldi oder Opera. Andere Programme werden nicht gesperrt.");
            if (!File.Exists(path) || (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new GuardException("Die ausgewählte Browser-EXE fehlt oder ist eine Verknüpfung.");
            DirectoryInfo parent = new DirectoryInfo(Path.GetDirectoryName(path));
            while (parent != null)
            {
                if ((parent.Attributes & FileAttributes.ReparsePoint) != 0) throw new GuardException("Der Browserpfad darf keine Ordnerverknüpfungen enthalten.");
                parent = parent.Parent;
            }
            if (!VerifyAuthenticode(path)) throw new GuardException("Die Windows-Signatur der Browser-EXE konnte nicht bestätigt werden.");
            string publisher;
            using (X509Certificate2 certificate = new X509Certificate2(X509Certificate.CreateFromSignedFile(path))) publisher = certificate.GetNameInfo(X509NameType.SimpleName, false);
            string normalized = NormalizePublisher(publisher);
            if (!publishers.Any(value => NormalizePublisher(value) == normalized)) throw new GuardException("Der Herausgeber passt nicht zum ausgewählten Browser.");
            return path;
        }

        private static string NormalizePublisher(string value) { return new String((value ?? "").Where(Char.IsLetterOrDigit).Select(Char.ToLowerInvariant).ToArray()); }

        private static bool VerifyAuthenticode(string path)
        {
            WinTrustFileInfo file = new WinTrustFileInfo { Size = (uint)Marshal.SizeOf(typeof(WinTrustFileInfo)), Path = path };
            IntPtr filePointer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WinTrustFileInfo)));
            try
            {
                Marshal.StructureToPtr(file, filePointer, false);
                WinTrustData data = new WinTrustData { Size = (uint)Marshal.SizeOf(typeof(WinTrustData)), UIChoice = 2, UnionChoice = 1, File = filePointer, ProviderFlags = 0x1000 };
                Guid action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
                return WinVerifyTrust(new IntPtr(-1), ref action, ref data) == 0;
            }
            finally { Marshal.DestroyStructure(filePointer, typeof(WinTrustFileInfo)); Marshal.FreeHGlobal(filePointer); }
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WinTrustFileInfo
        {
            public uint Size;
            [MarshalAs(UnmanagedType.LPWStr)] public string Path;
            public IntPtr File;
            public IntPtr KnownSubject;
        }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WinTrustData
        {
            public uint Size;
            public IntPtr PolicyCallback;
            public IntPtr SIPClientData;
            public uint UIChoice;
            public uint RevocationChecks;
            public uint UnionChoice;
            public IntPtr File;
            public uint StateAction;
            public IntPtr StateData;
            public IntPtr URLReference;
            public uint ProviderFlags;
            public uint UIContext;
        }
        [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
        private static extern uint WinVerifyTrust(IntPtr window, ref Guid action, ref WinTrustData data);
    }
}
