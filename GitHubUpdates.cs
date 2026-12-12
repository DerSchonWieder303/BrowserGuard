using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

namespace BrowserGuardFirewall
{
    public sealed class UpdateRepository
    {
        public string Owner { get; private set; }
        public string Name { get; private set; }
        public string FullName { get { return Owner + "/" + Name; } }
        private UpdateRepository(string owner, string name) { Owner = owner; Name = name; }
        public static UpdateRepository Parse(string text)
        {
            text = (text ?? "").Trim();
            if (text.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                Uri url;
                if (!Uri.TryCreate(text, UriKind.Absolute, out url) || url.Scheme != "https" || url.Host != "github.com" || url.Port != 443 || url.UserInfo.Length != 0 || url.Query.Length != 0 || url.Fragment.Length != 0)
                    throw new InvalidDataException("Bitte einen GitHub-Link oder Benutzername/Repository eingeben.");
                text = url.AbsolutePath.Trim('/');
            }
            if (text.EndsWith(".git", StringComparison.OrdinalIgnoreCase)) text = text.Substring(0, text.Length - 4);
            string[] parts = text.Split('/');
            if (parts.Length != 2 || !Regex.IsMatch(parts[0], @"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$") || !Regex.IsMatch(parts[1], @"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$") || parts[1] == "." || parts[1] == "..")
                throw new InvalidDataException("Bitte das Repository als Benutzername/Repository eingeben.");
            return new UpdateRepository(parts[0], parts[1]);
        }
    }

    public sealed class ReleaseUpdate
    {
        public bool Available { get; internal set; }
        public System.Version Version { get; internal set; }
        public string Tag { get; internal set; }
        public Uri ReleasePage { get; internal set; }
        public Uri InstallerUrl { get; internal set; }
        public long InstallerSize { get; internal set; }
        public string Sha256 { get; internal set; }
        public Uri ChecksumUrl { get; internal set; }
    }

    public sealed class GitHubUpdateClient
    {
        private const int MaxInstaller = 64 * 1024 * 1024;
        private readonly Func<Uri, int, byte[]> download;
        public GitHubUpdateClient() : this(null) { }
        public GitHubUpdateClient(Func<Uri, int, byte[]> download) { this.download = download ?? ReadHttps; }

        [DataContract] private sealed class GitHubRelease
        {
            [DataMember(Name = "tag_name")] public string Tag { get; set; }
            [DataMember(Name = "draft")] public bool Draft { get; set; }
            [DataMember(Name = "prerelease")] public bool Prerelease { get; set; }
            [DataMember(Name = "assets")] public GitHubAsset[] Assets { get; set; }
        }
        [DataContract] private sealed class GitHubAsset
        {
            [DataMember(Name = "name")] public string Name { get; set; }
            [DataMember(Name = "browser_download_url")] public string Url { get; set; }
            [DataMember(Name = "size")] public long Size { get; set; }
            [DataMember(Name = "digest")] public string Digest { get; set; }
        }

        public ReleaseUpdate CheckLatest(UpdateRepository repository)
        {
            if (repository == null) throw new ArgumentNullException("repository");
            Uri url = new Uri("https://api.github.com/repos/" + repository.FullName + "/releases/latest");
            byte[] data = Fetch(url, 1024 * 1024);
            return ParseLatest(new UTF8Encoding(false, true).GetString(data), repository, ProductInfo.CurrentVersion);
        }

        public static ReleaseUpdate ParseLatest(string json, UpdateRepository repository, System.Version currentVersion)
        {
            if (repository == null || currentVersion == null) throw new ArgumentNullException();
            if (json == null || json.Length > 1024 * 1024 || !json.TrimStart().StartsWith("{", StringComparison.Ordinal)) throw new InvalidDataException("GitHub hat keine gültigen Release-Daten geliefert.");
            GitHubRelease release;
            try { using (MemoryStream stream = new MemoryStream(Encoding.UTF8.GetBytes(json))) release = (GitHubRelease)new DataContractJsonSerializer(typeof(GitHubRelease)).ReadObject(stream); }
            catch (Exception error) { throw new InvalidDataException("GitHub-Release konnte nicht gelesen werden.", error); }
            if (release == null || release.Draft || release.Prerelease) throw new InvalidDataException("Entwürfe und Vorabversionen werden nicht als Update installiert.");
            string tag = release.Tag ?? "";
            if (!Regex.IsMatch(tag, @"^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))?$")) throw new InvalidDataException("Das Release benötigt eine Versionsnummer wie v1.2.1.");
            System.Version version;
            if (!System.Version.TryParse(tag.TrimStart('v'), out version)) throw new InvalidDataException("Ungültige Release-Version.");
            version = Normalize(version);
            ReleaseUpdate result = new ReleaseUpdate { Version = version, Tag = tag, Available = version > Normalize(currentVersion), ReleasePage = new Uri("https://github.com/" + repository.FullName + "/releases/tag/" + tag) };
            if (!result.Available) return result;
            GitHubAsset installer = UniqueAsset(release.Assets, ProductInfo.InstallerName, true);
            if (installer.Size < 2 || installer.Size > MaxInstaller) throw new InvalidDataException("Der Installer hat eine unerwartete Größe.");
            result.InstallerUrl = ValidateAssetUrl(installer.Url, repository, tag, ProductInfo.InstallerName);
            result.InstallerSize = installer.Size;
            if (!String.IsNullOrEmpty(installer.Digest))
            {
                if (!Regex.IsMatch(installer.Digest, @"^sha256:[A-Fa-f0-9]{64}$")) throw new InvalidDataException("GitHub hat keinen gültigen SHA-256-Prüfwert geliefert.");
                result.Sha256 = installer.Digest.Substring(7).ToUpperInvariant();
            }
            else
            {
                GitHubAsset manifest = UniqueAsset(release.Assets, "SHA256.txt", true);
                if (manifest.Size < 1 || manifest.Size > 65536) throw new InvalidDataException("Ungültige Prüfsummendatei.");
                result.ChecksumUrl = ValidateAssetUrl(manifest.Url, repository, tag, "SHA256.txt");
            }
            return result;
        }
        private static System.Version Normalize(System.Version version) { return new System.Version(version.Major, version.Minor, Math.Max(0, version.Build), Math.Max(0, version.Revision)); }
        private static GitHubAsset UniqueAsset(GitHubAsset[] assets, string name, bool required)
        {
            GitHubAsset found = null;
            foreach (GitHubAsset asset in assets ?? new GitHubAsset[0])
            {
                if (asset == null || asset.Name != name) continue;
                if (found != null) throw new InvalidDataException("Das Release enthält mehrdeutige Update-Dateien.");
                found = asset;
            }
            if (found == null && required) throw new InvalidDataException("Im GitHub-Release fehlt " + name + ".");
            return found;
        }
        private static Uri ValidateAssetUrl(string value, UpdateRepository repository, string tag, string filename)
        {
            Uri actual;
            string expected = "https://github.com/" + repository.FullName + "/releases/download/" + tag + "/" + filename;
            if (!Uri.TryCreate(value, UriKind.Absolute, out actual) || actual.Scheme != "https" || actual.Host != "github.com" || actual.Port != 443 || actual.UserInfo.Length != 0 || actual.Query.Length != 0 || actual.Fragment.Length != 0 || !String.Equals(actual.AbsoluteUri, expected, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Die Update-Datei gehört nicht zum gewählten GitHub-Release.");
            return actual;
        }
        public string DownloadInstaller(ReleaseUpdate update, string directory)
        {
            if (update == null || !update.Available || update.InstallerUrl == null || update.InstallerSize < 2 || update.InstallerSize > MaxInstaller) throw new InvalidOperationException("Kein gültiges Update ausgewählt.");
            string expected = update.Sha256;
            if (String.IsNullOrEmpty(expected))
            {
                if (update.ChecksumUrl == null) throw new InvalidDataException("Der SHA-256-Prüfwert fehlt.");
                expected = ReadChecksum(new UTF8Encoding(false, true).GetString(Fetch(update.ChecksumUrl, 65536)));
            }
            byte[] data = Fetch(update.InstallerUrl, MaxInstaller);
            if (data.LongLength != update.InstallerSize) throw new InvalidDataException("Der Update-Download ist unvollständig oder hat eine unerwartete Größe.");
            string actual;
            using (SHA256 hash = SHA256.Create()) actual = BitConverter.ToString(hash.ComputeHash(data)).Replace("-", "");
            if (!String.Equals(expected, actual, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("Die SHA-256-Prüfsumme stimmt nicht überein. Das Update wurde verworfen.");
            if (data.Length < 64 || data[0] != 'M' || data[1] != 'Z') throw new InvalidDataException("Der Download ist kein Windows-Installationsprogramm.");
            int pe = BitConverter.ToInt32(data, 0x3c);
            if (pe < 64 || pe > data.Length - 4 || data[pe] != 'P' || data[pe + 1] != 'E' || data[pe + 2] != 0 || data[pe + 3] != 0) throw new InvalidDataException("Der Download enthält kein gültiges Windows-Programm.");
            string path = Path.Combine(directory, ProductInfo.InstallerName);
            UpdateFileSecurity.RejectReparse(directory); UpdateFileSecurity.RejectReparse(path);
            using (FileStream stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None)) { stream.Write(data, 0, data.Length); stream.Flush(true); }
            return path;
        }
        public static string ReadChecksum(string manifest)
        {
            if (manifest == null || manifest.Length > 65536) throw new InvalidDataException("Ungültige Prüfsummendatei.");
            string found = null;
            foreach (string line in manifest.TrimStart('\uFEFF').Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                Match match = Regex.Match(line, @"^([A-Fa-f0-9]{64})[ \t]+\*?BrowserGuard-Installation\.exe[ \t]*$");
                if (!match.Success) continue;
                if (found != null) throw new InvalidDataException("Der Installer-Prüfwert ist mehrdeutig.");
                found = match.Groups[1].Value.ToUpperInvariant();
            }
            if (found == null) throw new InvalidDataException("Der Installer-Prüfwert fehlt in SHA256.txt.");
            return found;
        }
        private byte[] Fetch(Uri url, int limit)
        {
            byte[] result = download(url, limit);
            if (result == null || result.Length > limit) throw new InvalidDataException("Die Update-Antwort ist zu groß oder fehlt.");
            return result;
        }
        internal static bool AllowedDownloadRedirect(Uri original, Uri next)
        {
            if (next == null || next.Scheme != "https" || next.Port != 443 || next.UserInfo.Length != 0 || next.Fragment.Length != 0) return false;
            if (original.Host == "api.github.com") return String.Equals(original.AbsoluteUri, next.AbsoluteUri, StringComparison.Ordinal);
            if (next.Host == "github.com") return String.Equals(original.AbsoluteUri, next.AbsoluteUri, StringComparison.Ordinal);
            return next.Host == "release-assets.githubusercontent.com" || next.Host == "objects.githubusercontent.com" || next.Host == "github-releases.githubusercontent.com";
        }
        private static byte[] ReadHttps(Uri original, int limit)
        {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            Uri current = original; Stopwatch total = Stopwatch.StartNew();
            for (int redirects = 0; redirects < 5; redirects++)
            {
                HttpWebRequest request = (HttpWebRequest)WebRequest.Create(current);
                request.Method = "GET"; request.AllowAutoRedirect = false; request.Timeout = 20000; request.ReadWriteTimeout = 15000;
                request.UserAgent = "BrowserGuard/" + ProductInfo.Version;
                request.Accept = original.Host == "api.github.com" ? "application/vnd.github+json" : "application/octet-stream";
                if (original.Host == "api.github.com") request.Headers["X-GitHub-Api-Version"] = "2026-03-10";
                try
                {
                    using (HttpWebResponse response = (HttpWebResponse)request.GetResponse())
                    {
                        if ((int)response.StatusCode >= 300 && (int)response.StatusCode < 400)
                        {
                            Uri next;
                            if (!Uri.TryCreate(current, response.Headers["Location"], out next) || !AllowedDownloadRedirect(original, next)) throw new InvalidDataException("GitHub verweist auf eine nicht erlaubte Download-Adresse.");
                            current = next; continue;
                        }
                        if (response.StatusCode != HttpStatusCode.OK || response.ContentLength > limit) throw new InvalidDataException("GitHub hat keine gültige Update-Datei geliefert.");
                        using (Stream stream = response.GetResponseStream()) using (MemoryStream output = new MemoryStream())
                        {
                            byte[] buffer = new byte[16384]; int read;
                            while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
                            {
                                if (output.Length + read > limit || total.Elapsed > TimeSpan.FromMinutes(2)) throw new InvalidDataException("Der Update-Download ist zu groß oder dauerte zu lange.");
                                output.Write(buffer, 0, read);
                            }
                            return output.ToArray();
                        }
                    }
                }
                catch (WebException error)
                {
                    HttpWebResponse response = error.Response as HttpWebResponse;
                    if (response != null)
                    {
                        using (response)
                        {
                            if (response.StatusCode == HttpStatusCode.NotFound) throw new InvalidOperationException("Für dieses Repository ist noch kein öffentliches Release verfügbar. Prüfe Quelle und GitHub-Veröffentlichung.", error);
                            if ((int)response.StatusCode == 403 || (int)response.StatusCode == 429) throw new InvalidOperationException("GitHub begrenzt die Update-Anfragen momentan. Bitte später erneut prüfen.", error);
                        }
                    }
                    throw new InvalidOperationException("GitHub ist derzeit nicht erreichbar. Deine Browser-Sperre bleibt unverändert.", error);
                }
            }
            throw new InvalidDataException("Zu viele Download-Weiterleitungen.");
        }
    }

    [DataContract] internal sealed class UpdateSourceConfiguration
    {
        [DataMember(Name = "repository")] public string Repository { get; set; }
    }
    public sealed class UpdateSourceStore
    {
        public static readonly string DefaultPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "BrowserGuard Firewall", "update-source.json");
        private readonly string path;
        public UpdateSourceStore() : this(DefaultPath) { }
        public UpdateSourceStore(string path) { this.path = Path.GetFullPath(path); }
        public UpdateRepository Read()
        {
            if (!File.Exists(path)) return UpdateRepository.Parse(ProductInfo.DefaultRepository);
            UpdateFileSecurity.RejectReparse(path);
            UpdateFileSecurity.VerifyTrusted(File.GetAccessControl(path));
            if (new FileInfo(path).Length > 4096) throw new InvalidDataException("Update-Einstellung zu groß.");
            using (FileStream stream = File.OpenRead(path))
            {
                UpdateSourceConfiguration saved = (UpdateSourceConfiguration)new DataContractJsonSerializer(typeof(UpdateSourceConfiguration)).ReadObject(stream);
                return UpdateRepository.Parse(saved == null ? null : saved.Repository);
            }
        }
        public void Save(string repository)
        {
            if (!UpdateFileSecurity.IsAdministrator()) throw new UnauthorizedAccessException("Die Update-Quelle kann nur als Administrator geändert werden.");
            UpdateRepository parsed = UpdateRepository.Parse(repository);
            string directory = Path.GetDirectoryName(path);
            if (!Directory.Exists(directory)) throw new InvalidOperationException("Bitte Browser Guard zuerst installieren.");
            UpdateFileSecurity.RejectReparse(path); UpdateFileSecurity.VerifyTrusted(Directory.GetAccessControl(directory));
            if (File.Exists(path)) UpdateFileSecurity.VerifyTrusted(File.GetAccessControl(path));
            string temporary = Path.Combine(directory, ".update-source-" + Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                using (FileStream stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                { new DataContractJsonSerializer(typeof(UpdateSourceConfiguration)).WriteObject(stream, new UpdateSourceConfiguration { Repository = parsed.FullName }); stream.Flush(true); }
                File.SetAccessControl(temporary, UpdateFileSecurity.FileAcl(true));
                if (File.Exists(path)) File.Replace(temporary, path, null); else File.Move(temporary, path);
                File.SetAccessControl(path, UpdateFileSecurity.FileAcl(true));
            }
            finally { if (File.Exists(temporary)) File.Delete(temporary); }
        }
    }

    internal static class UpdateFileSecurity
    {
        internal static bool IsAdministrator() { using (WindowsIdentity identity = WindowsIdentity.GetCurrent()) return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator); }
        private static bool Trusted(SecurityIdentifier sid) { return sid.IsWellKnown(WellKnownSidType.LocalSystemSid) || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid); }
        internal static void VerifyTrusted(FileSystemSecurity security)
        {
            if (!Trusted((SecurityIdentifier)security.GetOwner(typeof(SecurityIdentifier)))) throw new UnauthorizedAccessException("Die Update-Dateien haben keinen vertrauenswürdigen Besitzer.");
            FileSystemRights write = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteExtendedAttributes | FileSystemRights.WriteAttributes | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                if (rule.AccessControlType == AccessControlType.Allow && (rule.FileSystemRights & write) != 0 && !Trusted((SecurityIdentifier)rule.IdentityReference)) throw new UnauthorizedAccessException("Die Update-Dateien sind für normale Benutzer beschreibbar.");
        }
        internal static void RejectReparse(string path)
        {
            string current = Path.GetFullPath(path);
            while (!String.IsNullOrEmpty(current))
            { if ((File.Exists(current) || Directory.Exists(current)) && (File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0) throw new IOException("Verknüpfungen im Update-Pfad sind nicht erlaubt."); current = Path.GetDirectoryName(current); }
        }
        internal static FileSecurity FileAcl(bool usersRead)
        {
            FileSecurity security = new FileSecurity(); security.SetAccessRuleProtection(true, false);
            security.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            foreach (WellKnownSidType sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid }) security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null), FileSystemRights.FullControl, AccessControlType.Allow));
            if (usersRead) security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.ReadAndExecute, AccessControlType.Allow));
            return security;
        }
        private static DirectorySecurity DirectoryAcl()
        {
            DirectorySecurity security = new DirectorySecurity(); security.SetAccessRuleProtection(true, false);
            security.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            foreach (WellKnownSidType sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid }) security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null), FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            return security;
        }
        internal static string CreateStagingDirectory()
        {
            if (!IsAdministrator()) throw new UnauthorizedAccessException("Administratorrechte erforderlich.");
            string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "BrowserGuardFirewall");
            foreach (string directory in new[] { root, Path.Combine(root, "updates") })
            {
                RejectReparse(directory);
                if (Directory.Exists(directory)) VerifyTrusted(Directory.GetAccessControl(directory));
                else Directory.CreateDirectory(directory, DirectoryAcl());
            }
            string staging = Path.Combine(root, "updates", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(staging, DirectoryAcl()); return staging;
        }
    }
}
