using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using BrowserGuardFirewall;

// Fake GitHub transport only. Download fixtures are copies of this test program;
// no downloaded file is ever executed and no UAC dialog is requested.
internal static class UpdateTests
{
    private static int passed, failed;
    private static string dataRoot;
    private static readonly string Repository = "DerSchonWieder303/BrowserGuard";
    private static readonly string AssetName = "BrowserGuard-Installation.exe";
    private static readonly Version Current = new Version(1, 3, 0);
    private static byte[] validInstaller;

    private static string Hash(byte[] bytes)
    {
        using (SHA256 sha = SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", "");
    }
    private static string ReleaseJson(byte[] installer, string digest, string version, bool draft, bool prerelease)
    {
        string tag = "v" + version;
        string root = "https://github.com/" + Repository + "/releases/";
        return "{\"tag_name\":\"" + tag + "\",\"draft\":" + (draft ? "true" : "false") +
            ",\"prerelease\":" + (prerelease ? "true" : "false") + ",\"html_url\":\"" + root + "tag/" + tag +
            "\",\"assets\":[{\"name\":\"" + AssetName + "\",\"size\":" + installer.Length +
            ",\"browser_download_url\":\"" + root + "download/" + tag + "/" + AssetName + "\",\"digest\":" +
            (digest == null ? "null" : "\"" + digest + "\"") +
            "},{\"name\":\"SHA256.txt\",\"size\":120,\"browser_download_url\":\"" + root + "download/" + tag + "/SHA256.txt\"}]}";
    }
    private sealed class Transport
    {
        public string Json;
        public byte[] Installer;
        public string Manifest;
        public readonly List<Uri> Calls = new List<Uri>();
        public Transport(byte[] installer, string digest)
        {
            Installer = installer; Json = ReleaseJson(installer, digest, "1.3.1", false, false);
            Manifest = Hash(installer) + "  " + AssetName + "\r\n";
        }
        public byte[] Fetch(Uri uri, int maximum)
        {
            Calls.Add(uri);
            byte[] result;
            if (uri.AbsoluteUri == "https://api.github.com/repos/" + Repository + "/releases/latest") result = Encoding.UTF8.GetBytes(Json);
            else if (uri.AbsoluteUri == "https://github.com/" + Repository + "/releases/download/v1.3.1/SHA256.txt") result = Encoding.UTF8.GetBytes(Manifest);
            else if (uri.AbsoluteUri == "https://github.com/" + Repository + "/releases/download/v1.3.1/" + AssetName) result = Installer;
            else throw new Exception("Unexpected network request: " + uri.GetLeftPart(UriPartial.Path));
            if (result.Length > maximum) throw new IOException("Fake transport exceeded its requested maximum");
            return (byte[])result.Clone();
        }
    }

    public static int Main(string[] args)
    {
        dataRoot = args.Length > 0 ? Path.GetFullPath(args[0]) : Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "update-data");
        Directory.CreateDirectory(dataRoot);
        validInstaller = File.ReadAllBytes(Assembly.GetExecutingAssembly().Location);
        UpdateRepository repo = UpdateRepository.Parse(Repository);
        Run("Repository parsing accepts only an unambiguous GitHub owner/repository", delegate
        {
            Check(UpdateRepository.Parse(Repository).FullName == Repository, "owner/repository accepted");
            Check(UpdateRepository.Parse("https://github.com/" + Repository).FullName == Repository, "GitHub HTTPS repository accepted");
            foreach (string value in new[] { "", "only-owner", "owner/repo/extra", "owner/../repo", "https://evil.test/owner/repo", "http://github.com/owner/repo", "https://name:secret@github.com/owner/repo" })
                Throws(delegate { UpdateRepository.Parse(value); }, "reject ambiguous repository: " + value);
        });
        Run("Latest release must be stable, newer, and internally consistent", delegate
        {
            string json = ReleaseJson(validInstaller, "sha256:" + Hash(validInstaller), "1.3.1", false, false);
            ReleaseUpdate next = GitHubUpdateClient.ParseLatest(json, repo, Current);
            Check(next.Available && next.Version == new Version(1, 3, 1, 0) && next.Tag == "v1.3.1", "newer stable release accepted");
            Check(!GitHubUpdateClient.ParseLatest(ReleaseJson(validInstaller, "sha256:" + Hash(validInstaller), "1.3.0", false, false), repo, Current).Available, "same release not offered");
            Check(!GitHubUpdateClient.ParseLatest(ReleaseJson(validInstaller, "sha256:" + Hash(validInstaller), "1.2.9", false, false), repo, Current).Available, "downgrade not offered");
            Throws(delegate { GitHubUpdateClient.ParseLatest(ReleaseJson(validInstaller, null, "1.3.1", true, false), repo, Current); }, "draft rejected");
            Throws(delegate { GitHubUpdateClient.ParseLatest(ReleaseJson(validInstaller, null, "1.3.1", false, true), repo, Current); }, "prerelease rejected");
            Throws(delegate { GitHubUpdateClient.ParseLatest(json.Replace("v1.3.1", "v1.3.1-beta"), repo, Current); }, "nonstable tag rejected");
        });
        Run("Installer assets cannot escape the configured repository or release", delegate
        {
            string json = ReleaseJson(validInstaller, "sha256:" + Hash(validInstaller), "1.3.1", false, false);
            string expected = "https://github.com/" + Repository + "/releases/download/v1.3.1/" + AssetName;
            foreach (string changed in new[] {
                "http://github.com/" + Repository + "/releases/download/v1.3.1/" + AssetName,
                "https://github.com.evil.test/" + Repository + "/releases/download/v1.3.1/" + AssetName,
                "https://github.com/untrusted/BrowserGuard/releases/download/v1.3.1/" + AssetName,
                "https://github.com/" + Repository + "/releases/download/v9.9.9/" + AssetName,
                "https://name:secret@github.com/" + Repository + "/releases/download/v1.3.1/" + AssetName })
                Throws(delegate { GitHubUpdateClient.ParseLatest(json.Replace(expected, changed), repo, Current); }, "asset URL must remain trusted");
            Throws(delegate { GitHubUpdateClient.ParseLatest(json.Replace("\"name\":\"" + AssetName + "\"", "\"name\":\"../" + AssetName + "\""), repo, Current); }, "asset filename traversal rejected");
        });
        Run("GitHub SHA256 asset digest is used without trusting an unrelated manifest", delegate
        {
            Transport transport = new Transport(validInstaller, "sha256:" + Hash(validInstaller));
            transport.Manifest = "invalid manifest that should not be needed";
            GitHubUpdateClient client = new GitHubUpdateClient(transport.Fetch);
            ReleaseUpdate release = client.CheckLatest(repo);
            Check(release.Available && String.Equals(release.Sha256, Hash(validInstaller), StringComparison.OrdinalIgnoreCase), "native GitHub SHA256 accepted");
            Check(transport.Calls.Count == 1, "native digest needs metadata request only");
        });
        Run("Missing native digest requires the exact installer checksum from the same release", delegate
        {
            Transport transport = new Transport(validInstaller, null);
            GitHubUpdateClient client = new GitHubUpdateClient(transport.Fetch);
            ReleaseUpdate release = client.CheckLatest(repo);
            Check(release.Sha256 == null && release.ChecksumUrl != null, "fallback manifest is pinned to the release");
            Check(transport.Calls.Count == 1, "checking release alone does not download fallback assets");
            string file = client.DownloadInstaller(release, NewDirectory());
            Check(File.ReadAllBytes(file).SequenceEqual(validInstaller), "SHA256.txt fallback verifies the expected payload");
            Check(transport.Calls.Count == 3 && transport.Calls[1].AbsolutePath.EndsWith("/SHA256.txt", StringComparison.Ordinal), "download fetches expected manifest before installer");
            transport.Manifest = Hash(validInstaller) + "  OtherInstaller.exe\n";
            Throws(delegate { client.DownloadInstaller(client.CheckLatest(repo), NewDirectory()); }, "checksum for other file rejected");
            transport.Manifest = Hash(validInstaller) + "  " + AssetName + "\n" + new string('0', 64) + "  " + AssetName + "\n";
            Throws(delegate { client.DownloadInstaller(client.CheckLatest(repo), NewDirectory()); }, "ambiguous duplicate installer checksum rejected");
        });
        Run("Verified installer download matches bytes and remains local without execution", delegate
        {
            Transport transport = new Transport(validInstaller, "sha256:" + Hash(validInstaller));
            GitHubUpdateClient client = new GitHubUpdateClient(transport.Fetch);
            ReleaseUpdate release = client.CheckLatest(repo);
            string directory = NewDirectory();
            string file = client.DownloadInstaller(release, directory);
            Check(Path.GetFullPath(file).StartsWith(Path.GetFullPath(directory) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase), "download stays in requested folder");
            Check(File.ReadAllBytes(file).SequenceEqual(validInstaller), "verified payload unchanged");
            Check(Path.GetFileName(file) == AssetName, "fixed installer filename");
        });
        Run("Checksum mismatch leaves no executable or temporary file behind", delegate
        {
            Transport transport = new Transport(validInstaller, "sha256:" + new string('0', 64));
            GitHubUpdateClient client = new GitHubUpdateClient(transport.Fetch); ReleaseUpdate release = client.CheckLatest(repo);
            string directory = NewDirectory();
            Throws(delegate { client.DownloadInstaller(release, directory); }, "wrong checksum rejected");
            Check(Directory.GetFiles(directory).Length == 0, "unverified bytes not committed");
        });
        Run("Wrong declared asset size and invalid PE payload are rejected before commit", delegate
        {
            Transport transport = new Transport(validInstaller, "sha256:" + Hash(validInstaller));
            transport.Json = transport.Json.Replace("\"size\":" + validInstaller.Length + ",", "\"size\":" + (validInstaller.Length + 1) + ",");
            GitHubUpdateClient client = new GitHubUpdateClient(transport.Fetch); ReleaseUpdate release = client.CheckLatest(repo);
            string directory = NewDirectory();
            Throws(delegate { client.DownloadInstaller(release, directory); }, "declared size mismatch rejected");
            Check(Directory.GetFiles(directory).Length == 0, "size mismatch not committed");
            byte[] badPe = new byte[4096]; badPe[0] = (byte)'M'; badPe[1] = (byte)'Z'; BitConverter.GetBytes(128).CopyTo(badPe, 0x3c);
            transport = new Transport(badPe, "sha256:" + Hash(badPe)); client = new GitHubUpdateClient(transport.Fetch); release = client.CheckLatest(repo);
            directory = NewDirectory();
            Throws(delegate { client.DownloadInstaller(release, directory); }, "MZ header without valid PE is rejected even with matching hash");
            Check(Directory.GetFiles(directory).Length == 0, "invalid executable not committed");
        });
        Run("Update ownership and ACL checks reject user-controlled configuration without changing real ACLs", delegate
        {
            SecurityIdentifier admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            SecurityIdentifier system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            SecurityIdentifier users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            FileSecurity valid = new FileSecurity(); valid.SetOwner(admins);
            valid.AddAccessRule(new FileSystemAccessRule(admins, FileSystemRights.FullControl, AccessControlType.Allow));
            valid.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl, AccessControlType.Allow));
            valid.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.ReadAndExecute, AccessControlType.Allow));
            UpdateFileSecurity.VerifyTrusted(valid);
            FileSecurity writable = new FileSecurity(); writable.SetOwner(admins);
            writable.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.WriteData, AccessControlType.Allow));
            Throws(delegate { UpdateFileSecurity.VerifyTrusted(writable); }, "Users-writable source rejected");
            FileSecurity ownedByUser = new FileSecurity(); ownedByUser.SetOwner(users);
            ownedByUser.AddAccessRule(new FileSystemAccessRule(admins, FileSystemRights.FullControl, AccessControlType.Allow));
            Throws(delegate { UpdateFileSecurity.VerifyTrusted(ownedByUser); }, "untrusted owner rejected despite trusted writer");
            UpdateFileSecurity.VerifyTrusted(UpdateFileSecurity.FileAcl(false));
            UpdateFileSecurity.VerifyTrusted(UpdateFileSecurity.FileAcl(true));
            Check(UpdateFileSecurity.FileAcl(false).GetAccessRules(true, true, typeof(SecurityIdentifier)).Count == 2,
                "private staging file grants only Admins and SYSTEM");
        });
        Run("Download redirects stay on HTTPS GitHub asset hosts and cannot move metadata to another endpoint", delegate
        {
            Uri original = new Uri("https://github.com/" + Repository + "/releases/download/v1.3.1/" + AssetName);
            Check(GitHubUpdateClient.AllowedDownloadRedirect(original, original), "same asset URL accepted");
            foreach (string host in new[] { "release-assets.githubusercontent.com", "objects.githubusercontent.com", "github-releases.githubusercontent.com" })
                Check(GitHubUpdateClient.AllowedDownloadRedirect(original, new Uri("https://" + host + "/asset?temporary=fake")), "official asset redirect allowed");
            foreach (string url in new[] { "http://release-assets.githubusercontent.com/asset", "https://evil.test/asset", "https://release-assets.githubusercontent.com.evil.test/asset", "https://name:secret@release-assets.githubusercontent.com/asset", "https://release-assets.githubusercontent.com:8443/asset", "https://release-assets.githubusercontent.com/asset#fragment", "http://127.0.0.1/asset" })
                Check(!GitHubUpdateClient.AllowedDownloadRedirect(original, new Uri(url)), "untrusted redirect rejected");
            Uri metadata = new Uri("https://api.github.com/repos/" + Repository + "/releases/latest");
            Check(!GitHubUpdateClient.AllowedDownloadRedirect(metadata, new Uri("https://api.github.com/repos/other/repo/releases/latest")), "metadata cannot silently change repository");
            Check(!GitHubUpdateClient.AllowedDownloadRedirect(metadata, new Uri("https://release-assets.githubusercontent.com/asset")), "metadata cannot move to an asset host");
        });
        Console.WriteLine("RESULT: " + passed + " passed; " + failed + " failed. Fake transport only; no downloaded executable launched.");
        return failed == 0 ? 0 : 1;
    }
    private static string NewDirectory() { string path = Path.Combine(dataRoot, Guid.NewGuid().ToString("N")); Directory.CreateDirectory(path); return path; }
    private static void Run(string name, Action test)
    {
        try { test(); passed++; Console.WriteLine("PASS " + name); }
        catch (Exception error) { failed++; Console.WriteLine("FAIL " + name + ": " + error.GetType().Name + " " + error.Message); }
    }
    private static void Check(bool success, string message) { if (!success) throw new Exception(message); }
    private static void Throws(Action test, string message)
    {
        try { test(); } catch { return; }
        throw new Exception(message);
    }
}
