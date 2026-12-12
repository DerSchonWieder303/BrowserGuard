using System;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using BrowserGuardFirewall;
internal static class LiveUpdateReadOnlyCheck
{
    public static int Main(string[] args)
    {
        if (args.Length != 1) return 2;
        try
        {
            UpdateRepository repository = UpdateRepository.Parse(ProductInfo.DefaultRepository);
            GitHubUpdateClient client = new GitHubUpdateClient();
            ReleaseUpdate current = client.CheckLatest(repository);
            Console.WriteLine("Production update check: tag=" + current.Tag + ", newerThanInstalled=" + current.Available);
            string json;
            using (WebClient metadata = new WebClient())
            {
                metadata.Headers[HttpRequestHeader.UserAgent] = "BrowserGuard-ReadOnly-Test/" + ProductInfo.Version;
                json = metadata.DownloadString("https://api.github.com/repos/" + repository.FullName + "/releases/latest");
            }
            // Simulate an older installed version solely to exercise the download.
            ReleaseUpdate update = GitHubUpdateClient.ParseLatest(json, repository, new Version(0, 0, 0));
            string directory = Path.Combine(Path.GetFullPath(args[0]), Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(directory);
            string path = client.DownloadInstaller(update, directory);
            string actual;
            using (SHA256 hash = SHA256.Create()) using (FileStream stream = File.OpenRead(path)) actual = BitConverter.ToString(hash.ComputeHash(stream)).Replace("-", "");
            string manifest;
            using (WebClient metadata = new WebClient())
            {
                metadata.Headers[HttpRequestHeader.UserAgent] = "BrowserGuard-ReadOnly-Test/" + ProductInfo.Version;
                manifest = metadata.DownloadString("https://github.com/" + repository.FullName + "/releases/download/" + update.Tag + "/SHA256.txt");
            }
            if (GitHubUpdateClient.ReadChecksum(manifest) != actual) throw new Exception("Published SHA256.txt does not match the installer.");
            Console.WriteLine("PASS live GitHub release metadata, installer download, PE validation and SHA-256 manifest match.");
            Console.WriteLine("Installer downloaded only; not executed. No service or firewall change.");
            return 0;
        }
        catch (Exception error) { Console.WriteLine("FAIL " + error.Message); return 1; }
    }
}
