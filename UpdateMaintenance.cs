using System;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;

namespace BrowserGuardFirewall
{
    // The installer validates the protected target's owner/ACL before entering.
    // Holding a file lease serializes installers without a global named-object
    // namespace that another desktop user could reserve.
    public sealed class UpdateMaintenance : IDisposable
    {
        private readonly string target, manifest, backup;
        private FileStream lease;
        private bool paused, committed;

        public UpdateMaintenance(string directory)
        {
            target = Path.GetFullPath(directory);
            manifest = Path.Combine(target, BrowserBridgeInfo.NativeManifestName);
            backup = Path.Combine(target, BrowserBridgeInfo.BackupManifestName);
            RejectReparse(target); RejectReparse(manifest); RejectReparse(backup);
            string lockFile = Path.Combine(target, ".installation.lock");
            RejectReparse(lockFile);
            try { lease = new FileStream(lockFile, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
            catch (IOException error) { throw new IOException("Eine andere Browser-Guard-Installation läuft bereits oder der Installationsordner ist belegt.", error); }
        }

        [DataContract]
        private sealed class ManifestData
        {
            [DataMember(Name = "name")] public string Name { get; set; }
            [DataMember(Name = "path")] public string Path { get; set; }
            [DataMember(Name = "type")] public string Type { get; set; }
            [DataMember(Name = "allowed_origins")] public string[] Origins { get; set; }
        }
        public void ValidateManifest(string path)
        {
            RejectReparse(path);
            ManifestData data;
            using (FileStream stream = File.OpenRead(path))
            {
                if (stream.Length > 16384) throw new InvalidDataException("Die lokale Browser-Anbindung ist ungültig.");
                data = (ManifestData)new DataContractJsonSerializer(typeof(ManifestData)).ReadObject(stream);
            }
            if (data == null || data.Name != BrowserBridgeInfo.HostName || data.Type != "stdio" ||
                data.Origins == null || data.Origins.Length != 1 || data.Origins[0] != BrowserBridgeInfo.AllowedOrigin ||
                String.IsNullOrWhiteSpace(data.Path) || !String.Equals(Path.GetFullPath(data.Path), Path.Combine(target, "BrowserGuardBridge.exe"), StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Die vorhandene Browser-Anbindung gehört nicht zu dieser Browser-Guard-Installation.");
        }
        public void Pause()
        {
            if (paused) throw new InvalidOperationException("Die Browser-Anbindung ist bereits pausiert.");
            // Recover only our validated backup after an interrupted installer.
            if (File.Exists(backup))
            {
                ValidateManifest(backup);
                if (!File.Exists(manifest)) File.Move(backup, manifest);
                else { ValidateManifest(manifest); File.Delete(backup); }
            }
            if (File.Exists(manifest)) { ValidateManifest(manifest); File.Move(manifest, backup); }
            paused = true;
        }
        public void Commit()
        {
            if (!paused) throw new InvalidOperationException("Die Browser-Anbindung wurde nicht pausiert.");
            ValidateManifest(manifest);
            if (File.Exists(backup)) File.Delete(backup);
            committed = true;
        }
        public void Dispose()
        {
            try
            {
                if (paused && !committed && File.Exists(backup))
                {
                    RejectReparse(manifest); ValidateManifest(backup);
                    File.Copy(backup, manifest, true); File.Delete(backup);
                }
            }
            finally { if (lease != null) { lease.Dispose(); lease = null; } }
        }
        private static void RejectReparse(string path)
        {
            for (string current = Path.GetFullPath(path); !String.IsNullOrEmpty(current); current = Path.GetDirectoryName(current))
                if ((File.Exists(current) || Directory.Exists(current)) && (File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Verknüpfungen im Installationspfad werden nicht unterstützt.");
        }
    }
}
