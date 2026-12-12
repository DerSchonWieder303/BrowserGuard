using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace BrowserGuardFirewall
{
    [ComImport, Guid("9C4C6277-5027-441E-AFAE-CA1F542DA009"), InterfaceType(ComInterfaceType.InterfaceIsDual)]
    internal interface INativeFirewallRules
    {
        [DispId(1)] int Count { get; }
        [DispId(2)] void Add([MarshalAs(UnmanagedType.IDispatch)] object rule);
        [DispId(3)] void Remove([MarshalAs(UnmanagedType.BStr)] string name);
        [DispId(4)] [return: MarshalAs(UnmanagedType.IDispatch)] object Item([MarshalAs(UnmanagedType.BStr)] string name);
        [DispId(-4)] object NewEnum { [return: MarshalAs(UnmanagedType.IUnknown)] get; }
    }
    [ComImport, Guid("00020404-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IVariantEnum
    {
        [PreserveSig] int Next(uint count, [Out, MarshalAs(UnmanagedType.LPArray, SizeParamIndex = 0, ArraySubType = UnmanagedType.Struct)] object[] values, IntPtr fetched);
        [PreserveSig] int Skip(uint count);
        void Reset();
        void Clone(out IVariantEnum copy);
    }
    public sealed class WindowsFirewallBackend : IFirewallBackend
    {
        private readonly string group;
        private readonly string prefix;
        private const int AllProfiles = Int32.MaxValue;

        public WindowsFirewallBackend() : this("BrowserGuardFirewall", "BrowserGuardFirewall:") { }

        public WindowsFirewallBackend(string group, string namePrefix)
        {
            if (String.IsNullOrEmpty(group) || (group != "BrowserGuardFirewall" && !group.StartsWith("BrowserGuardFirewall.Test.", StringComparison.Ordinal)) || namePrefix != group + ":") throw new ArgumentException("Ungültiger Browser-Guard-Regelbereich.");
            this.group = group;
            prefix = namePrefix;
        }

        public void VerifyAvailable()
        {
            object policy = CreatePolicy();
            try { VerifyAvailablePolicy(policy); }
            finally { Release(policy); }
        }

        private static void VerifyAvailablePolicy(object instance)
        {
            dynamic policy = instance;
            foreach (int profile in new[] { 1, 2, 4 })
            {
                if (!(bool)policy.FirewallEnabled[profile]) throw new GuardException("Die Windows-Firewall ist nicht in allen drei Netzwerkprofilen aktiviert. Der PIN-Schutz ist dadurch nicht bestätigt.");
                object excluded = policy.ExcludedInterfaces[profile];
                Array interfaces = excluded as Array;
                if (interfaces != null && interfaces.Length > 0) throw new GuardException("Mindestens eine Netzwerkschnittstelle ist vom Windows-Firewallschutz ausgenommen.");
            }
            if ((int)policy.LocalPolicyModifyState != 0) throw new GuardException("Die wirksamen Windows-Richtlinien erlauben keine bestätigte lokale Firewall-Regeländerung.");
        }

        public string[] GetManagedBrowserPaths()
        {
            object policy = CreatePolicy();
            try { return ReadRules(policy).Where(rule => rule.Owned).Select(rule => rule.Path).Distinct(StringComparer.OrdinalIgnoreCase).ToArray(); }
            finally { Release(policy); }
        }

        public void ApplyLocked(string[] browserPaths) { Apply(browserPaths, true); }
        public void ApplyUnlocked(string[] browserPaths) { Apply(browserPaths, false); }

        private void Apply(string[] browserPaths, bool locked)
        {
            string[] paths = NormalizePaths(browserPaths);
            object instance = CreatePolicy();
            try
            {
                if (!locked) VerifyAvailablePolicy(instance);
                dynamic policy = instance;
                List<RuleInfo> existing = ReadRules(instance);
                foreach (string path in paths)
                {
                    string name = NameFor(path);
                    RuleInfo[] matching = existing.Where(rule => String.Equals(rule.Name, name, StringComparison.OrdinalIgnoreCase)).ToArray();
                    if (matching.Length > 1 || matching.Any(rule => !rule.Owned)) throw new GuardException("Ein fremder oder mehrdeutiger Firewall-Regelname kollidiert mit Browser Guard. Die Regel wurde nicht verändert.");
                    object ruleObject = null;
                    try
                    {
                        bool add = matching.Length == 0;
                        ruleObject = add ? Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule", true)) : policy.Rules.Item(name);
                        ConfigureProgramRule(ruleObject, name, group, path, locked);
                        if (add) policy.Rules.Add((dynamic)ruleObject);
                    }
                    finally { Release(ruleObject); }
                }
                // Rules for browsers deselected by an authenticated administrator belong
                // to us. A different group/prefix, even with a similar name, is untouched.
                foreach (RuleInfo stale in existing.Where(rule => rule.Owned && !paths.Contains(rule.Path, StringComparer.OrdinalIgnoreCase)))
                {
                    if (existing.Count(rule => String.Equals(rule.Name, stale.Name, StringComparison.OrdinalIgnoreCase)) != 1) throw new GuardException("Eine mehrdeutige eigene Firewall-Regel wurde nicht entfernt.");
                    policy.Rules.Remove(stale.Name);
                }
            }
            finally { Release(instance); }
        }

        // This method is also exercised against an actual detached Windows COM rule.
        // ServiceName is optional: assigning an empty BSTR makes Rules.Add reject
        // an otherwise valid application rule with E_INVALIDARG (0x80070057).
        internal static void ConfigureProgramRule(object instance, string name, string ruleGroup, string path, bool locked)
        {
            dynamic rule = instance;
            rule.Name = name;
            rule.Grouping = ruleGroup;
            rule.Description = "Browser Guard: ausgehende Netzwerkverbindungen des ausgewählten Browsers sperren.";
            rule.Action = 0;
            rule.Direction = 2;
            rule.ApplicationName = path;
            rule.Protocol = 256;
            rule.LocalAddresses = "*";
            rule.RemoteAddresses = "*";
            rule.InterfaceTypes = "All";
            rule.Profiles = AllProfiles;
            rule.Enabled = locked;
        }

        public void VerifyLocked(string[] browserPaths) { Verify(browserPaths, true); }
        public void VerifyUnlocked(string[] browserPaths) { Verify(browserPaths, false); }

        private void Verify(string[] browserPaths, bool locked)
        {
            string[] paths = NormalizePaths(browserPaths);
            object instance = CreatePolicy();
            try
            {
                VerifyAvailablePolicy(instance);
                List<RuleInfo> rules = ReadRules(instance);
                foreach (string path in paths)
                {
                    RuleInfo[] matches = rules.Where(rule => String.Equals(rule.Name, NameFor(path), StringComparison.OrdinalIgnoreCase)).ToArray();
                    if (matches.Length != 1 || !matches[0].Owned || !String.Equals(matches[0].Path, path, StringComparison.OrdinalIgnoreCase)) throw new GuardException("Eine benötigte Browser-Guard-Firewallregel fehlt oder ist mehrdeutig.");
                    RuleInfo selectedRule = matches[0];
                    if (selectedRule.Enabled != locked || selectedRule.Direction != 2 || selectedRule.Action != 0 || selectedRule.Protocol != 256 || selectedRule.Profiles != AllProfiles || selectedRule.InterfaceTypes != "All" || !String.IsNullOrEmpty(selectedRule.ServiceName) || selectedRule.LocalAddresses != "*" || selectedRule.RemoteAddresses != "*" || selectedRule.RestrictedInterfaces) throw new GuardException("Eine Browser-Guard-Firewallregel entspricht nicht der angeforderten Sperre.");
                }
            }
            finally { Release(instance); }
        }

        public void RemoveManagedRules()
        {
            object instance = CreatePolicy();
            try
            {
                dynamic policy = instance;
                List<RuleInfo> rules = ReadRules(instance);
                foreach (RuleInfo rule in rules.Where(value => value.Owned))
                {
                    if (rules.Count(value => String.Equals(value.Name, rule.Name, StringComparison.OrdinalIgnoreCase)) != 1) throw new GuardException("Eine mehrdeutige Firewall-Regel wurde nicht entfernt.");
                    policy.Rules.Remove(rule.Name);
                }
            }
            finally { Release(instance); }
        }

        private List<RuleInfo> ReadRules(object instance)
        {
            dynamic policy = instance;
            object rulesObject = policy.Rules;
            List<RuleInfo> result = new List<RuleInfo>();
            try
            {
                foreach (object ruleObject in EnumerateRules(rulesObject))
                {
                    try
                    {
                        dynamic rule = ruleObject;
                        string name = (string)rule.Name;
                        string ruleGroup = (string)rule.Grouping;
                        string path = (string)rule.ApplicationName;
                        bool owned = false;
                        if (ruleGroup == group && name != null && name.StartsWith(prefix, StringComparison.Ordinal) && !String.IsNullOrWhiteSpace(path))
                        {
                            try { owned = String.Equals(name, NameFor(path), StringComparison.Ordinal); }
                            catch (Exception) { owned = false; }
                        }
                        RuleInfo item = new RuleInfo { Name = name, Path = path, Owned = owned };
                        if (owned)
                        {
                            item.Enabled = (bool)rule.Enabled;
                            item.Direction = (int)rule.Direction;
                            item.Action = (int)rule.Action;
                            item.Protocol = (int)rule.Protocol;
                            item.Profiles = (int)rule.Profiles;
                            item.InterfaceTypes = (string)rule.InterfaceTypes;
                            item.LocalAddresses = (string)rule.LocalAddresses;
                            item.RemoteAddresses = (string)rule.RemoteAddresses;
                            item.ServiceName = (string)rule.ServiceName;
                            object interfaces = rule.Interfaces;
                            Array array = interfaces as Array;
                            item.RestrictedInterfaces = array != null && array.Length > 0;
                        }
                        result.Add(item);
                    }
                    finally { Release(ruleObject); }
                }
            }
            finally { Release(rulesObject); }
            return result;
        }

        private static IEnumerable<object> EnumerateRules(object rules)
        {
            object enumerator = ((INativeFirewallRules)rules).NewEnum;
            try
            {
                IVariantEnum native = (IVariantEnum)enumerator;
                object[] values = new object[1];
                int result;
                while ((result = native.Next(1, values, IntPtr.Zero)) == 0)
                {
                    object item = values[0]; values[0] = null;
                    yield return item;
                }
                if (result != 1) Marshal.ThrowExceptionForHR(result);
            }
            finally { Release(enumerator); }
        }

        private string NameFor(string path)
        {
            string canonical = Path.GetFullPath(path).ToUpperInvariant();
            byte[] digest;
            using (SHA256 hash = SHA256.Create()) digest = hash.ComputeHash(Encoding.UTF8.GetBytes(canonical));
            return prefix + BitConverter.ToString(digest).Replace("-", "");
        }

        private static string[] NormalizePaths(string[] paths)
        {
            if (paths == null) throw new ArgumentNullException("paths");
            List<string> result = new List<string>();
            foreach (string path in paths)
            {
                if (String.IsNullOrWhiteSpace(path) || !Path.IsPathRooted(path)) throw new GuardException("Ungültiger Programm-Pfad für die Firewallregel.");
                string canonical = Path.GetFullPath(path);
                if (!result.Contains(canonical, StringComparer.OrdinalIgnoreCase)) result.Add(canonical);
            }
            return result.ToArray();
        }

        private static object CreatePolicy()
        {
            try { return Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", true)); }
            catch (Exception error) { throw new GuardException("Die Windows-Firewall ist nicht erreichbar.", error); }
        }
        private static void Release(object value)
        {
            if (value != null && Marshal.IsComObject(value)) Marshal.FinalReleaseComObject(value);
        }

        private sealed class RuleInfo
        {
            public string Name;
            public string Path;
            public bool Owned;
            public bool Enabled;
            public int Direction;
            public int Action;
            public int Protocol;
            public int Profiles;
            public string InterfaceTypes;
            public string ServiceName;
            public string LocalAddresses;
            public string RemoteAddresses;
            public bool RestrictedInterfaces;
        }
    }
}
