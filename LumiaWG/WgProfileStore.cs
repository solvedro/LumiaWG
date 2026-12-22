using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using Windows.Data.Json;
using Windows.Storage;

namespace LumiaWG
{
    public sealed class WgProfile
    {
        public string Id { get; set; } = Guid.NewGuid().ToString("N");
        public string Name { get; set; } = "Home";
        public string ConfigText { get; set; } = "";

        public string Endpoint { get; set; } = "";
        public string Address { get; set; } = "";
        public string AllowedIps { get; set; } = "0.0.0.0/0";
        public string Dns { get; set; } = "";
        public bool IsSplitTunnel => !string.IsNullOrEmpty(AllowedIps) && !AllowedIps.Contains("0.0.0.0/0");

        public string ModeLabel => IsSplitTunnel ? "Split LAN" : "Full Tunnel";

        public string SummaryLine =>
            string.IsNullOrEmpty(Endpoint) ? "Invalid config" : $"{Endpoint}  ·  {ModeLabel}";

        public void RefreshSummary()
        {
            Endpoint = "";
            Address = "";
            AllowedIps = "0.0.0.0/0";
            Dns = "";
            if (string.IsNullOrWhiteSpace(ConfigText)) return;

            string section = "";
            foreach (var raw in ConfigText.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n'))
            {
                string line = raw.Trim();
                int hash = line.IndexOf('#');
                if (hash >= 0) line = line.Substring(0, hash).Trim();
                if (line.Length == 0) continue;
                if (line[0] == '[') { section = line.Trim('[', ']').Trim().ToLowerInvariant(); continue; }
                int eq = line.IndexOf('=');
                if (eq <= 0) continue;
                string k = line.Substring(0, eq).Trim().ToLowerInvariant();
                string v = line.Substring(eq + 1).Trim();
                if (section == "interface")
                {
                    if (k == "address") Address = v;
                    else if (k == "dns") Dns = v;
                }
                else if (section == "peer")
                {
                    if (k == "endpoint") Endpoint = v;
                    else if (k == "allowedips") AllowedIps = v;
                }
            }
        }

        public static string ValidateConfig(string text)
        {
            if (string.IsNullOrWhiteSpace(text)) return "Config text is empty.";
            bool hasPriv = false, hasPub = false, hasEnd = false;
            string section = "";
            foreach (var raw in text.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n'))
            {
                string line = raw.Trim();
                int hash = line.IndexOf('#');
                if (hash >= 0) line = line.Substring(0, hash).Trim();
                if (line.Length == 0) continue;
                if (line[0] == '[') { section = line.Trim('[', ']').Trim().ToLowerInvariant(); continue; }
                int eq = line.IndexOf('=');
                if (eq <= 0) continue;
                string k = line.Substring(0, eq).Trim().ToLowerInvariant();
                string v = line.Substring(eq + 1).Trim();
                if (section == "interface" && k == "privatekey" && IsKey32(v)) hasPriv = true;
                if (section == "peer" && k == "publickey" && IsKey32(v)) hasPub = true;
                if (section == "peer" && k == "endpoint" && v.LastIndexOf(':') > 0) hasEnd = true;
            }
            if (!hasPriv) return "Missing or invalid PrivateKey in [Interface].";
            if (!hasPub) return "Missing or invalid PublicKey in [Peer].";
            if (!hasEnd) return "Missing or invalid Endpoint (host:port) in [Peer].";
            return null;
        }

        private static bool IsKey32(string s)
        {
            try { return Convert.FromBase64String(s.Trim()).Length == 32; }
            catch { return false; }
        }
    }

    public static class WgProfileStore
    {
        private const string FileName = "profiles.json";
        private const string ActiveIdKey = "wg_ActiveProfileId";

        public static List<WgProfile> Load()
        {
            var list = new List<WgProfile>();
            try
            {
                string path = Path.Combine(ApplicationData.Current.LocalFolder.Path, FileName);
                if (!File.Exists(path)) return list;
                string raw = File.ReadAllText(path);
                JsonArray arr = JsonArray.Parse(raw);
                foreach (var item in arr)
                {
                    if (item.ValueType != JsonValueType.Object) continue;
                    var o = item.GetObject();
                    var p = new WgProfile
                    {
                        Id = o.GetNamedString("id", Guid.NewGuid().ToString("N")),
                        Name = o.GetNamedString("name", "Tunnel"),
                        ConfigText = o.GetNamedString("config", "")
                    };
                    p.RefreshSummary();
                    list.Add(p);
                }
            }
            catch { }
            return list;
        }

        public static void Save(List<WgProfile> list)
        {
            try
            {
                var arr = new JsonArray();
                foreach (var p in list)
                {
                    var o = new JsonObject();
                    o["id"] = JsonValue.CreateStringValue(p.Id ?? Guid.NewGuid().ToString("N"));
                    o["name"] = JsonValue.CreateStringValue(p.Name ?? "Tunnel");
                    o["config"] = JsonValue.CreateStringValue(p.ConfigText ?? "");
                    arr.Add(o);
                }
                string path = Path.Combine(ApplicationData.Current.LocalFolder.Path, FileName);
                File.WriteAllText(path, arr.Stringify());
            }
            catch { }
        }

        public static string GetActiveId()
        {
            try { return ApplicationData.Current.LocalSettings.Values[ActiveIdKey] as string ?? ""; }
            catch { return ""; }
        }

        public static void SetActiveId(string id)
        {
            try { ApplicationData.Current.LocalSettings.Values[ActiveIdKey] = id ?? ""; }
            catch { }
        }

        public static string ReadLog()
        {
            try
            {
                string path = Path.Combine(ApplicationData.Current.LocalFolder.Path, "lumiawg.log");
                if (!File.Exists(path)) return "(no log entries yet)";
                string txt = File.ReadAllText(path);
                return txt.Length > 8000 ? txt.Substring(txt.Length - 8000) : txt;
            }
            catch (Exception ex) { return "Log read error: " + ex.Message; }
        }

        public static void ClearLog()
        {
            try
            {
                string path = Path.Combine(ApplicationData.Current.LocalFolder.Path, "lumiawg.log");
                if (File.Exists(path)) File.WriteAllText(path, "");
            }
            catch { }
        }

        public static async Task<string> ReadTextFileAsync(StorageFile file)
        {
            return await FileIO.ReadTextAsync(file);
        }
    }
}
