using System;
using System.Collections.Generic;
using System.Net;

namespace LumiaWG.VpnTask
{
    internal sealed class CidrRoute
    {
        public string Network;
        public byte PrefixLength;
        public bool IsIpv6;
    }

    // Standard WireGuard .conf parser (+ optional AmneziaWG Jc/Jmin/Jmax/S1..S4/H1..H4/I1..I5).
    // Adapted from GPLv3 Computershik73/MetroBox AwgConfig.cs with full AllowedIPs support.
    internal sealed class WgConfig
    {
        public byte[] PrivateKey = new byte[32];
        public byte[] PeerPublicKey = new byte[32];
        public byte[] PresharedKey = new byte[32];
        public bool HasPresharedKey;

        public readonly List<string> Addresses = new List<string>();
        public readonly List<string> Dns = new List<string>();
        public readonly List<CidrRoute> AllowedIps = new List<CidrRoute>();

        public string EndpointHost = "";
        public ushort EndpointPort;
        public ushort Mtu = 1420;
        public ushort PersistentKeepalive = 25;

        public uint Jc, Jmin, Jmax;
        public readonly uint[] Padding = new uint[4];
        public readonly uint[] HeaderMin = { 1, 2, 3, 4 };
        public readonly uint[] HeaderMax = { 1, 2, 3, 4 };
        public readonly string[] Signature = { "", "", "", "", "" };

        public bool IsFullTunnelIpv4
        {
            get
            {
                if (AllowedIps.Count == 0) return true;
                foreach (var r in AllowedIps)
                {
                    if (!r.IsIpv6 && r.PrefixLength == 0 && r.Network == "0.0.0.0") return true;
                }
                return false;
            }
        }

        private static byte[] TryBase64Key(string s)
        {
            try
            {
                byte[] b = Convert.FromBase64String(s.Trim());
                return b.Length == 32 ? b : null;
            }
            catch { return null; }
        }

        public static WgConfig Parse(string text, out string reason)
        {
            reason = null;
            var c = new WgConfig();
            bool sawKeepalive = false;
            if (string.IsNullOrEmpty(text)) { reason = "Config is empty."; return null; }

            string section = "";
            foreach (var rawLine in text.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n'))
            {
                string line = rawLine.Trim();
                int hash = line.IndexOf('#');
                if (hash >= 0) line = line.Substring(0, hash).Trim();
                if (line.Length == 0) continue;

                if (line[0] == '[')
                {
                    section = line.Trim('[', ']').Trim().ToLowerInvariant();
                    continue;
                }

                int eq = line.IndexOf('=');
                if (eq <= 0) continue;
                string key = line.Substring(0, eq).Trim();
                string val = line.Substring(eq + 1).Trim();
                if (val.Length == 0) continue;

                if (section == "interface")
                {
                    if (Eq(key, "PrivateKey"))
                    {
                        var k = TryBase64Key(val);
                        if (k == null) { reason = "PrivateKey must be a 32-byte base64 key."; return null; }
                        c.PrivateKey = k;
                    }
                    else if (Eq(key, "Address")) AddCsv(c.Addresses, val);
                    else if (Eq(key, "DNS")) AddCsv(c.Dns, val);
                    else if (Eq(key, "MTU")) { ushort m; if (ushort.TryParse(val, out m) && m >= 576 && m <= 1500) c.Mtu = m; }
                    else if (Eq(key, "Jc")) { uint v; if (uint.TryParse(val, out v) && v <= 128) c.Jc = v; }
                    else if (Eq(key, "Jmin")) { uint v; if (uint.TryParse(val, out v)) c.Jmin = v; }
                    else if (Eq(key, "Jmax")) { uint v; if (uint.TryParse(val, out v)) c.Jmax = v; }
                    else if (key.Length == 2 && (key[0] == 'S' || key[0] == 's') && key[1] >= '1' && key[1] <= '4')
                    {
                        uint v; if (uint.TryParse(val, out v)) c.Padding[key[1] - '1'] = v;
                    }
                    else if (key.Length == 2 && (key[0] == 'H' || key[0] == 'h') && key[1] >= '1' && key[1] <= '4')
                    {
                        uint lo, hi;
                        if (!ParseRange(val, out lo, out hi))
                        { reason = $"{key}: expected number or range like 100-200."; return null; }
                        c.HeaderMin[key[1] - '1'] = lo;
                        c.HeaderMax[key[1] - '1'] = hi;
                    }
                    else if (key.Length == 2 && (key[0] == 'I' || key[0] == 'i') && key[1] >= '1' && key[1] <= '5')
                    {
                        if (!SignatureSyntaxOk(val))
                        { reason = $"{key}: invalid signature template."; return null; }
                        c.Signature[key[1] - '1'] = val;
                    }
                }
                else if (section == "peer")
                {
                    if (Eq(key, "PublicKey"))
                    {
                        var k = TryBase64Key(val);
                        if (k == null) { reason = "PublicKey must be a 32-byte base64 key."; return null; }
                        c.PeerPublicKey = k;
                    }
                    else if (Eq(key, "PresharedKey"))
                    {
                        var k = TryBase64Key(val);
                        if (k == null) { reason = "PresharedKey must be a 32-byte base64 key."; return null; }
                        c.PresharedKey = k;
                        c.HasPresharedKey = true;
                    }
                    else if (Eq(key, "AllowedIPs"))
                    {
                        foreach (var part in val.Split(','))
                        {
                            var r = ParseCidr(part.Trim());
                            if (r != null) c.AllowedIps.Add(r);
                        }
                    }
                    else if (Eq(key, "Endpoint"))
                    {
                        int colon = val.LastIndexOf(':');
                        if (colon <= 0) { reason = "Endpoint must be host:port."; return null; }
                        c.EndpointHost = val.Substring(0, colon).Trim().Trim('[', ']');
                        ushort p;
                        if (!ushort.TryParse(val.Substring(colon + 1).Trim(), out p) || p == 0)
                        { reason = "Endpoint port is invalid."; return null; }
                        c.EndpointPort = p;
                    }
                    else if (Eq(key, "PersistentKeepalive"))
                    {
                        ushort v;
                        if (ushort.TryParse(val, out v)) { c.PersistentKeepalive = v; sawKeepalive = true; }
                    }
                }
            }

            if (IsAllZero(c.PrivateKey)) { reason = "Missing PrivateKey in [Interface]."; return null; }
            if (IsAllZero(c.PeerPublicKey)) { reason = "Missing PublicKey in [Peer]."; return null; }
            if (string.IsNullOrEmpty(c.EndpointHost) || c.EndpointPort == 0)
            { reason = "Missing Endpoint in [Peer]."; return null; }
            if (c.Jmin > c.Jmax || c.Jmax > 65507) { reason = "Invalid Jmin/Jmax."; return null; }
            for (int i = 0; i < 4; i++)
            {
                if (c.HeaderMin[i] > c.HeaderMax[i]) { reason = $"H{i + 1}: min exceeds max."; return null; }
                if (c.Padding[i] > c.Mtu) { reason = $"S{i + 1} exceeds MTU."; return null; }
            }
            if (c.Addresses.Count == 0) c.Addresses.Add("10.8.0.2/32");
            if (c.AllowedIps.Count == 0)
            {
                c.AllowedIps.Add(new CidrRoute { Network = "0.0.0.0", PrefixLength = 0, IsIpv6 = false });
            }
            if (!sawKeepalive) c.PersistentKeepalive = 25;

            return c;
        }

        private static CidrRoute ParseCidr(string s)
        {
            if (string.IsNullOrEmpty(s)) return null;
            string[] parts = s.Split('/');
            IPAddress ip;
            if (!IPAddress.TryParse(parts[0].Trim(), out ip)) return null;
            bool isV6 = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
            int maxPrefix = isV6 ? 128 : 32;
            int prefix = maxPrefix;
            if (parts.Length >= 2)
            {
                if (!int.TryParse(parts[1].Trim(), out prefix) || prefix < 0 || prefix > maxPrefix)
                    return null;
            }
            // Mask host bits to ensure canonical network address for VpnRoute
            byte[] bytes = ip.GetAddressBytes();
            int fullBytes = prefix / 8;
            int remBits = prefix % 8;
            for (int i = fullBytes; i < bytes.Length; i++)
            {
                if (i == fullBytes && remBits > 0)
                    bytes[i] = (byte)(bytes[i] & (byte)(0xFF << (8 - remBits)));
                else
                    bytes[i] = 0;
            }
            var net = new IPAddress(bytes);
            return new CidrRoute { Network = net.ToString(), PrefixLength = (byte)prefix, IsIpv6 = isV6 };
        }

        private static bool Eq(string a, string b) { return string.Equals(a, b, StringComparison.OrdinalIgnoreCase); }

        private static bool SignatureSyntaxOk(string s)
        {
            int i = 0;
            while (i < s.Length)
            {
                if (s[i] != '<') return false;
                int close = s.IndexOf('>', i + 1);
                if (close < 0) return false;
                string body = s.Substring(i + 1, close - i - 1).Trim();
                if (body == "t") { i = close + 1; continue; }
                if (body.StartsWith("b 0x", StringComparison.Ordinal))
                {
                    string hex = body.Substring(4);
                    if (hex.Length == 0 || (hex.Length & 1) != 0) return false;
                    foreach (char ch in hex)
                        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')))
                            return false;
                    i = close + 1; continue;
                }
                string num = null;
                if (body.StartsWith("rd ", StringComparison.Ordinal) || body.StartsWith("rc ", StringComparison.Ordinal))
                    num = body.Substring(3);
                else if (body.StartsWith("r ", StringComparison.Ordinal))
                    num = body.Substring(2);
                if (num == null) return false;
                uint n;
                if (!uint.TryParse(num.Trim(), out n) || n > 65507) return false;
                i = close + 1;
            }
            return true;
        }

        private static bool IsAllZero(byte[] b)
        {
            if (b == null) return true;
            foreach (var x in b) if (x != 0) return false;
            return true;
        }

        private static void AddCsv(List<string> dst, string val)
        {
            foreach (var part in val.Split(','))
            {
                string s = part.Trim();
                if (s.Length > 0) dst.Add(s);
            }
        }

        private static bool ParseRange(string val, out uint lo, out uint hi)
        {
            lo = hi = 0;
            int dash = val.IndexOf('-');
            if (dash > 0)
            {
                return uint.TryParse(val.Substring(0, dash).Trim(), out lo) &&
                       uint.TryParse(val.Substring(dash + 1).Trim(), out hi) && lo <= hi;
            }
            if (!uint.TryParse(val.Trim(), out lo)) return false;
            hi = lo;
            return true;
        }

        public string FirstIpv4Address()
        {
            foreach (var a in Addresses)
            {
                string ip = a.Split('/')[0].Trim();
                if (ip.IndexOf(':') < 0 && ip.Length > 0) return ip;
            }
            return null;
        }

        public string FirstIpv6Address()
        {
            foreach (var a in Addresses)
            {
                string ip = a.Split('/')[0].Trim();
                if (ip.IndexOf(':') >= 0 && ip.Length > 0) return ip;
            }
            return null;
        }

        public bool IsAddressInAllowedIpv4(string ipStr)
        {
            IPAddress target;
            if (!IPAddress.TryParse((ipStr ?? "").Trim(), out target) ||
                target.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                return false;
            uint t = IpToUint(target);
            foreach (var r in AllowedIps)
            {
                if (r.IsIpv6) continue;
                IPAddress net;
                if (!IPAddress.TryParse(r.Network, out net)) continue;
                uint n = IpToUint(net);
                uint mask = r.PrefixLength == 0 ? 0u : (0xFFFFFFFFu << (32 - r.PrefixLength));
                if ((t & mask) == (n & mask)) return true;
            }
            return false;
        }

        private static uint IpToUint(IPAddress ip)
        {
            byte[] b = ip.GetAddressBytes();
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }

        public string AllowedIpsSummary()
        {
            if (IsFullTunnelIpv4) return "Full tunnel (0.0.0.0/0)";
            var list = new List<string>();
            foreach (var r in AllowedIps)
                if (!r.IsIpv6) list.Add($"{r.Network}/{r.PrefixLength}");
            return list.Count > 0 ? "Split: " + string.Join(", ", list) : "Split";
        }
    }
}
