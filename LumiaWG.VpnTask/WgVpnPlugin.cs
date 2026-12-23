using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Threading;
using System.Threading.Tasks;
using Windows.Networking;
using Windows.Networking.Connectivity;
using Windows.Networking.Sockets;
using Windows.Networking.Vpn;
using Windows.Storage;
using Windows.Storage.Streams;

namespace LumiaWG.VpnTask
{
    // Windows 10 Mobile UWP IVpnPlugIn for WireGuard.
    // Loopback trigger + physical-IP binding pattern adapted from GPLv3 Computershik73/MetroBox.
    internal sealed class WgVpnPlugin : IVpnPlugIn
    {
        private readonly object _stateLock = new object();
        private VpnChannel _channel;
        private volatile WgEngine _engine;
        private WgConfig _cfg;
        private string _serverIp;
        private HostName _physicalIp;

        private DatagramSocket _dummyTransport;
        private DatagramSocket _dummyTrigger;
        private DataWriter _triggerWriter;
        private readonly SemaphoreSlim _triggerWriteLock = new SemaphoreSlim(1, 1);

        public static int ConnectInFlight;
        public bool IsConnected { get; private set; }
        public bool SessionEnded { get; private set; }
        public event Action Disconnected;

        public void Connect(VpnChannel channel)
        {
            Interlocked.Increment(ref ConnectInFlight);
            try
            {
                SessionEnded = false;
                WgLog.ClearAbort();
                WgLog.SetState("Connecting");
                _channel = channel;

                var stale = _engine;
                _engine = null;
                if (stale != null) try { stale.SignalStop(); } catch { }

                string conf = ApplicationData.Current.LocalSettings.Values["wg_ActiveConfig"] as string;
                if (string.IsNullOrWhiteSpace(conf))
                    throw new Exception("No WireGuard config selected. Open LumiaWG and select a tunnel.");

                string reason;
                _cfg = WgConfig.Parse(conf, out reason);
                if (_cfg == null)
                    throw new Exception("Invalid config: " + reason);

                _physicalIp = GetPhysicalIpHostName();
                WgLog.Write($"Connect start: endpoint={_cfg.EndpointHost}:{_cfg.EndpointPort}, MTU={_cfg.Mtu}, physical={_physicalIp?.RawName ?? "auto"}, {_cfg.AllowedIpsSummary()}");

                _serverIp = ResolveIpv4Async(_cfg.EndpointHost).GetAwaiter().GetResult();
                if (string.IsNullOrEmpty(_serverIp))
                    throw new Exception($"Could not resolve endpoint '{_cfg.EndpointHost}'.");
                WgLog.Write($"Resolved endpoint {_cfg.EndpointHost} -> {_serverIp}");

                if (WgLog.IsAbortRequested()) throw new Exception("Cancelled.");

                string tunIp = _cfg.FirstIpv4Address();
                if (string.IsNullOrEmpty(tunIp))
                    throw new Exception("No IPv4 Address found in [Interface].");

                bool splitDnsSetting = false;
                try { splitDnsSetting = ApplicationData.Current.LocalSettings.Values["wg_SplitTunnelDns"] is bool b && b; } catch { }

                bool useTunnelDns = _cfg.IsFullTunnelIpv4 || splitDnsSetting;
                var ipv4List = new List<HostName> { new HostName(tunIp) };
                string tunIp6 = _cfg.FirstIpv6Address();
                List<HostName> ipv6List = null;
                if (!string.IsNullOrEmpty(tunIp6) && (_cfg.IsFullTunnelIpv4 || HasIpv6AllowedIps(_cfg)))
                    ipv6List = new List<HostName> { new HostName(tunIp6) };

                var dnsServers = CollectIpv4Dns(_cfg, _cfg.IsFullTunnelIpv4);
                var routes = BuildRoutes(_cfg, _serverIp, useTunnelDns ? dnsServers : null, ipv6List != null);
                var dnsAssignment = BuildDns(useTunnelDns ? dnsServers : null);
                bool allowBypass = !_cfg.IsFullTunnelIpv4;

                WgLog.Write($"Mode={(_cfg.IsFullTunnelIpv4 ? "Full" : "Split")} bypass={allowBypass} exclLocal={routes.ExcludeLocalSubnets} " +
                            $"v4Routes={FormatRoutes(routes.Ipv4InclusionRoutes)} v6={(ipv6List != null ? tunIp6 : "none")} " +
                            $"dns={(useTunnelDns && dnsServers.Count > 0 ? string.Join(",", dnsServers) : "direct (OS default)")}");

                // Dummy loopback sockets so W10M delivers Decapsulate callbacks reliably.
                DisposeLoopback();
                var lo = new HostName("127.0.0.1");

                _dummyTrigger = new DatagramSocket();
                _dummyTrigger.BindEndpointAsync(lo, "").AsTask().GetAwaiter().GetResult();
                string triggerPort = _dummyTrigger.Information.LocalPort;

                _dummyTransport = new DatagramSocket();
                _channel.AssociateTransport(_dummyTransport, null);
                _dummyTransport.BindEndpointAsync(lo, "").AsTask().GetAwaiter().GetResult();
                string transportPort = _dummyTransport.Information.LocalPort;

                _dummyTransport.ConnectAsync(lo, triggerPort).AsTask().GetAwaiter().GetResult();
                _dummyTrigger.ConnectAsync(lo, transportPort).AsTask().GetAwaiter().GetResult();
                _triggerWriter = new DataWriter(_dummyTrigger.OutputStream);

                var engine = new WgEngine(_cfg);
                engine.TriggerDecapsulate = () =>
                {
                    Task.Run(async () =>
                    {
                        var w = _triggerWriter;
                        if (w == null) return;
                        await _triggerWriteLock.WaitAsync();
                        try { w.WriteByte(1); await w.StoreAsync(); }
                        catch { }
                        finally { _triggerWriteLock.Release(); }
                    });
                };

                // Handshake BEFORE StartWithMainTransport so failures abort cleanly without black-holing.
                var startTask = engine.StartAsync(_serverIp, _physicalIp);
                if (Task.WhenAny(startTask, Task.Delay(20000)).GetAwaiter().GetResult() != startTask)
                {
                    try { engine.SignalStop(); } catch { }
                    throw new Exception("WireGuard handshake timed out (20s). Check endpoint, UDP port, and keys.");
                }
                if (!startTask.GetAwaiter().GetResult())
                {
                    try { engine.SignalStop(); } catch { }
                    throw new Exception("WireGuard handshake failed. Check endpoint, firewall, and keys.");
                }
                if (WgLog.IsAbortRequested())
                {
                    try { engine.SignalStop(); } catch { }
                    throw new Exception("Cancelled.");
                }

                _engine = engine;
                _channel.StartWithMainTransport(
                    ipv4List, ipv6List, null, routes, dnsAssignment,
                    _cfg.Mtu, (uint)_cfg.Mtu, allowBypass, _dummyTransport);

                IsConnected = true;
                WgLog.SetState("Connected");
                WgLog.Write($"TUN UP: addr={tunIp}, MTU={_cfg.Mtu}, MSSv4<={Math.Max(536, Math.Min(_cfg.Mtu - 40, 1280))}, {_cfg.AllowedIpsSummary()}");
            }
            catch (Exception ex)
            {
                WgLog.Write($"Connect failed: {ex.Message}");
                WgLog.SetState("Error", ex.Message);
                try { _engine?.SignalStop(); } catch { }
                _engine = null;
                DisposeLoopback();
                IsConnected = false;
                SessionEnded = true;
                try { channel.TerminateConnection(ex.Message); } catch { }
            }
            finally
            {
                Interlocked.Decrement(ref ConnectInFlight);
            }
        }

        public void Disconnect(VpnChannel channel)
        {
            WgLog.Write("Disconnect called.");
            var eng = _engine;
            _engine = null;
            if (eng != null) try { eng.SignalStop(); } catch { }
            DisposeLoopback();
            IsConnected = false;
            SessionEnded = true;
            WgLog.SetState("Disconnected");
            try { channel.Stop(); } catch { }
            try { Disconnected?.Invoke(); } catch { }
        }

        public void Encapsulate(VpnChannel channel, VpnPacketBufferList packets, VpnPacketBufferList encapulatedPackets)
        {
            var eng = _engine;
            if (eng == null) return;
            uint n = packets.Size;
            for (uint i = 0; i < n; i++)
            {
                var pkt = packets.RemoveAtBegin();
                eng.ProcessPacketFromOs(pkt);
                packets.Append(pkt);
            }
        }

        public void Decapsulate(VpnChannel channel, VpnPacketBuffer encapBuffer, VpnPacketBufferList decapsulatedPackets, VpnPacketBufferList controlPacketsToSend)
        {
            var eng = _engine;
            if (eng == null) return;
            eng.ResetTriggerPending();

            int done = 0;
            while (done < 256 && eng.HasPendingOsRx())
            {
                VpnPacketBuffer buf;
                try { buf = channel.GetVpnReceivePacketBuffer(); }
                catch { break; }
                if (buf == null) break;

                byte[] raw;
                if (!eng.TryDequeueOsRx(out raw)) break;
                try
                {
                    uint safe = (uint)Math.Min(raw.Length, buf.Buffer.Capacity);
                    WindowsRuntimeBufferExtensions.CopyTo(raw, 0, buf.Buffer, 0, (int)safe);
                    buf.Buffer.Length = safe;
                    decapsulatedPackets.Append(buf);
                    done++;
                }
                catch { }
            }
            if (eng.HasPendingOsRx()) eng.KickDecapsulate();
        }

        public void GetKeepAlivePayload(VpnChannel channel, out VpnPacketBuffer keepAlivePacket)
        {
            keepAlivePacket = null;
        }

        private static bool HasIpv6AllowedIps(WgConfig cfg)
        {
            foreach (var r in cfg.AllowedIps) if (r.IsIpv6) return true;
            return false;
        }

        private static List<string> CollectIpv4Dns(WgConfig cfg, bool fallbackPublic)
        {
            var list = new List<string>();
            foreach (var d in cfg.Dns)
            {
                string trimmed = (d ?? "").Trim();
                if (trimmed.Length == 0 || trimmed.IndexOf(':') >= 0) continue;
                IPAddress parsed;
                if (IPAddress.TryParse(trimmed, out parsed) && parsed.AddressFamily == AddressFamily.InterNetwork)
                    list.Add(parsed.ToString());
            }
            if (list.Count == 0 && fallbackPublic)
            {
                list.Add("1.1.1.1");
                list.Add("8.8.8.8");
            }
            return list;
        }

        private static string FormatRoutes(IList<VpnRoute> routes)
        {
            var s = new List<string>();
            foreach (var r in routes) s.Add($"{r.Address.RawName}/{r.PrefixSize}");
            return string.Join(",", s);
        }

        private static VpnRouteAssignment BuildRoutes(WgConfig cfg, string serverIp, List<string> tunnelDnsServers, bool includeIpv6)
        {
            var routes = new VpnRouteAssignment();
            if (cfg.IsFullTunnelIpv4)
            {
                routes.ExcludeLocalSubnets = true;
                routes.Ipv4InclusionRoutes.Add(new VpnRoute(new HostName("0.0.0.0"), 2));
                routes.Ipv4InclusionRoutes.Add(new VpnRoute(new HostName("64.0.0.0"), 2));
                routes.Ipv4InclusionRoutes.Add(new VpnRoute(new HostName("128.0.0.0"), 2));
                routes.Ipv4InclusionRoutes.Add(new VpnRoute(new HostName("192.0.0.0"), 2));
            }
            else
            {
                // Split tunnel: route ONLY AllowedIPs (plus any explicitly enabled split-tunnel DNS /32).
                routes.ExcludeLocalSubnets = false;
                foreach (var r in cfg.AllowedIps)
                {
                    if (r.IsIpv6) continue;
                    routes.Ipv4InclusionRoutes.Add(new VpnRoute(new HostName(r.Network), r.PrefixLength));
                }
                if (tunnelDnsServers != null)
                {
                    foreach (var d in tunnelDnsServers)
                    {
                        if (!cfg.IsAddressInAllowedIpv4(d))
                            routes.Ipv4InclusionRoutes.Add(new VpnRoute(new HostName(d), 32));
                    }
                }
            }

            if (includeIpv6)
            {
                bool hasDefaultV6 = false;
                foreach (var r in cfg.AllowedIps)
                {
                    if (!r.IsIpv6) continue;
                    if (r.PrefixLength == 0) { hasDefaultV6 = true; break; }
                }
                if (hasDefaultV6)
                {
                    routes.Ipv6InclusionRoutes.Add(new VpnRoute(new HostName("::"), 3));
                    routes.Ipv6InclusionRoutes.Add(new VpnRoute(new HostName("2000::"), 3));
                    routes.Ipv6InclusionRoutes.Add(new VpnRoute(new HostName("4000::"), 3));
                    routes.Ipv6InclusionRoutes.Add(new VpnRoute(new HostName("6000::"), 3));
                    routes.Ipv6InclusionRoutes.Add(new VpnRoute(new HostName("8000::"), 3));
                    routes.Ipv6InclusionRoutes.Add(new VpnRoute(new HostName("a000::"), 3));
                    routes.Ipv6InclusionRoutes.Add(new VpnRoute(new HostName("c000::"), 3));
                    routes.Ipv6InclusionRoutes.Add(new VpnRoute(new HostName("e000::"), 3));
                }
                else
                {
                    foreach (var r in cfg.AllowedIps)
                    {
                        if (r.IsIpv6)
                            routes.Ipv6InclusionRoutes.Add(new VpnRoute(new HostName(r.Network), r.PrefixLength));
                    }
                }
            }

            // Prevent routing loop for the WireGuard endpoint itself.
            if (!string.IsNullOrEmpty(serverIp))
                routes.Ipv4ExclusionRoutes.Add(new VpnRoute(new HostName(serverIp), 32));
            return routes;
        }

        private static VpnDomainNameAssignment BuildDns(List<string> dnsServerIps)
        {
            var dnsAssignment = new VpnDomainNameAssignment();
            if (dnsServerIps == null || dnsServerIps.Count == 0)
                return dnsAssignment;

            var dnsServers = new List<HostName>();
            foreach (var d in dnsServerIps)
            {
                try { dnsServers.Add(new HostName(d)); } catch { }
            }
            if (dnsServers.Count > 0)
            {
                dnsAssignment.DomainNameList.Add(new VpnDomainNameInfo(
                    ".", VpnDomainNameType.Suffix, dnsServers, new List<HostName>()));
            }
            return dnsAssignment;
        }

        private void DisposeLoopback()
        {
            try { _triggerWriter?.Dispose(); } catch { } _triggerWriter = null;
            try { _dummyTransport?.Dispose(); } catch { } _dummyTransport = null;
            try { _dummyTrigger?.Dispose(); } catch { } _dummyTrigger = null;
        }

        private static async Task<string> ResolveIpv4Async(string host)
        {
            IPAddress parsed;
            if (IPAddress.TryParse(host, out parsed) && parsed.AddressFamily == AddressFamily.InterNetwork)
                return parsed.ToString();

            for (int attempt = 1; attempt <= 3; attempt++)
            {
                try
                {
                    var t = Dns.GetHostAddressesAsync(host);
                    if (await Task.WhenAny(t, Task.Delay(2500)) == t)
                    {
                        foreach (var ip in await t)
                        {
                            if (ip.AddressFamily == AddressFamily.InterNetwork)
                                return ip.ToString();
                        }
                    }
                }
                catch { }
            }
            return null;
        }

        private static bool IsWwan(uint ianaType) { return ianaType == 243 || ianaType == 244; }

        private static HostName GetPhysicalIpHostName()
        {
            try
            {
                Guid wanted = Guid.Empty;
                try
                {
                    var profile = NetworkInformation.GetInternetConnectionProfile();
                    if (profile?.NetworkAdapter != null) wanted = profile.NetworkAdapter.NetworkAdapterId;
                }
                catch { }

                var online = new HashSet<Guid>();
                try
                {
                    foreach (var cp in NetworkInformation.GetConnectionProfiles())
                    {
                        var a = cp?.NetworkAdapter;
                        if (a == null) continue;
                        try
                        {
                            if (cp.GetNetworkConnectivityLevel() == NetworkConnectivityLevel.InternetAccess)
                                online.Add(a.NetworkAdapterId);
                        }
                        catch { }
                    }
                }
                catch { }

                HostName wantedMatch = null;
                HostName wifiOrWired = null;
                HostName fallback = null;
                foreach (var hn in NetworkInformation.GetHostNames())
                {
                    if (hn.Type != HostNameType.Ipv4 || hn.IPInformation?.NetworkAdapter == null) continue;
                    string ip = hn.RawName;
                    if (ip == "127.0.0.1" || ip.StartsWith("169.254.")) continue;

                    var ad = hn.IPInformation.NetworkAdapter;
                    bool hasNet = online.Contains(ad.NetworkAdapterId);
                    if (wantedMatch == null && wanted != Guid.Empty && ad.NetworkAdapterId == wanted)
                        wantedMatch = hn;
                    if (wifiOrWired == null && hasNet && !IsWwan(ad.IanaInterfaceType))
                        wifiOrWired = hn;
                    if (fallback == null) fallback = hn;
                }
                if (wantedMatch != null && !(IsWwan(wantedMatch.IPInformation.NetworkAdapter.IanaInterfaceType) && wifiOrWired != null))
                    return wantedMatch;
                if (wifiOrWired != null) return wifiOrWired;
                return fallback;
            }
            catch { return null; }
        }
    }
}
