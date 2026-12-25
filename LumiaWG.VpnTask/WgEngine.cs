using System;
using System.Collections.Concurrent;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Threading;
using System.Threading.Tasks;
using Windows.Networking;
using Windows.Networking.Sockets;
using Windows.Networking.Vpn;
using Windows.Storage.Streams;

namespace LumiaWG.VpnTask
{
    // WireGuard IP-level UDP engine for Windows 10 Mobile UWP VPN plugin.
    // Adapted from GPLv3 Computershik73/MetroBox AwgEngine.cs.
    internal sealed class WgEngine
    {
        private static readonly TimeSpan RekeyAfter = TimeSpan.FromSeconds(120);
        private static readonly TimeSpan DeadAfter = TimeSpan.FromSeconds(150);
        private const int HandshakeTimeoutMs = 5000;
        private const int HandshakeAttempts = 3;
        private const int MaxOsRxQueue = 1024;
        private const int MaxTxInFlight = 256;

        private readonly WgConfig _cfg;
        private WgTunnel _tunnel;
        private WgTunnel _prevTunnel;

        private DatagramSocket _socket;
        private IOutputStream _out;
        private readonly SemaphoreSlim _writeLock = new SemaphoreSlim(1, 1);

        private int _txInFlight;
        private TaskCompletionSource<byte[]> _handshakeWaiter;
        private readonly object _waiterLock = new object();

        private Timer _rekeyTimer;
        private Timer _keepaliveTimer;
        private Timer _drainTimer;
        private Timer _statsTimer;
        private volatile bool _stopped;
        private int _rekeyBusy;

        private DateTime _lastRxUtc = DateTime.UtcNow;
        private DateTime _lastHandshakeUtc = DateTime.MinValue;
        private string _serverIp;
        private int _osRxCount;
        private int _triggerPending;
        private long _txBytes, _rxBytes;
        private long _txPkts, _rxPkts, _txV6, _dnsTx, _dnsRx, _synTx, _synAckRx, _mssClamped;
        private readonly int _mssClampV4;
        private readonly int _mssClampV6;

        public ConcurrentQueue<byte[]> OsRxQueue { get; } = new ConcurrentQueue<byte[]>();
        public Action TriggerDecapsulate { get; set; }
        public bool Established { get { var t = _tunnel; return t != null && t.Established; } }

        public WgEngine(WgConfig cfg)
        {
            _cfg = cfg;
            // Clamp TCP MSS conservatively so HTTPS/TLS handshakes never hit cellular/PPPoE PMTUD blackholes.
            _mssClampV4 = Math.Max(536, Math.Min(cfg.Mtu - 40, 1280));
            _mssClampV6 = Math.Max(1220, Math.Min(cfg.Mtu - 60, 1260));
        }

        public async Task<bool> StartAsync(string serverIp, HostName physicalIp)
        {
            try
            {
                _serverIp = serverIp;
                _stopped = false;
                _lastRxUtc = DateTime.UtcNow;
                _socket = new DatagramSocket();
                // Audio and video arrive in bursts; with the small default buffer part of a burst
                // is dropped before it is read and the stream stalls on retransmissions.
                try { _socket.Control.InboundBufferSizeInBytes = 1024 * 1024; } catch { }
                _socket.MessageReceived += OnDatagram;

                var remote = new HostName(serverIp);
                string port = _cfg.EndpointPort.ToString();

                if (physicalIp != null)
                    await _socket.ConnectAsync(new EndpointPair(physicalIp, "", remote, port));
                else
                    await _socket.ConnectAsync(remote, port);

                _out = _socket.OutputStream;
                WgLog.Write($"UDP socket open to {serverIp}:{port} via {physicalIp?.RawName ?? "default"}.");

                bool ok = await DoHandshakeAsync();
                if (_stopped) { CloseSocket(); return false; }
                if (!ok) return false;

                // Safety drain timer in case a single-shot decapsulate trigger is dropped by W10M.
                _drainTimer = new Timer(_ =>
                {
                    if (!_stopped && Volatile.Read(ref _osRxCount) > 0)
                    {
                        try { TriggerDecapsulate?.Invoke(); } catch { }
                    }
                }, null, 100, 100);

                _statsTimer = new Timer(_ => PublishStats(), null, 2000, 2000);
                _rekeyTimer = new Timer(_ => { var ignored = RekeyIfNeededAsync(physicalIp); }, null, 15000, 15000);
                if (_cfg.PersistentKeepalive > 0)
                {
                    int ms = _cfg.PersistentKeepalive * 1000;
                    _keepaliveTimer = new Timer(_ => { var ignored = SendKeepaliveAsync(); }, null, ms, ms);
                }
                PublishStats();
                return true;
            }
            catch (Exception ex)
            {
                WgLog.Write($"Start error: {ex.Message}");
                return false;
            }
        }

        private async Task<bool> DoHandshakeAsync()
        {
            for (int attempt = 1; attempt <= HandshakeAttempts && !_stopped; attempt++)
            {
                var tunnel = new WgTunnel(_cfg);
                var waiter = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
                lock (_waiterLock) _handshakeWaiter = waiter;

                try
                {
                    foreach (var s in tunnel.BuildSignaturePackets()) await SendRawAsync(s);
                    foreach (var j in tunnel.BuildJunkPackets()) await SendRawAsync(j);

                    byte[] init = tunnel.BuildInitiation();
                    await SendRawAsync(init);
                    WgLog.Write($"Handshake initiation sent (attempt {attempt}/{HandshakeAttempts}).");

                    var done = await Task.WhenAny(waiter.Task, Task.Delay(HandshakeTimeoutMs));
                    if (done != waiter.Task)
                    {
                        WgLog.Write($"Handshake timed out ({HandshakeTimeoutMs} ms).");
                        continue;
                    }

                    byte[] resp = await waiter.Task;
                    if (resp != null && tunnel.ConsumeResponse(resp, resp.Length))
                    {
                        _prevTunnel = _tunnel;
                        _tunnel = tunnel;
                        _lastHandshakeUtc = DateTime.UtcNow;
                        WgLog.Write("Handshake succeeded — tunnel established.");
                        return true;
                    }
                    WgLog.Write("Handshake response rejected (check keys / preshared key).");
                }
                catch (Exception ex)
                {
                    WgLog.Write($"Handshake attempt {attempt} error: {ex.Message}");
                }
                finally
                {
                    lock (_waiterLock) _handshakeWaiter = null;
                }
            }
            return false;
        }

        private async Task RekeyIfNeededAsync(HostName physicalIp)
        {
            if (_stopped) return;
            var t = _tunnel;
            if (t == null || !t.Established) return;
            if (Interlocked.Exchange(ref _rekeyBusy, 1) == 1) return;
            try
            {
                var now = DateTime.UtcNow;
                if (now - _lastRxUtc > DeadAfter && !string.IsNullOrEmpty(_serverIp))
                {
                    WgLog.Write($"No traffic for {(int)(now - _lastRxUtc).TotalSeconds}s — rebuilding session.");
                    await RestartAsync(_serverIp, physicalIp);
                    return;
                }
                if (now - t.EstablishedAtUtc < RekeyAfter) return;
                WgLog.Write("Scheduled WireGuard rekey...");
                if (!await DoHandshakeAsync())
                    WgLog.Write("Rekey failed; continuing on existing keys.");
                else
                    PublishStats();
            }
            catch (Exception ex) { WgLog.Write($"Rekey error: {ex.Message}"); }
            finally { Volatile.Write(ref _rekeyBusy, 0); }
        }

        private async Task SendKeepaliveAsync()
        {
            var t = _tunnel;
            if (_stopped || t == null || !t.Established) return;
            try
            {
                byte[] ka = t.Seal(new byte[0], 0);
                if (ka != null) await SendRawAsync(ka);
            }
            catch { }
        }

        private void Enqueue(byte[] data)
        {
            if (data == null || data.Length == 0 || _stopped) return;
            if (Interlocked.Increment(ref _txInFlight) > MaxTxInFlight)
            {
                Interlocked.Decrement(ref _txInFlight);
                return;
            }
            var ignored = SendAndReleaseAsync(data);
        }

        private async Task SendAndReleaseAsync(byte[] data)
        {
            try { await SendRawAsync(data); }
            finally { Interlocked.Decrement(ref _txInFlight); }
        }

        private async Task SendRawAsync(byte[] data)
        {
            if (data == null || data.Length == 0 || _stopped) return;
            await _writeLock.WaitAsync();
            try
            {
                var os = _out;
                if (os == null) return;
                await os.WriteAsync(data.AsBuffer());
            }
            catch (Exception ex) { WgLog.Write($"UDP send error: {ex.Message}"); }
            finally { _writeLock.Release(); }
        }

        private void OnDatagram(DatagramSocket sender, DatagramSocketMessageReceivedEventArgs args)
        {
            if (_stopped) return;
            try
            {
                byte[] data;
                using (var reader = args.GetDataReader())
                {
                    uint len = reader.UnconsumedBufferLength;
                    if (len == 0) return;
                    data = new byte[len];
                    reader.ReadBytes(data);
                }
                _lastRxUtc = DateTime.UtcNow;

                if (WgTunnel.IsHandshakeResponse(_cfg, data, data.Length))
                {
                    TaskCompletionSource<byte[]> waiter;
                    lock (_waiterLock) waiter = _handshakeWaiter;
                    if (waiter != null && waiter.TrySetResult(data)) return;
                }

                var t = _tunnel;
                if (t == null || !t.Established) return;

                byte[] plain = t.Open(data, data.Length);
                if (plain == null)
                {
                    var prev = _prevTunnel;
                    if (prev == null || !prev.Established) return;
                    plain = prev.Open(data, data.Length);
                    if (plain == null) return;
                }
                if (plain.Length == 0) return; // keepalive

                if (Volatile.Read(ref _osRxCount) >= MaxOsRxQueue) return;
                InspectAndClampPacket(plain, plain.Length, false);
                OsRxQueue.Enqueue(plain);
                Interlocked.Increment(ref _osRxCount);
                Interlocked.Increment(ref _rxPkts);
                Interlocked.Add(ref _rxBytes, plain.Length);

                if (Interlocked.Exchange(ref _triggerPending, 1) == 0) KickDecapsulate();
            }
            catch (Exception ex) { WgLog.Write($"UDP recv error: {ex.Message}"); }
        }

        [ThreadStatic] private static byte[] _osTxScratch;

        public bool ProcessPacketFromOs(VpnPacketBuffer vpnBuffer)
        {
            var t = _tunnel;
            if (t == null || !t.Established) return false;
            try
            {
                byte[] buf = _osTxScratch ?? (_osTxScratch = new byte[2048]);
                int len = (int)vpnBuffer.Buffer.Length;
                if (len < 20 || len > buf.Length) return false;
                WindowsRuntimeBufferExtensions.CopyTo(vpnBuffer.Buffer, 0, buf, 0, len);
                InspectAndClampPacket(buf, len, true);

                byte[] sealedPkt = t.Seal(buf, len);
                if (sealedPkt == null) return false;

                Interlocked.Increment(ref _txPkts);
                Interlocked.Add(ref _txBytes, len);
                Enqueue(sealedPkt);
                return true;
            }
            catch { return false; }
        }

        public void ResetTriggerPending() { Interlocked.Exchange(ref _triggerPending, 0); }
        public bool HasPendingOsRx() { return Volatile.Read(ref _osRxCount) > 0; }
        public void KickDecapsulate() { try { TriggerDecapsulate?.Invoke(); } catch { } }

        public bool TryDequeueOsRx(out byte[] packet)
        {
            if (OsRxQueue.TryDequeue(out packet))
            {
                Interlocked.Decrement(ref _osRxCount);
                return true;
            }
            return false;
        }

        private int _statsTick;

        private void InspectAndClampPacket(byte[] pkt, int len, bool outbound)
        {
            if (len < 20) return;
            int ver = pkt[0] >> 4;
            int proto;
            int l4Off;
            int maxMss;

            if (ver == 4)
            {
                int ihl = (pkt[0] & 0x0F) * 4;
                if (ihl < 20 || len < ihl + 8) return;
                proto = pkt[9];
                l4Off = ihl;
                maxMss = _mssClampV4;
            }
            else if (ver == 6 && len >= 48)
            {
                if (outbound) Interlocked.Increment(ref _txV6);
                proto = pkt[6];
                l4Off = 40;
                maxMss = _mssClampV6;
            }
            else return;

            if (proto == 17) // UDP: track DNS (port 53)
            {
                int dstPort = (pkt[l4Off + 2] << 8) | pkt[l4Off + 3];
                int srcPort = (pkt[l4Off] << 8) | pkt[l4Off + 1];
                if (outbound && dstPort == 53) Interlocked.Increment(ref _dnsTx);
                else if (!outbound && srcPort == 53) Interlocked.Increment(ref _dnsRx);
                return;
            }

            if (proto != 6 || len < l4Off + 20) return; // TCP
            byte flags = pkt[l4Off + 13];
            bool isSyn = (flags & 0x02) != 0;
            bool isAck = (flags & 0x10) != 0;
            if (!isSyn) return;

            if (outbound && !isAck) Interlocked.Increment(ref _synTx);
            else if (!outbound && isAck) Interlocked.Increment(ref _synAckRx);

            int tcpHdrLen = ((pkt[l4Off + 12] >> 4) & 0x0F) * 4;
            if (tcpHdrLen < 24 || l4Off + tcpHdrLen > len) return;

            int opt = l4Off + 20;
            int optEnd = l4Off + tcpHdrLen;
            while (opt < optEnd)
            {
                byte kind = pkt[opt];
                if (kind == 0) break;
                if (kind == 1) { opt++; continue; }
                if (opt + 1 >= optEnd) break;
                int optLen = pkt[opt + 1];
                if (optLen < 2 || opt + optLen > optEnd) break;
                if (kind == 2 && optLen == 4)
                {
                    int oldMss = (pkt[opt + 2] << 8) | pkt[opt + 3];
                    if (oldMss > maxMss)
                    {
                        pkt[opt + 2] = (byte)(maxMss >> 8);
                        pkt[opt + 3] = (byte)(maxMss & 0xFF);
                        uint oldCsum = (uint)((pkt[l4Off + 16] << 8) | pkt[l4Off + 17]);
                        uint sum = (~oldCsum & 0xFFFFu) + (~(uint)oldMss & 0xFFFFu) + (uint)maxMss;
                        while ((sum >> 16) != 0) sum = (sum & 0xFFFFu) + (sum >> 16);
                        uint newCsum = ~sum & 0xFFFFu;
                        pkt[l4Off + 16] = (byte)(newCsum >> 8);
                        pkt[l4Off + 17] = (byte)(newCsum & 0xFF);
                        Interlocked.Increment(ref _mssClamped);
                    }
                    break;
                }
                opt += optLen;
            }
        }

        private void PublishStats()
        {
            if (_stopped) return;
            string hs = _lastHandshakeUtc == DateTime.MinValue ? "" : _lastHandshakeUtc.ToString("o");
            WgLog.SetStats(Volatile.Read(ref _txBytes), Volatile.Read(ref _rxBytes), _serverIp, hs);
            if (++_statsTick % 5 == 0)
            {
                WgLog.Write($"Stats: tx={Volatile.Read(ref _txPkts)} rx={Volatile.Read(ref _rxPkts)} v6tx={Volatile.Read(ref _txV6)} " +
                            $"dns={Volatile.Read(ref _dnsTx)}/{Volatile.Read(ref _dnsRx)} syn={Volatile.Read(ref _synTx)}/{Volatile.Read(ref _synAckRx)} " +
                            $"mssClamp={Volatile.Read(ref _mssClamped)}");
            }
        }

        public async Task<bool> RestartAsync(string serverIp, HostName physicalIp)
        {
            CloseSocket();
            _tunnel = null;
            _prevTunnel = null;
            while (OsRxQueue.TryDequeue(out _)) { }
            Volatile.Write(ref _osRxCount, 0);
            return await StartAsync(serverIp, physicalIp);
        }

        private void CloseSocket()
        {
            try { _rekeyTimer?.Dispose(); } catch { } _rekeyTimer = null;
            try { _keepaliveTimer?.Dispose(); } catch { } _keepaliveTimer = null;
            try { _drainTimer?.Dispose(); } catch { } _drainTimer = null;
            try { _statsTimer?.Dispose(); } catch { } _statsTimer = null;
            Volatile.Write(ref _txInFlight, 0);
            _out = null;
            try { if (_socket != null) _socket.MessageReceived -= OnDatagram; } catch { }
            try { _socket?.Dispose(); } catch { } _socket = null;
        }

        public void SignalStop()
        {
            _stopped = true;
            PublishStats();
            CloseSocket();
            _tunnel = null;
            _prevTunnel = null;
            while (OsRxQueue.TryDequeue(out _)) { }
            Volatile.Write(ref _osRxCount, 0);
        }
    }
}
