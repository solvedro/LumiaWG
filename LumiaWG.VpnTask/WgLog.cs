using System;
using System.IO;
using System.Text;
using Windows.Storage;

namespace LumiaWG.VpnTask
{
    internal static class WgLog
    {
        private static readonly object _lock = new object();
        private const int MaxBytes = 64 * 1024;
        private static string _logPath;

        public static void Init()
        {
            if (_logPath != null) return;
            try
            {
                _logPath = Path.Combine(ApplicationData.Current.LocalFolder.Path, "lumiawg.log");
            }
            catch { }
        }

        public static void Write(string msg)
        {
            try
            {
                Init();
                if (_logPath == null) return;
                string line = $"[{DateTime.Now:HH:mm:ss}] {msg}\r\n";
                lock (_lock)
                {
                    var fi = new FileInfo(_logPath);
                    if (fi.Exists && fi.Length > MaxBytes)
                    {
                        string existing = File.ReadAllText(_logPath, Encoding.UTF8);
                        int cut = existing.Length / 2;
                        int nl = existing.IndexOf('\n', cut);
                        if (nl > 0) existing = existing.Substring(nl + 1);
                        File.WriteAllText(_logPath, existing + line, Encoding.UTF8);
                    }
                    else
                    {
                        File.AppendAllText(_logPath, line, Encoding.UTF8);
                    }
                }
            }
            catch { }
        }

        public static void SetState(string state, string error = "")
        {
            try
            {
                var v = ApplicationData.Current.LocalSettings.Values;
                v["wg_State"] = state ?? "Disconnected";
                v["wg_Error"] = error ?? "";
                v["wg_StateTs"] = DateTime.UtcNow.Ticks;
            }
            catch { }
        }

        public static void SetStats(long txBytes, long rxBytes, string serverIp, string handshakeUtcIso)
        {
            try
            {
                var v = ApplicationData.Current.LocalSettings.Values;
                v["wg_TxBytes"] = txBytes;
                v["wg_RxBytes"] = rxBytes;
                if (serverIp != null) v["wg_ServerIp"] = serverIp;
                if (handshakeUtcIso != null) v["wg_HandshakeUtc"] = handshakeUtcIso;
            }
            catch { }
        }

        public static void RequestAbort()
        {
            try { ApplicationData.Current.LocalSettings.Values["wg_Abort"] = true; } catch { }
        }

        public static void ClearAbort()
        {
            try { ApplicationData.Current.LocalSettings.Values["wg_Abort"] = false; } catch { }
        }

        public static bool IsAbortRequested()
        {
            try
            {
                var o = ApplicationData.Current.LocalSettings.Values["wg_Abort"];
                return o is bool b && b;
            }
            catch { return false; }
        }
    }
}
