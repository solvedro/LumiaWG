using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Windows.ApplicationModel.Background;
using Windows.Networking.Vpn;

namespace LumiaWG.VpnTask
{
    public sealed class WgBackgroundTask : IBackgroundTask
    {
        private static readonly WgVpnPlugin _plugin = new WgVpnPlugin();
        private static readonly object _gate = new object();
        private static readonly List<BackgroundTaskDeferral> _held = new List<BackgroundTaskDeferral>();
        private static bool _wired;

        public void Run(IBackgroundTaskInstance taskInstance)
        {
            WgLog.Init();
            var deferral = taskInstance.GetDeferral();
            lock (_gate)
            {
                _held.Add(deferral);
                if (!_wired)
                {
                    _plugin.Disconnected += ReleaseAll;
                    TaskScheduler.UnobservedTaskException += (s, e) => { try { e.SetObserved(); } catch { } };
                    _wired = true;
                }
            }
            taskInstance.Canceled += (s, r) =>
            {
                WgLog.Write($"BG task canceled: {r}");
                ReleaseOne(deferral);
            };

            try
            {
                VpnChannel.ProcessEventAsync(_plugin, taskInstance.TriggerDetails);
            }
            catch (Exception ex)
            {
                WgLog.Write($"ProcessEventAsync error: {ex.Message}");
                ReleaseOne(deferral);
                return;
            }

            // Release non-session activations shortly after settling so W10M doesn't kill an idle task.
            Task.Run(async () =>
            {
                await Task.Delay(1500);
                if (Volatile.Read(ref WgVpnPlugin.ConnectInFlight) == 0 && (!_plugin.IsConnected || _plugin.SessionEnded))
                {
                    ReleaseOne(deferral);
                }
            });
        }

        private static void ReleaseOne(BackgroundTaskDeferral d)
        {
            bool found = false;
            lock (_gate) { found = _held.Remove(d); }
            if (found) try { d.Complete(); } catch { }
        }

        private static void ReleaseAll()
        {
            List<BackgroundTaskDeferral> copy;
            lock (_gate)
            {
                copy = new List<BackgroundTaskDeferral>(_held);
                _held.Clear();
            }
            foreach (var d in copy) try { d.Complete(); } catch { }
        }
    }
}
