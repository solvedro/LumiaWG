using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Windows.ApplicationModel;
using Windows.Networking.Vpn;
using Windows.Storage;

namespace LumiaWG
{
    public sealed class WgVpnService
    {
        public const string DefaultProfileName = "LumiaWG";

        public async Task<List<VpnPlugInProfile>> FindOwnProfilesAsync()
        {
            var result = new List<VpnPlugInProfile>();
            try
            {
                string fam = Package.Current.Id.FamilyName;
                var agent = new VpnManagementAgent();
                var profiles = await agent.GetProfilesAsync();
                foreach (var pr in profiles)
                {
                    if (pr is VpnPlugInProfile plug)
                    {
                        // W10M quirk: manually created profiles can have an empty PackageFamilyName.
                        if (string.IsNullOrEmpty(plug.VpnPluginPackageFamilyName) ||
                            string.Equals(plug.VpnPluginPackageFamilyName, fam, StringComparison.OrdinalIgnoreCase))
                        {
                            result.Add(plug);
                        }
                    }
                }
            }
            catch { }
            return result;
        }

        public async Task<string> TryCreateSystemProfileAsync()
        {
            try
            {
                var existing = await FindOwnProfilesAsync();
                if (existing.Count > 0) return null; // already exists

                var profile = new VpnPlugInProfile
                {
                    ProfileName = DefaultProfileName,
                    VpnPluginPackageFamilyName = Package.Current.Id.FamilyName,
                    AlwaysOn = false,
                    RememberCredentials = true,
                    RequireVpnClientAppUI = true
                };
                profile.ServerUris.Add(new Uri("https://wireguard.local"));

                var agent = new VpnManagementAgent();
                var status = await agent.AddProfileFromObjectAsync(profile);
                if (status == VpnManagementErrorStatus.Ok) return null;
                return $"OS returned '{status}'. Add it manually in Settings -> Network & wireless -> VPN (Provider: LumiaWG).";
            }
            catch (Exception ex)
            {
                return $"Could not create profile automatically ({ex.Message}). Add it in Settings -> Network & wireless -> VPN (Provider: LumiaWG).";
            }
        }

        public async Task ConnectAsync(WgProfile profile)
        {
            var settings = ApplicationData.Current.LocalSettings.Values;
            settings["wg_ActiveConfig"] = profile.ConfigText ?? "";
            settings["wg_ActiveName"] = profile.Name ?? "Tunnel";
            settings["wg_State"] = "Connecting";
            settings["wg_Error"] = "";
            settings["wg_Abort"] = false;
            settings["wg_TxBytes"] = 0L;
            settings["wg_RxBytes"] = 0L;
            settings["wg_HandshakeUtc"] = "";

            var own = await FindOwnProfilesAsync();
            if (own.Count == 0)
            {
                string createErr = await TryCreateSystemProfileAsync();
                if (createErr != null) throw new Exception(createErr);
                own = await FindOwnProfilesAsync();
                if (own.Count == 0)
                    throw new Exception("VPN profile 'LumiaWG' not found. Add it in Settings -> Network & wireless -> VPN.");
            }

            var target = own[0];
            var agent = new VpnManagementAgent();
            try { await agent.DisconnectProfileAsync(target); } catch { }
            await Task.Delay(500);

            var status = await agent.ConnectProfileAsync(target);
            if (status != VpnManagementErrorStatus.Ok)
            {
                settings["wg_State"] = "Error";
                settings["wg_Error"] = $"ConnectProfileAsync returned {status}";
                throw new Exception($"Windows VPN returned: {status}");
            }
        }

        public async Task DisconnectAsync()
        {
            ApplicationData.Current.LocalSettings.Values["wg_Abort"] = true;
            var own = await FindOwnProfilesAsync();
            var agent = new VpnManagementAgent();
            foreach (var p in own)
            {
                try { await agent.DisconnectProfileAsync(p); } catch { }
            }
            ApplicationData.Current.LocalSettings.Values["wg_State"] = "Disconnected";
        }
    }
}
