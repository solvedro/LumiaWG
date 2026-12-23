using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Threading.Tasks;
using Windows.ApplicationModel.DataTransfer;
using Windows.Devices.Enumeration;
using Windows.Graphics.Imaging;
using Windows.Media;
using Windows.Media.Capture;
using Windows.Media.Devices;
using Windows.Media.MediaProperties;
using Windows.Storage;
using Windows.Storage.Pickers;
using Windows.System;
using Windows.UI;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Xaml.Media;
using Windows.UI.Xaml.Navigation;
using ZXing;
using ZXing.Common;

namespace LumiaWG
{
    public sealed partial class MainPage : Page
    {
        private readonly WgVpnService _vpn = new WgVpnService();
        private List<WgProfile> _profiles = new List<WgProfile>();
        private WgProfile _active;
        private WgProfile _editing;
        private DispatcherTimer _pollTimer;

        private MediaCapture _capture;
        private DispatcherTimer _qrTimer;
        private bool _qrBusy;

        public MainPage()
        {
            InitializeComponent();
            _pollTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            _pollTimer.Tick += (s, e) => RefreshStatus();
        }

        protected override async void OnNavigatedTo(NavigationEventArgs e)
        {
            base.OnNavigatedTo(e);
            try
            {
                SplitDnsCheck.IsChecked = ApplicationData.Current.LocalSettings.Values["wg_SplitTunnelDns"] is bool b && b;
            }
            catch { }
            LoadProfiles();
            await CheckSysProfileAsync();
            RefreshStatus();
            LogText.Text = WgProfileStore.ReadLog();
            _pollTimer.Start();
        }

        protected override async void OnNavigatedFrom(NavigationEventArgs e)
        {
            _pollTimer.Stop();
            await StopCameraAsync();
            base.OnNavigatedFrom(e);
        }

        private void LoadProfiles()
        {
            _profiles = WgProfileStore.Load();
            string activeId = WgProfileStore.GetActiveId();
            _active = _profiles.FirstOrDefault(p => p.Id == activeId) ?? _profiles.FirstOrDefault();
            RenderProfiles();
            RenderActive();
        }

        private async Task CheckSysProfileAsync()
        {
            var own = await _vpn.FindOwnProfilesAsync();
            ProfileBanner.Visibility = own.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        }

        private void RenderActive()
        {
            if (_active == null)
            {
                ActiveNameText.Text = "No tunnel selected";
                ActiveEndpointText.Text = "Import a .conf file, paste config, or scan a QR code.";
                ActiveModeText.Text = "";
                TunnelIpText.Text = "";
                return;
            }
            _active.RefreshSummary();
            ActiveNameText.Text = _active.Name;
            ActiveEndpointText.Text = string.IsNullOrEmpty(_active.Endpoint) ? "Missing endpoint" : _active.Endpoint;
            ActiveModeText.Text = $"{_active.ModeLabel}  ·  AllowedIPs: {_active.AllowedIps}";
            string ipPart = string.IsNullOrEmpty(_active.Address) ? "—" : _active.Address;
            string dnsPart = string.IsNullOrEmpty(_active.Dns) ? "System" : _active.Dns;
            TunnelIpText.Text = $"Tunnel IP: {ipPart}  ·  DNS: {dnsPart}";
        }

        private void RenderProfiles()
        {
            TunnelsPanel.Children.Clear();
            if (_profiles.Count == 0)
            {
                TunnelsPanel.Children.Add(new TextBlock
                {
                    Text = "No saved tunnels yet.",
                    Foreground = new SolidColorBrush(Color.FromArgb(255, 107, 114, 128)),
                    FontSize = 12,
                    Margin = new Thickness(2, 4, 0, 4)
                });
                return;
            }

            foreach (var p in _profiles)
            {
                bool selected = _active != null && p.Id == _active.Id;
                var card = new Border
                {
                    Background = new SolidColorBrush(selected ? Color.FromArgb(255, 34, 22, 24) : Color.FromArgb(255, 20, 21, 27)),
                    BorderBrush = new SolidColorBrush(selected ? Color.FromArgb(255, 136, 23, 26) : Color.FromArgb(255, 38, 40, 51)),
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(8),
                    Padding = new Thickness(12, 10, 10, 10),
                    Margin = new Thickness(0, 0, 0, 8)
                };

                var row = new Grid();
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                var info = new StackPanel();
                info.Children.Add(new TextBlock
                {
                    Text = p.Name,
                    Foreground = new SolidColorBrush(Colors.White),
                    FontWeight = selected ? Windows.UI.Text.FontWeights.SemiBold : Windows.UI.Text.FontWeights.Normal,
                    FontSize = 15
                });
                info.Children.Add(new TextBlock
                {
                    Text = p.SummaryLine,
                    Foreground = new SolidColorBrush(Color.FromArgb(255, 156, 163, 175)),
                    FontSize = 11,
                    Margin = new Thickness(0, 2, 0, 0)
                });

                var profileRef = p;
                var tapBtn = new Button
                {
                    Content = info,
                    Background = new SolidColorBrush(Colors.Transparent),
                    BorderThickness = new Thickness(0),
                    HorizontalAlignment = HorizontalAlignment.Stretch,
                    HorizontalContentAlignment = HorizontalAlignment.Left,
                    Padding = new Thickness(0)
                };
                tapBtn.Click += (s, e) =>
                {
                    _active = profileRef;
                    WgProfileStore.SetActiveId(profileRef.Id);
                    RenderProfiles();
                    RenderActive();
                };
                Grid.SetColumn(tapBtn, 0);

                var editBtn = new Button
                {
                    Content = "Edit",
                    FontSize = 11,
                    Padding = new Thickness(8, 4, 8, 4),
                    Margin = new Thickness(6, 0, 0, 0),
                    Background = new SolidColorBrush(Color.FromArgb(255, 30, 32, 42)),
                    Foreground = new SolidColorBrush(Colors.White),
                    VerticalAlignment = VerticalAlignment.Center
                };
                editBtn.Click += (s, e) => OpenEditor(profileRef);
                Grid.SetColumn(editBtn, 1);

                var delBtn = new Button
                {
                    Content = "Del",
                    FontSize = 11,
                    Padding = new Thickness(8, 4, 8, 4),
                    Margin = new Thickness(4, 0, 0, 0),
                    Background = new SolidColorBrush(Color.FromArgb(255, 55, 24, 26)),
                    Foreground = new SolidColorBrush(Color.FromArgb(255, 252, 165, 165)),
                    VerticalAlignment = VerticalAlignment.Center
                };
                delBtn.Click += (s, e) =>
                {
                    _profiles.Remove(profileRef);
                    if (_active == profileRef)
                    {
                        _active = _profiles.FirstOrDefault();
                        WgProfileStore.SetActiveId(_active?.Id ?? "");
                    }
                    WgProfileStore.Save(_profiles);
                    RenderProfiles();
                    RenderActive();
                };
                Grid.SetColumn(delBtn, 2);

                row.Children.Add(tapBtn);
                row.Children.Add(editBtn);
                row.Children.Add(delBtn);
                card.Child = row;
                TunnelsPanel.Children.Add(card);
            }
        }

        private void RefreshStatus()
        {
            var v = ApplicationData.Current.LocalSettings.Values;
            string state = v["wg_State"] as string ?? "Disconnected";
            string err = v["wg_Error"] as string ?? "";
            long tx = v["wg_TxBytes"] is long txv ? txv : 0L;
            long rx = v["wg_RxBytes"] is long rxv ? rxv : 0L;
            string hsIso = v["wg_HandshakeUtc"] as string ?? "";

            StatusBadgeText.Text = state.ToUpperInvariant();
            if (state == "Connected")
            {
                StatusBadge.Background = new SolidColorBrush(Color.FromArgb(255, 16, 42, 28));
                StatusBadgeText.Foreground = new SolidColorBrush(Color.FromArgb(255, 74, 222, 128));
                ConnectButton.Content = "DISCONNECT";
                ConnectButton.Background = new SolidColorBrush(Color.FromArgb(255, 22, 101, 52));
            }
            else if (state == "Connecting")
            {
                StatusBadge.Background = new SolidColorBrush(Color.FromArgb(255, 48, 36, 12));
                StatusBadgeText.Foreground = new SolidColorBrush(Color.FromArgb(255, 251, 191, 36));
                ConnectButton.Content = "CANCEL";
                ConnectButton.Background = new SolidColorBrush(Color.FromArgb(255, 146, 64, 14));
            }
            else
            {
                StatusBadge.Background = new SolidColorBrush(Color.FromArgb(255, 43, 20, 22));
                StatusBadgeText.Foreground = new SolidColorBrush(Color.FromArgb(255, 248, 113, 113));
                ConnectButton.Content = "CONNECT";
                ConnectButton.Background = new SolidColorBrush(Color.FromArgb(255, 136, 23, 26));
            }

            if (!string.IsNullOrEmpty(err))
            {
                ErrorText.Text = err;
                ErrorText.Visibility = Visibility.Visible;
            }
            else
            {
                ErrorText.Visibility = Visibility.Collapsed;
            }

            TxText.Text = FormatBytes(tx);
            RxText.Text = FormatBytes(rx);
            DateTime hs;
            if (!string.IsNullOrEmpty(hsIso) && DateTime.TryParse(hsIso, out hs))
                HandshakeText.Text = hs.ToLocalTime().ToString("HH:mm:ss");
            else
                HandshakeText.Text = "—";
        }

        private static string FormatBytes(long b)
        {
            if (b < 1024) return b + " B";
            if (b < 1024 * 1024) return (b / 1024.0).ToString("F1") + " KB";
            if (b < 1024L * 1024 * 1024) return (b / 1048576.0).ToString("F2") + " MB";
            return (b / 1073741824.0).ToString("F2") + " GB";
        }

        private async void OnToggleConnect(object sender, RoutedEventArgs e)
        {
            var v = ApplicationData.Current.LocalSettings.Values;
            string state = v["wg_State"] as string ?? "Disconnected";
            if (state == "Connected" || state == "Connecting")
            {
                ConnectButton.IsEnabled = false;
                try { await _vpn.DisconnectAsync(); }
                finally { ConnectButton.IsEnabled = true; RefreshStatus(); LogText.Text = WgProfileStore.ReadLog(); }
                return;
            }

            if (_active == null)
            {
                ShowError("Please add or select a WireGuard tunnel first.");
                return;
            }
            string validErr = WgProfile.ValidateConfig(_active.ConfigText);
            if (validErr != null)
            {
                ShowError(validErr);
                return;
            }

            ConnectButton.IsEnabled = false;
            ErrorText.Visibility = Visibility.Collapsed;
            try
            {
                await _vpn.ConnectAsync(_active);
                await CheckSysProfileAsync();
            }
            catch (Exception ex)
            {
                ShowError(ex.Message);
            }
            finally
            {
                ConnectButton.IsEnabled = true;
                RefreshStatus();
                LogText.Text = WgProfileStore.ReadLog();
            }
        }

        private void ShowError(string msg)
        {
            ErrorText.Text = msg;
            ErrorText.Visibility = Visibility.Visible;
        }

        private void OnSplitDnsChanged(object sender, RoutedEventArgs e)
        {
            try
            {
                ApplicationData.Current.LocalSettings.Values["wg_SplitTunnelDns"] = SplitDnsCheck.IsChecked == true;
            }
            catch { }
        }

        private async void OnCreateSysProfile(object sender, RoutedEventArgs e)
        {
            string err = await _vpn.TryCreateSystemProfileAsync();
            await CheckSysProfileAsync();
            if (err != null) ShowError(err);
            else ErrorText.Visibility = Visibility.Collapsed;
        }

        private async void OnOpenVpnSettings(object sender, RoutedEventArgs e)
        {
            try { await Launcher.LaunchUriAsync(new Uri("ms-settings:network-vpn")); } catch { }
        }

        private async void OnImportFile(object sender, RoutedEventArgs e)
        {
            try
            {
                var picker = new FileOpenPicker { SuggestedStartLocation = PickerLocationId.Downloads };
                picker.FileTypeFilter.Add(".conf");
                picker.FileTypeFilter.Add(".txt");
                var file = await picker.PickSingleFileAsync();
                if (file == null) return;

                string text = await WgProfileStore.ReadTextFileAsync(file);
                string name = System.IO.Path.GetFileNameWithoutExtension(file.Name);
                string err = WgProfile.ValidateConfig(text);
                if (err != null)
                {
                    OpenEditor(null, name, text, err);
                    return;
                }
                AddOrSaveProfile(null, name, text);
            }
            catch (Exception ex)
            {
                ShowError("Import failed: " + ex.Message);
            }
        }

        private void OnShowPaste(object sender, RoutedEventArgs e)
        {
            OpenEditor(null, "", "", null);
        }

        private void OpenEditor(WgProfile existing, string name = null, string config = null, string error = null)
        {
            _editing = existing;
            EditorTitle.Text = existing == null ? "Add WireGuard Config" : "Edit Tunnel";
            EditorNameBox.Text = name ?? existing?.Name ?? "";
            EditorConfigBox.Text = config ?? existing?.ConfigText ?? "";
            if (!string.IsNullOrEmpty(error))
            {
                EditorErrorText.Text = error;
                EditorErrorText.Visibility = Visibility.Visible;
            }
            else EditorErrorText.Visibility = Visibility.Collapsed;
            EditorOverlay.Visibility = Visibility.Visible;
        }

        private void OnCloseEditor(object sender, RoutedEventArgs e)
        {
            EditorOverlay.Visibility = Visibility.Collapsed;
            _editing = null;
        }

        private void OnSaveEditor(object sender, RoutedEventArgs e)
        {
            string name = (EditorNameBox.Text ?? "").Trim();
            if (name.Length == 0) name = "Home VPN";
            string cfg = (EditorConfigBox.Text ?? "").Trim();
            string err = WgProfile.ValidateConfig(cfg);
            if (err != null)
            {
                EditorErrorText.Text = err;
                EditorErrorText.Visibility = Visibility.Visible;
                return;
            }
            AddOrSaveProfile(_editing, name, cfg);
            EditorOverlay.Visibility = Visibility.Collapsed;
            _editing = null;
        }

        private void AddOrSaveProfile(WgProfile target, string name, string configText)
        {
            if (target == null)
            {
                target = new WgProfile { Name = name, ConfigText = configText };
                target.RefreshSummary();
                _profiles.Add(target);
            }
            else
            {
                target.Name = name;
                target.ConfigText = configText;
                target.RefreshSummary();
            }
            _active = target;
            WgProfileStore.SetActiveId(target.Id);
            WgProfileStore.Save(_profiles);
            RenderProfiles();
            RenderActive();
        }

        // ===================== QR Scanner =====================

        private async void OnOpenQr(object sender, RoutedEventArgs e)
        {
            QrOverlay.Visibility = Visibility.Visible;
            QrStatusText.Text = "Starting rear camera...";
            try
            {
                var devices = await DeviceInformation.FindAllAsync(DeviceClass.VideoCapture);
                var backCam = devices.FirstOrDefault(d => d.EnclosureLocation != null &&
                                                          d.EnclosureLocation.Panel == Windows.Devices.Enumeration.Panel.Back)
                              ?? devices.FirstOrDefault();

                if (backCam == null)
                {
                    QrStatusText.Text = "No camera found. Use 'Pick QR Image'.";
                    return;
                }

                _capture = new MediaCapture();
                await _capture.InitializeAsync(new MediaCaptureInitializationSettings
                {
                    VideoDeviceId = backCam.Id,
                    StreamingCaptureMode = StreamingCaptureMode.Video,
                    PhotoCaptureSource = PhotoCaptureSource.Auto
                });

                // Pick a fast preview resolution (~800px) so QR decoding stays snappy on W10M.
                var previewProps = _capture.VideoDeviceController.GetAvailableMediaStreamProperties(MediaStreamType.VideoPreview)
                    .OfType<VideoEncodingProperties>()
                    .Where(p => p.Width >= 480 && p.Width <= 1280)
                    .OrderBy(p => Math.Abs((int)p.Width - 800))
                    .FirstOrDefault();
                if (previewProps != null)
                {
                    await _capture.VideoDeviceController.SetMediaStreamPropertiesAsync(MediaStreamType.VideoPreview, previewProps);
                }

                // Orient rear camera preview upright in portrait.
                try
                {
                    if (backCam.EnclosureLocation != null && backCam.EnclosureLocation.Panel == Windows.Devices.Enumeration.Panel.Back)
                        _capture.SetPreviewRotation(VideoRotation.Clockwise90Degrees);
                }
                catch { }

                QrPreview.Source = _capture;
                await _capture.StartPreviewAsync();

                // Enable continuous autofocus so close-up WireGuard QR codes stay sharp.
                try
                {
                    var focus = _capture.VideoDeviceController.FocusControl;
                    if (focus.Supported)
                    {
                        if (focus.SupportedFocusModes.Contains(FocusMode.Continuous))
                        {
                            focus.Configure(new FocusSettings { Mode = FocusMode.Continuous, AutoFocusRange = AutoFocusRange.Normal });
                            await focus.FocusAsync();
                        }
                        else if (focus.SupportedFocusModes.Contains(FocusMode.Auto))
                        {
                            focus.Configure(new FocusSettings { Mode = FocusMode.Auto, AutoFocusRange = AutoFocusRange.Normal });
                            await focus.FocusAsync();
                        }
                    }
                }
                catch { }

                QrStatusText.Text = "Point rear camera at a WireGuard QR code...";

                _qrTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(350) };
                _qrTimer.Tick += async (s, ev) => await TryDecodePreviewFrameAsync();
                _qrTimer.Start();
            }
            catch (Exception ex)
            {
                QrStatusText.Text = "Camera unavailable (" + ex.Message + "). Use 'Pick QR Image'.";
            }
        }

        private async void OnCloseQr(object sender, RoutedEventArgs e)
        {
            await StopCameraAsync();
            QrOverlay.Visibility = Visibility.Collapsed;
        }

        private async Task StopCameraAsync()
        {
            if (_qrTimer != null) { _qrTimer.Stop(); _qrTimer = null; }
            if (_capture != null)
            {
                try { await _capture.StopPreviewAsync(); } catch { }
                try { _capture.Dispose(); } catch { }
                _capture = null;
            }
            QrPreview.Source = null;
        }

        private async Task TryDecodePreviewFrameAsync()
        {
            if (_qrBusy || _capture == null) return;
            _qrBusy = true;
            try
            {
                var props = _capture.VideoDeviceController.GetMediaStreamProperties(MediaStreamType.VideoPreview) as VideoEncodingProperties;
                if (props == null) return;
                using (var frame = new VideoFrame(BitmapPixelFormat.Bgra8, (int)props.Width, (int)props.Height))
                {
                    await _capture.GetPreviewFrameAsync(frame);
                    var sb = frame.SoftwareBitmap;
                    if (sb == null) return;
                    string decoded = DecodeSoftwareBitmap(sb);
                    if (!string.IsNullOrEmpty(decoded))
                    {
                        await HandleQrResultAsync(decoded);
                    }
                }
            }
            catch { }
            finally { _qrBusy = false; }
        }

        private async void OnPickQrImage(object sender, RoutedEventArgs e)
        {
            try
            {
                var picker = new FileOpenPicker { SuggestedStartLocation = PickerLocationId.PicturesLibrary };
                picker.FileTypeFilter.Add(".png");
                picker.FileTypeFilter.Add(".jpg");
                picker.FileTypeFilter.Add(".jpeg");
                picker.FileTypeFilter.Add(".bmp");
                var file = await picker.PickSingleFileAsync();
                if (file == null) return;

                using (var stream = await file.OpenReadAsync())
                {
                    var decoder = await BitmapDecoder.CreateAsync(stream);
                    using (var sb = await decoder.GetSoftwareBitmapAsync(BitmapPixelFormat.Bgra8, BitmapAlphaMode.Premultiplied))
                    {
                        string decoded = DecodeSoftwareBitmap(sb);
                        if (string.IsNullOrEmpty(decoded))
                        {
                            QrStatusText.Text = "No QR code found in that image.";
                            return;
                        }
                        await HandleQrResultAsync(decoded);
                    }
                }
            }
            catch (Exception ex)
            {
                QrStatusText.Text = "Image decode error: " + ex.Message;
            }
        }

        private static string DecodeSoftwareBitmap(SoftwareBitmap sb)
        {
            byte[] pixels = new byte[4 * sb.PixelWidth * sb.PixelHeight];
            sb.CopyToBuffer(pixels.AsBuffer());
            var source = new RGBLuminanceSource(pixels, sb.PixelWidth, sb.PixelHeight, RGBLuminanceSource.BitmapFormat.BGRA32);
            var bitmap = new BinaryBitmap(new HybridBinarizer(source));
            var reader = new MultiFormatReader();
            var hints = new Dictionary<DecodeHintType, object>
            {
                { DecodeHintType.POSSIBLE_FORMATS, new List<BarcodeFormat> { BarcodeFormat.QR_CODE } },
                { DecodeHintType.TRY_HARDER, true }
            };
            var result = reader.decode(bitmap, hints);
            return result?.Text;
        }

        private async Task HandleQrResultAsync(string text)
        {
            await StopCameraAsync();
            QrOverlay.Visibility = Visibility.Collapsed;
            string err = WgProfile.ValidateConfig(text);
            if (err != null)
            {
                OpenEditor(null, "Scanned Tunnel", text, err);
                return;
            }
            OpenEditor(null, "Home VPN", text, null);
        }

        // ===================== Log =====================

        private void OnRefreshLog(object sender, RoutedEventArgs e)
        {
            LogText.Text = WgProfileStore.ReadLog();
        }

        private void OnCopyLog(object sender, RoutedEventArgs e)
        {
            var dp = new DataPackage();
            dp.SetText(WgProfileStore.ReadLog());
            Clipboard.SetContent(dp);
        }

        private void OnClearLog(object sender, RoutedEventArgs e)
        {
            WgProfileStore.ClearLog();
            LogText.Text = "(no log entries yet)";
        }
    }
}
