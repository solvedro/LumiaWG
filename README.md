# LumiaWG

A native, English **WireGuard** VPN client for **Windows 10 Mobile** (ARM32, build `15063+` / `15254`), built with classic UWP XAML and a pure-C# userspace WireGuard engine implementing `Windows.Networking.Vpn.IVpnPlugIn`.

## Features

- **Standard WireGuard protocol** (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`):
  - Pure C# `Curve25519` (X25519, curve25519-donna), `BLAKE2s` / `HMAC-BLAKE2s`, and `ChaCha20-Poly1305` AEAD — no native C/Rust runtime dependencies.
  - Supports `PresharedKey`, `PersistentKeepalive` (defaults to `25s`), `MTU`, `DNS`, automatic rekeying (120s), and dead-session rebuild (150s).
  - Optional AmneziaWG framing parameters (`Jc`, `Jmin`, `Jmax`, `S1`–`S4`, `H1`–`H4`, `I1`–`I5`) are also parsed.
- **Split-tunnel & full-tunnel `AllowedIPs`:**
  - Route **only** your home LAN (e.g., `AllowedIPs = 192.168.1.0/24`) while keeping regular internet traffic direct.
  - Or route everything through the tunnel with `AllowedIPs = 0.0.0.0/0`.
  - Automatically excludes the WireGuard endpoint IPv4 `/32` to prevent routing loops.
- **3 ways to import tunnels:**
  - Import a `.conf` / `.txt` file.
  - Paste/edit configs directly in the app.
  - Scan a WireGuard QR code using the camera or pick a QR image from Photos (`ZXing.Net`).
- **Diagnostics:** Live handshake timestamp, TX/RX byte counters, and an in-app **Tunnel Log** (`Refresh` / `Copy` / `Clear`).

## First-Time Setup on Windows 10 Mobile

1. Enable **Developer Mode** on the phone (*Settings → Update & Security → For developers*).
2. Sideload the signed ARM32 `.appx` using the Windows 10 SDK `10.0.15063.0` deployment tool (`WinAppDeployCmd.exe`) or Device Portal.
3. Open **LumiaWG**.
4. If the yellow **"System VPN profile required"** banner appears:
   - Tap **Auto Create**.
   - If the OS refuses programmatic profile creation, tap **VPN Settings → Add a VPN connection**:
     - **VPN provider:** `LumiaWG`
     - **Connection name:** `LumiaWG`
     - **Server name or address:** `wireguard.local` *(placeholder; the real endpoint comes from your `.conf`)*
     - Tap **Save**.
5. Import your WireGuard `.conf`, select the tunnel card, and tap **CONNECT**.

## Building from Source

### Prerequisites

- Visual Studio 2022 (or Build Tools 2022) with the **Universal Windows Platform** workload and **ARM32** tools.
- **Windows 10 SDK `10.0.15063.0`**.
- NuGet access for `Microsoft.NETCore.UniversalWindowsPlatform` (`6.0.8`) and `ZXing.Net` (`0.16.11`).

### Build & Sign (ARM32 Release)

```powershell
$msbuild = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe"
& $msbuild LumiaWG.sln /t:Restore /p:Configuration=Release /p:Platform=ARM
& $msbuild LumiaWG.sln /t:Build /p:Configuration=Release /p:Platform=ARM `
  /p:UapAppxPackageBuildMode=SideloadOnly `
  /p:AppxPackageDir=".\AppPackages\" `
  /p:AppxPackageSigningEnabled=false
```

Create a local self-signed dev certificate (do **not** commit `.pfx` files) and sign the generated `.appx`:

```powershell
$cert = New-SelfSignedCertificate -Type Custom -Subject "CN=LumiaWG" -KeyUsage DigitalSignature `
  -CertStoreLocation "Cert:\CurrentUser\My" `
  -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3", "2.5.29.19={text}")
$pwd = ConvertTo-SecureString -String "change-me" -Force -AsPlainText
Export-PfxCertificate -Cert $cert -FilePath "LumiaWG\LumiaWG_Dev.pfx" -Password $pwd

$signtool = "C:\Program Files (x86)\Windows Kits\10\bin\10.0.15063.0\x86\signtool.exe"
& $signtool sign /fd SHA256 /a /f "LumiaWG\LumiaWG_Dev.pfx" /p "change-me" ".\AppPackages\LumiaWG_1.0.0.0_ARM_Test\LumiaWG_1.0.0.0_ARM.appx"
```

Deploy to a connected Lumia over USB using the SDK `15063` x86 tool:

```powershell
$deploy = "C:\Program Files (x86)\Windows Kits\10\bin\10.0.15063.0\x86\WinAppDeployCmd.exe"
& $deploy install -file ".\AppPackages\LumiaWG_1.0.0.0_ARM_Test\LumiaWG_1.0.0.0_ARM.appx" -ip 127.0.0.1
```

## Project Structure

- `LumiaWG/` — UWP XAML frontend, profile store (`profiles.json`), VPN profile manager, and QR code scanner.
- `LumiaWG.VpnTask/` — WinRT `IBackgroundTask` + `IVpnPlugIn` implementation, WireGuard parser, crypto primitives, handshake/rekey state machine, and UDP tunnel engine.

## Credits & License

- **License:** GNU General Public License v3.0 — see [LICENSE](LICENSE).
- The pure-C# WireGuard crypto/tunnel engine (`Curve25519`, `BLAKE2s`, `ChaCha20-Poly1305`, `Noise_IKpsk2` framing) and the Windows 10 Mobile loopback-trigger `IVpnPlugIn` pattern are adapted from **[Computershik73/MetroBox](https://github.com/Computershik73/MetroBox)** (GPLv3).
- QR code decoding uses **[ZXing.Net](https://github.com/micjahn/ZXing.Net)**.
- WireGuard is a registered trademark of Jason A. Donenfeld.
