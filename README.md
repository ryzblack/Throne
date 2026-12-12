<div align="center">

<img src="res/public/Throne.png" width="128" alt="Throne logo">

# Throne (ryzblack fork)

**Cross-platform Qt desktop proxy client, powered by [sing-box](https://github.com/SagerNet/sing-box) & [Xray-core](https://github.com/XTLS/Xray-core)**

[![Repository](https://img.shields.io/badge/Fork-ryzblack%2FThrone-2F80ED?style=flat-square&logo=github)](https://github.com/ryzblack/Throne)
[![Upstream](https://img.shields.io/badge/Upstream-throneproj%2FThrone-6E7781?style=flat-square&logo=github)](https://github.com/throneproj/Throne)
[![License](https://img.shields.io/github/license/ryzblack/Throne?style=flat-square&color=6E7781)](LICENSE)

</div>

Throne manages proxy profiles and subscriptions, routes traffic with rule-based routing profiles, and works either as a system proxy or in Tun mode. It also runs headless, as a service or in a container, controlled with [thronectl](https://github.com/throneproj/Throne-api): see [Headless Throne](https://throneproj.github.io/headless/).

This fork extends upstream [throneproj/Throne](https://github.com/throneproj/Throne) with two independent privacy and routing controls while preserving full backward compatibility with upstream profiles, subscriptions, settings, and UI:

## Fork Features

### 1. Strict Persistent Kill Switch
- **System-level leak protection** for IPv4, IPv6, DNS, and UDP using native OS firewall backends:
  - **Linux**: persistent `nftables` table `inet throne-killswitch` (verified with live `tcpdump` leak tests on Linux)
  - **Windows**: persistent non-dynamic WFP provider/sublayer
  - **macOS**: persistent `pf` anchor `com.apple/000.throne-killswitch`
- **Strict fail-closed lifecycle**: once enabled (off by default, with an explicit confirmation dialog before arming), blocking persists across disconnect, reconnect, profile switch, network change, sleep/wake, GUI exit, and GUI/core crash until explicitly disarmed.
- **No silent bypasses & Bypass LAN support**: external `direct` routing rules and direct DNS never bypass an active Kill Switch; local network access (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `fc00::/7`, `fe80::/10`, plus `localhost`) is controlled cleanly via **Tun Settings -> Private Range Bypass** (`disable_private_range_bypass`) independently of provider routing, while LAN DNS (ports `53`/`853`) and external traffic remain strictly blocked under Kill Switch. 6 confirmed OS lifecycle states (`Disabled`, `Arming`, `Blocked`, `Protected`, `Disarming`, `Error`) are reconciled on startup via `ThroneCore --guard-status`.
- **Emergency recovery & clean uninstall**: disarm rules anytime with `ThroneCore --guard-disarm` (or `./script/install_fork.sh disarm`); uninstallers disarm Throne's firewall rules before removing binaries without touching foreign firewall rules.

### 2. Disable Provider Routing (`Use provider routing`)
- Global toggle under **Routing Settings -> Provider Routing** (enabled by default to match upstream behavior).
- When disabled, Throne ignores provider routing rules from:
  - provider full `sing-box` JSON configs (`CustomFullConfig`),
  - provider full `Xray` JSON configs (`CustomXrayFullConfig`),
  - subscription-shipped routing profiles (`source_gid >= 0`),
  and applies Throne's local routing instead.
- **Non-destructive & fail-closed**: original provider JSON documents and subscriptions are never mutated (re-enabling restores provider routing without re-downloading), VLESS and other connection parameters remain intact, and malformed or ambiguous configs fail explicitly instead of falling back to direct egress.

### 3. Bundled Inter UI Font & Twemoji Flag Style
- **Inter UI typography**: bundles Inter 4.1 (`Regular`, `Medium`, `SemiBold`, `Bold`, `Italic`) as the default application UI font (with full Latin and Cyrillic coverage) while keeping the Settings font override intact.
- **Twemoji flag & emoji style**: loads `TwemojiCOLR` as the primary application emoji font across Linux, Windows, and macOS so all country flags render consistently in Twemoji style (with Noto Color Emoji fallback on Linux/Windows).

For full technical architecture, threat model, testing matrix, limitations, and rollback instructions, see [docs/FORK_FEATURES.md](docs/FORK_FEATURES.md).

<p align="center">
  <img width="1002" height="788" alt="image" src="https://github.com/user-attachments/assets/60205ed1-94d4-421d-a4f7-c1abe4b03d91" />
</p>

## Installation & Updates (Linux)

Use [script/install_fork.sh](script/install_fork.sh) to install dependencies, build/install, update, inspect, disarm, or uninstall this fork. It automatically detects **Debian/Ubuntu/Kali** (`apt-get`), **Arch Linux/derivatives** (`pacman`), and **Void Linux** (`xbps-install`) to install required build/runtime dependencies automatically, installs to `/opt/Throne`, links `/usr/local/bin/throne`, creates `/usr/share/applications/Throne.desktop`, preserves `~/.config/Throne` on updates, and requests elevation via Polkit (`pkexec`) or `sudo` only when needed.

### Quick install / update from GitHub

```bash
# Install (uses GitHub Release if published, otherwise installs missing deps and builds from source on branch dev)
curl -fsSL https://raw.githubusercontent.com/ryzblack/Throne/dev/script/install_fork.sh | bash -s -- install --enable-ks

# Update an existing installation (preserves ~/.config/Throne and setuid-root state)
curl -fsSL https://raw.githubusercontent.com/ryzblack/Throne/dev/script/install_fork.sh | bash -s -- update
```

### From a local clone or prebuilt directory

```bash
git clone -b dev https://github.com/ryzblack/Throne.git
cd Throne

# Install build/runtime dependencies only (auto-detects Debian, Arch, or Void Linux)
./script/install_fork.sh deps

# Build from source (auto-installs missing deps) and install with strict Kill Switch / TUN support (setuid-root ThroneCore)
./script/install_fork.sh install --mode source --enable-ks

# Or install already-built Throne and ThroneCore binaries directly
./script/install_fork.sh install --from-build /path/to/build-dir --enable-ks

# Pull latest changes on dev, rebuild, and update atomically
./script/install_fork.sh update --mode source
```

### Status, emergency Kill Switch disarm, and uninstall

```bash
# Check installed version, ThroneCore privileges, and live OS firewall status
./script/install_fork.sh status

# Emergency network recovery if Kill Switch rules remain active
./script/install_fork.sh disarm

# Safely disarm Kill Switch rules and remove /opt/Throne (keeps ~/.config/Throne)
./script/install_fork.sh uninstall
```

> **Tip**:
> - Pass `--work-dir /path/on/large-disk` when building from source if `/` or `/tmp` has limited free space.
> - Pass `--no-deps` to skip automatic system package installation, `--distro debian|arch|void` to override detection, or `--no-setuid` to install without setuid-root on `ThroneCore`.
> - Standard Linux source builds omit `with_naive_outbound` (which requires Chromium's Clang/LLD `cronet-go` toolchain and fails with GNU `ld`); pass `--with-naive` only if that toolchain is configured.
> - Run `./script/install_fork.sh --help` for all options.

### Supported auto-installed dependencies (Linux)

- **Debian / Ubuntu / Kali** (`apt-get`): `git`, `curl`, `unzip`, `cmake`, `ninja-build`, `build-essential`, `pkg-config`, `qt6-base-dev`, `qt6-tools-dev`, `qt6-tools-dev-tools`, `qt6-l10n-tools`, `libx11-dev`, `libxcb1-dev`, `libgl-dev`, `golang-go`, `protobuf-compiler`, `nftables`
- **Arch Linux / derivatives** (`pacman`): `git`, `curl`, `unzip`, `cmake`, `ninja`, `base-devel`, `pkgconf`, `qt6-base`, `qt6-tools`, `libx11`, `libxcb`, `go`, `protobuf`, `nftables`
- **Void Linux** (`xbps-install`): `git`, `curl`, `unzip`, `cmake`, `ninja`, `base-devel`, `pkg-config`, `qt6-base-devel`, `qt6-tools-devel`, `qt6-tools`, `libX11-devel`, `libxcb-devel`, `MesaLib-devel`, `go`, `protobuf`, `nftables`
- Go protobuf plugins (`protoc-gen-go`, `protoc-gen-go-grpc`) are auto-installed into `<work-dir>/gopath/bin` when absent.

### macOS & Windows

Build instructions and platform notes for Windows (WFP) and macOS (`pf`) are documented in [docs/FORK_FEATURES.md](docs/FORK_FEATURES.md). Upstream release binaries and macOS quarantine notes remain available at [throneproj/Throne](https://github.com/throneproj/Throne/releases).

## Supported protocols

- SOCKS
- HTTP(S)
- Shadowsocks
- Trojan
- VMess
- VLESS
- TUIC
- Hysteria
- Hysteria2
- AnyTLS
- Mieru
- Snell
- NaïveProxy
- TrustTunnel
- ShadowTLS
- WireGuard
- AmneziaWG
- MASQUE
- SSH
- DNSTT / VayDNS
- MasterDNS
- Xray VLESS (XHTTP/XDRIVE)
- OpenVPN/OpenConnect
- Custom Outbound (Both sing-box and Xray)
- Custom Config (Both sing-box and Xray)
- Chaining outbounds
- Extra Core

## Subscription Formats

Various formats are supported, including share links, various JSON representation of sing-box configs, and v2rayN link format as well as limited support for Shadowsocks and Clash formats.

Deep links are also supported, read the [documentation](https://throneproj.github.io/advanced/deeplinks/) for more information.

## Supporting Upstream Throne

If Throne is useful to you, you can support upstream development through [GitHub Sponsors](https://github.com/sponsors/Mahdi-zarei) or with a crypto donation to one of these addresses:

| Coin | Network | Address |
|:--|:--|:--|
| **USDT** · **TRX** | TRON (TRC20) | `THR2gbWMaTZh8ACk3VYAAyNRVffvdTRikj` |
| **USDT** · **USDC** | BNB Smart Chain (BEP20) · Ethereum (ERC20) | `0x7c2dF1867f5AaEE807a835fB3c55E4de4507888A` |
| **XMR** | Monero | `4AYwwN8qMQCSUb3XfwzfrLNPMHfDme6U7CmNtQY4idCF8GtHHLG68VA3iZK867ypuKFr8J7CjXiJ96eFUA2T6aLVRUbgY3A` |

## Credits

- Upstream [throneproj/Throne](https://github.com/throneproj/Throne) (GPL-3.0)
- [SagerNet/sing-box](https://github.com/SagerNet/sing-box)
- [XTLS/Xray-core](https://github.com/xtls/xray-core)
- [Qv2ray](https://github.com/Qv2ray/Qv2ray)
- [Qt](https://www.qt.io/)
- [simple-protobuf](https://github.com/tonda-kriz/simple-protobuf)
- [fkYAML](https://github.com/fktn-k/fkYAML)
- [quirc](https://github.com/dlbeer/quirc)
- [srombauts/sqlitecpp](https://github.com/srombauts/sqlitecpp)
- [Inter](https://rsms.me/inter/) (SIL Open Font License 1.1)
- [Twemoji](https://github.com/twitter/twemoji) / `TwemojiCOLR` (CC-BY 4.0)
- Service logos: [Simple Icons](https://github.com/simple-icons/simple-icons), [theSVG](https://github.com/glincker/thesvg) and [selfh.st/icons](https://github.com/selfhst/icons) (CC BY 4.0)
