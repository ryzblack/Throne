# Throne Fork — Strict Kill Switch & Provider Routing Control

## Overview

This fork extends upstream Throne (`dev` @ `8ef707e1`) with two independent, opt-in/opt-out network security controls while preserving upstream profile formats (VLESS, Xray, sing-box, Clash, WireGuard, OpenVPN, OpenConnect), subscriptions, local routing profiles, UI design, and GPL-3.0 licensing.

1. **Strict Persistent Kill Switch (`kill_switch`, default `false`)**
2. **Provider Routing Control (`use_provider_routing`, default `true`)**

---

## 1. Strict Persistent Kill Switch

### Architecture

- **OS Firewall Layer (`core/internal/guard/*`, `core/main.go`)**:
  - **Linux (`nftables`)**: Installs a deterministic `inet throne-killswitch` table (covering both IPv4 and IPv6) with `postrouting` and `forward` chains (`policy drop`), replaced atomically inside one netlink batch (`AddTable` + `DelTable` + `AddTable`) so profile switches and reconnects have no unguarded window.
  - **Windows (`WFP`)**: Installs filters under fixed Throne-owned provider (`7468726f-6e65-4b53-9001-5468726f6e65`) and sublayer (`7468726f-6e65-4b53-9002-5468726f6e65`) GUIDs in a non-dynamic session, replaced atomically in a single WFP transaction.
  - **macOS (`pf`)**: Installs rules under deterministic anchor `com.apple/000.throne-killswitch` (`pfctl -o none -a com.apple/000.throne-killswitch -f -`) and tracks Throne's pf enable token in `/var/run/throne-killswitch.token`.
- **Minimal Documented Exceptions**:
  - Loopback interface (`lo` / `lo0` / WFP loopback flag).
  - Active VPN TUN interface (`throne-tun` / matched `utun`).
  - `ThroneCore` process identity (`GID 0x7448524F` + conntrack label bit 127 on Linux/macOS; `ALE_APP_ID` on Windows) strictly for tunnel establishment.
  - Minimal link-layer address acquisition (DHCPv4 68->67, DHCPv6 546->547, ICMPv6 NDP/MLD types 130–137 & 143, IGMPv4) so network switches and sleep/wake recover link connectivity without leaking user traffic.
  - Optional reply packets for Throne Remote API TCP port when explicitly enabled.
  - **Bypass LAN (`Tun Settings -> Private Range Bypass`, `disable_private_range_bypass`)**:
    - When disabled (`disable_private_range_bypass == true`), LAN is completely blocked (`allow_lan: false`) and only loopback remains local.
    - When enabled (`disable_private_range_bypass == false`), private LAN ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `fc00::/7`, `fe80::/10`) are allowed directly across TUN Mode, System Proxy/Mixed mode, and Kill Switch (independent of `use_provider_routing`), while **LAN DNS (TCP/UDP ports `53` and `853`) and all external internet traffic remain strictly blocked** by both the OS firewall and in-core DNS/route guards. Any non-private/public CIDR in `vpn_private_ranges` is ignored under Kill Switch.
  - **User and provider external `direct` rules do NOT bypass Kill Switch**: when `kill_switch` is enabled, config generation overrides non-LAN user/provider `direct` route rules, `final: direct`, `direct` DNS rules, `l3-direct` bridge, and non-LAN TUN route exclusions so external traffic and DNS go through the VPN tunnel (`proxy` / `dns-remote`).
- **Persistence & Lifecycle (`include/sys/KillSwitch.hpp`, `src/sys/KillSwitch.cpp`)**:
  - Confirmed 6-state lifecycle: `Disabled`, `Arming`, `Blocked`, `Protected`, `Disarming`, `Error`.
  - Monotonic generation tokens prevent stale asynchronous guard events from overriding active protection.
  - On Disconnect, core crash, profile error, GUI exit, or GUI crash: persistent OS rules remain active (`Blocked`).
  - On startup with `kill_switch == false`: `ThroneCore --guard-status` reconciles actual OS firewall state; orphaned persistent rules are surfaced honestly as `Blocked` instead of `Disabled`.
  - On firewall tampering while connected: the active profile is stopped immediately so the UI never shows `Protected`.
  - Explicit disable sends `DISARM` (or executes `ThroneCore --guard-disarm`) and only transitions to `Disabled` once the OS confirms removal of Throne's own rules.
- **UI (`Basic Settings -> Security -> Protection`)**:
  - Confirmation dialog before enabling explains strict mode consequences, TUN requirement, and emergency recovery command.
  - Live confirmed OS firewall status and selectable emergency recovery command.

### Limitations

- **Pre-boot / boot-time Kill Switch** (blocking traffic before user login / before Throne has armed in the current OS boot) is **not implemented** and is not claimed.
- **System Proxy alone** does not provide a system-wide tunnel; TUN mode is required for `Protected` status.
- Requires root (`setuid`-root `ThroneCore` on Linux / root on macOS) or Administrator elevation (Windows).

### Emergency Network Recovery

If Throne cannot be reopened while strict Kill Switch rules are active, run the platform command below to remove **only** Throne's firewall rules (never resetting your system firewall policy):

- **Linux**:
  ```bash
  sudo /opt/Throne/ThroneCore --guard-disarm
  # Or directly via nftables:
  sudo nft delete table inet throne-killswitch
  ```
- **Windows (Administrator PowerShell / CMD)**:
  ```cmd
  ThroneCore.exe --guard-disarm
  ```
- **macOS**:
  ```bash
  sudo ThroneCore --guard-disarm
  # Or directly via pfctl:
  sudo pfctl -a com.apple/000.throne-killswitch -F all
  ```

### Uninstallation Cleanup

Uninstaller hooks in `script/install_linux.py`, `script/pack_debian.sh` (`prerm`), `script/pack_rpm.sh` (`%preun`), and `script/windows_installer.iss` (`[UninstallRun]`) automatically invoke `ThroneCore --guard-disarm` before removing binaries so only Throne's own firewall resources are cleaned up.

---

## 2. Disable Provider Routing (`use_provider_routing`)

### Architecture

- **Setting**: `use_provider_routing` (default `true`, `Scope::Portable`, effects `RestartRouting | RestartProfile`), persisted in SQLite `settings`, exposed in `Routing Settings -> Routing -> Provider Routing` and Remote API.
- **Non-Destructive Separation (`include/configs/ProviderRouting.h`, `src/configs/ProviderRouting.cpp`)**:
  - Original imported JSON (`Custom::config`) and subscription-shipped `RouteProfile` rows are **never modified**.
  - Subscriptions continue updating normally; re-enabling `use_provider_routing` immediately restores the latest provider policy without re-downloading.
- **Handled Provider Routing Sources**:
  1. **Subscription-shipped routing profiles (`RouteProfile::source_gid >= 0`, `RouteRule::remote == true`)**: `Configs::RouteIdFor(gid)` bypasses subscription-owned group routes in favor of Throne's local `current_route_id`; if a subscription-owned route profile is directly active, `EffectiveRouteProfile()` strips `remote` rules while preserving local user rules and ensuring a safe `proxyID` default.
  2. **Provider sing-box full JSON (`Custom::CustomFullConfig`)**: `ExtractSingBoxProxyGraph()` validates and extracts the proxy outbound/endpoint graph (preserving TLS/REALITY/transports/detours and filtering infra members out of `selector`/`urltest`), rewrites tags safely to avoid collisions, replaces provider `domain_resolver`, and feeds the proxy graph into Throne's standard local build pipeline (`inbounds`, `dns`, `route`, TUN, Kill Switch).
  3. **Provider Xray full JSON (`Custom::CustomXrayFullConfig`)**: `FilterXrayFullConfig()` strips provider `routing.rules`, `dns`, `fakedns`, and unused `freedom`/`blackhole` outbounds while preserving proxy connection parameters, `dialerProxy` chains (including TLS fragment hops), and verified proxy-only balancers; routes Throne's bridge inbound deterministically to the VPN proxy outbound.
- **Fail-Safe Validation**:
  - Malformed JSON, missing outbounds, broken `detour`/`dialerProxy`/`route.final` references, direct-only configs, and ambiguous multi-proxy configs without a deterministic default fail with an explicit error instead of silently falling back to direct egress or applying provider rules.

---

## 3. Build & Testing

### C++ Client
```bash
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
cmake -DROOT=. -P cmake/EngineBoundary.cmake
```

### Unit Tests (C++ Qt6::Test)
See `tests/test_provider_routing_and_ks.cpp` (covers T01, T05, T07–T11).

### Go Core (`ThroneCore`, requires Go 1.27)
```bash
cd core
go test ./internal/guard/...
# Full core build: see script/build_go.sh
```

### Rollback

All fork changes are localized to:
- `include/configs/ProviderRouting.h`, `src/configs/ProviderRouting.cpp`
- `src/configs/generate*.cpp`, `src/configs/sub/RouteUpdater.cpp`, `src/global/RunningProfiles.cpp`
- `include/database/SettingsValues.h`, `src/database/SettingsSchema.cpp`, `src/engine/services/SettingsRegistry.cpp`
- `include/sys/KillSwitch.hpp`, `src/sys/KillSwitch.cpp`
- `src/engine/EngineHost.cpp`, `src/engine/connection/*`, `src/api/remote/Router.cpp`
- `include/ui/setting/dialog_basic_settings.*`, `src/ui/setting/dialog_basic_settings.cpp`
- `include/ui/setting/dialog_manage_routes.*`, `src/ui/setting/dialog_manage_routes.cpp`
- `src/ui/mainWindow/mainwindow_{policy,system,view}.cpp`
- `core/main.go`, `core/internal/elevation/*`, `core/internal/guard/*`
- `script/{install_linux.py,pack_debian.sh,pack_rpm.sh,windows_installer.iss}`, `res/translations/ru_RU.ts`

To roll back cleanly to upstream behavior, disable Kill Switch (`ThroneCore --guard-disarm`) and revert the fork commits via `git revert` or `git checkout <upstream-commit>`.
