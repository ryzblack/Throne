#!/usr/bin/env bash
# Install, update, manage dependencies, inspect, disarm, and uninstall helper
# for the ryzblack/Throne fork on Linux (Debian, Arch, and Void Linux).
set -euo pipefail

REPO="${THRONE_REPO:-ryzblack/Throne}"
BRANCH="${THRONE_BRANCH:-dev}"
PREFIX="${THRONE_PREFIX:-/opt/Throne}"
BIN_DIR="${THRONE_BIN_DIR:-/usr/local/bin}"
DESKTOP_DIR="${THRONE_DESKTOP_DIR:-/usr/share/applications}"
WORK_DIR="${THRONE_WORK_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/throne-fork-build}"
OS_RELEASE_FILE="${THRONE_OS_RELEASE:-/etc/os-release}"
MODE="auto"
FROM_BUILD=""
RELEASE_TAG=""
PRERELEASE=0
ENABLE_KS=0
NO_SETUID=0
AUTO_DEPS=1
WITH_NAIVE=0
DISTRO_OVERRIDE=""
DRY_RUN=0
ELEVATION="auto"
PURGE_CONFIG=0
ASSUME_YES=0
STAGE_DIR=""

SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

cleanup_stage() {
    if [[ -n "${STAGE_DIR:-}" && -d "$STAGE_DIR" ]]; then
        rm -rf "$STAGE_DIR"
    fi
}
trap cleanup_stage EXIT

log() {
    printf '[throne-fork] %s\n' "$*"
}

warn() {
    printf '[throne-fork] WARNING: %s\n' "$*" >&2
}

die() {
    printf '[throne-fork] ERROR: %s\n' "$*" >&2
    exit 1
}

usage() {
    cat <<'EOF'
Usage: install_fork.sh <command> [options]

Commands:
  install     Install this Throne fork (release archive, source build, or prebuilt directory)
  update      Update an existing installation while preserving ~/.config/Throne and setuid state
  deps        Install build and runtime dependencies (Debian/Ubuntu/Kali, Arch, Void Linux)
  uninstall   Safely disarm persistent Kill Switch rules and remove installed files
  status      Show installed version, binary privileges, and OS Kill Switch firewall status
  disarm      Emergency Kill Switch recovery (runs ThroneCore --guard-disarm)
  help        Show this help message

Options:
  --mode <auto|release|source|local>  Install/update source (default: auto)
  --from-build <dir>                  Install prebuilt Throne and ThroneCore from <dir> (implies --mode local)
  --repo <owner/name>                 GitHub repository (default: ryzblack/Throne)
  --branch <branch>                   Git branch for source builds (default: dev)
  --tag <tag>                         Specific GitHub release tag (for release mode)
  --prerelease                        Include prereleases in release mode
  --prefix <dir>                      Installation directory (default: /opt/Throne)
  --bin-dir <dir>                     Symlink directory for throne CLI (default: /usr/local/bin)
  --desktop-dir <dir>                 Directory for Throne.desktop (default: /usr/share/applications)
  --work-dir <dir>                    Build/cache directory for source builds
  --distro <debian|arch|void>         Override Linux distribution detection for dependency installation
  --no-deps                           Skip automatic system dependency installation in source mode
  --with-naive                        Enable with_naive_outbound (requires Chromium Clang/LLD cronet toolchain)
  --dry-run                           Print dependency commands without executing them
  --enable-ks                         Set setuid-root (04755) on ThroneCore for strict Kill Switch and TUN mode
  --no-setuid                         Keep ThroneCore non-setuid (0755) even on update
  --elevation <auto|pkexec|sudo|none> Privilege escalation method (default: auto)
  --purge-config                      Also remove ~/.config/Throne during uninstall
  -y, --yes                           Skip confirmation prompts

Examples:
  ./script/install_fork.sh deps
  ./script/install_fork.sh install --enable-ks
  ./script/install_fork.sh install --mode source --enable-ks
  ./script/install_fork.sh install --from-build /path/to/build --enable-ks
  ./script/install_fork.sh update
  ./script/install_fork.sh status
  ./script/install_fork.sh disarm
  ./script/install_fork.sh uninstall
EOF
}

go_build_tags() {
    # Omit with_naive_outbound by default on Linux: cronet-go's prebuilt libcronet.a contains
    # Chromium LLVM ThinLTO bitcode that fails to link with standard GNU ld on Linux distros.
    local tags="with_clash_api,with_quic,with_wireguard,with_utls,with_dhcp,with_tailscale,with_openvpn,with_openconnect,badlinkname,tfogo_checklinkname0"
    if [[ "$WITH_NAIVE" -eq 1 ]]; then
        tags="${tags},with_naive_outbound"
    fi
    printf '%s\n' "$tags"
}

detect_arch() {
    local arch
    arch="$(uname -m)"
    case "$arch" in
        x86_64|amd64) echo "amd64" ;;
        aarch64|arm64) echo "arm64" ;;
        *) die "Unsupported Linux architecture: $arch" ;;
    esac
}

require_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "Required command not found: $1"
}

normalize_distro() {
    local raw="${1,,}"
    raw="${raw//\"/}"
    raw="${raw//\'/}"
    local token
    for token in $raw; do
        case "$token" in
            debian|ubuntu|kali|linuxmint|pop|raspbian|devuan|elementary|zorin|mx)
                echo "debian"
                return 0
                ;;
            arch|archlinux|manjaro|endeavouros|cachyos|garuda|artix|arcolinux|steamos)
                echo "arch"
                return 0
                ;;
            void|voidlinux)
                echo "void"
                return 0
                ;;
        esac
    done
    return 1
}

detect_distro() {
    if [[ -n "$DISTRO_OVERRIDE" ]]; then
        normalize_distro "$DISTRO_OVERRIDE" || die "Unsupported distribution '$DISTRO_OVERRIDE' (supported: debian, arch, void)."
        return 0
    fi

    if [[ -r "$OS_RELEASE_FILE" ]]; then
        local id_val="" id_like_val="" line
        while IFS= read -r line || [[ -n "$line" ]]; do
            case "$line" in
                ID=*) id_val="${line#ID=}" ;;
                ID_LIKE=*) id_like_val="${line#ID_LIKE=}" ;;
            esac
        done < "$OS_RELEASE_FILE"

        if [[ -n "$id_val" ]] && normalize_distro "$id_val"; then
            return 0
        fi
        if [[ -n "$id_like_val" ]] && normalize_distro "$id_like_val"; then
            return 0
        fi
    fi

    # Fallback to package manager detection when /etc/os-release is missing or unrecognized.
    if command -v apt-get >/dev/null 2>&1; then
        echo "debian"
        return 0
    elif command -v pacman >/dev/null 2>&1; then
        echo "arch"
        return 0
    elif command -v xbps-install >/dev/null 2>&1; then
        echo "void"
        return 0
    fi

    die "Could not detect a supported Linux distribution (supported: Debian/Ubuntu/Kali, Arch Linux, Void Linux)."
}

needs_root_for_path() {
    local target="$1"
    local check="$target"
    while [[ ! -e "$check" && "$check" != "/" ]]; do
        check="$(dirname "$check")"
    done
    [[ ! -w "$check" ]]
}

choose_elevator() {
    if [[ "$(id -u)" -eq 0 ]]; then
        echo ""
        return 0
    fi
    case "$ELEVATION" in
        none)
            echo ""
            ;;
        pkexec)
            require_cmd pkexec
            echo "pkexec"
            ;;
        sudo)
            require_cmd sudo
            echo "sudo"
            ;;
        auto)
            if [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]] && command -v pkexec >/dev/null 2>&1; then
                echo "pkexec"
            elif command -v sudo >/dev/null 2>&1; then
                echo "sudo"
            elif command -v pkexec >/dev/null 2>&1; then
                echo "pkexec"
            else
                die "Elevated privileges required, but neither pkexec nor sudo was found."
            fi
            ;;
        *)
            die "Invalid --elevation value: $ELEVATION"
            ;;
    esac
}

run_privileged() {
    local force_root="${1:-0}"
    shift
    if [[ "$(id -u)" -eq 0 ]]; then
        "$@"
        return
    fi
    if [[ "$force_root" -eq 0 ]] \
        && ! needs_root_for_path "$PREFIX" \
        && ! needs_root_for_path "$BIN_DIR" \
        && ! needs_root_for_path "$DESKTOP_DIR"; then
        "$@"
        return
    fi
    local elev
    elev="$(choose_elevator)"
    if [[ -z "$elev" ]]; then
        "$@"
    else
        log "Requesting privileges via $elev..."
        "$elev" "$@"
    fi
}

install_system_deps() {
    local family
    family="$(detect_distro)"

    local cmd=()
    local pkgs=()
    case "$family" in
        debian)
            pkgs=(
                git curl unzip cmake ninja-build build-essential pkg-config
                qt6-base-dev qt6-tools-dev qt6-tools-dev-tools qt6-l10n-tools
                libx11-dev libxcb1-dev libgl-dev
                golang-go protobuf-compiler nftables
            )
            cmd=(
                bash -euo pipefail -c
                'DEBIAN_FRONTEND=noninteractive apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y "$@"'
                _ "${pkgs[@]}"
            )
            ;;
        arch)
            pkgs=(
                git curl unzip cmake ninja base-devel pkgconf
                qt6-base qt6-tools libx11 libxcb
                go protobuf nftables
            )
            cmd=(pacman -Sy --needed --noconfirm "${pkgs[@]}")
            ;;
        void)
            pkgs=(
                git curl unzip cmake ninja base-devel pkg-config
                qt6-base-devel qt6-tools-devel qt6-tools
                libX11-devel libxcb-devel MesaLib-devel
                go protobuf nftables
            )
            cmd=(xbps-install -Sy "${pkgs[@]}")
            ;;
        *)
            die "Unsupported distribution family: $family"
            ;;
    esac

    if [[ "$DRY_RUN" -eq 1 ]]; then
        printf '[dry-run][%s] %s\n' "$family" "${cmd[*]}"
        return 0
    fi

    log "Installing build and runtime dependencies for $family (${#pkgs[@]} packages)..."
    run_privileged 1 "${cmd[@]}"
    log "Dependencies installed for $family."
}

has_qt6_cmake_configs() {
    if [[ -n "${Qt6LinguistTools_DIR:-}" && -f "${Qt6LinguistTools_DIR}/Qt6LinguistToolsConfig.cmake" ]]; then
        return 0
    fi
    local base
    for base in \
        /usr/lib/cmake \
        /usr/lib64/cmake \
        /usr/lib/x86_64-linux-gnu/cmake \
        /usr/lib/aarch64-linux-gnu/cmake \
        /usr/local/lib/cmake; do
        if [[ -f "$base/Qt6/Qt6Config.cmake" && -f "$base/Qt6LinguistTools/Qt6LinguistToolsConfig.cmake" ]]; then
            return 0
        fi
    done
    return 1
}

ensure_source_build_deps() {
    local missing=()
    local tool
    for tool in git curl cmake ninja go protoc; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            missing+=("$tool")
        fi
    done
    if ! command -v c++ >/dev/null 2>&1 && ! command -v g++ >/dev/null 2>&1 && ! command -v clang++ >/dev/null 2>&1; then
        missing+=("c++")
    fi
    if ! has_qt6_cmake_configs; then
        missing+=("Qt6/Qt6LinguistTools")
    fi

    if [[ "${#missing[@]}" -eq 0 ]]; then
        return 0
    fi

    if [[ "$AUTO_DEPS" -eq 1 ]]; then
        log "Missing build dependencies detected (${missing[*]}). Installing automatically..."
        install_system_deps
    else
        die "Missing build dependencies (${missing[*]}). Run './script/install_fork.sh deps' or omit --no-deps."
    fi
}

ensure_go_proto_plugins() {
    export PATH="$WORK_DIR/gopath/bin:$PATH"
    if ! command -v protoc-gen-go >/dev/null 2>&1; then
        log "Installing protoc-gen-go into $WORK_DIR/gopath/bin..."
        go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.12
    fi
    if ! command -v protoc-gen-go-grpc >/dev/null 2>&1; then
        log "Installing protoc-gen-go-grpc into $WORK_DIR/gopath/bin..."
        go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.6.2
    fi
}

# Fetch matching Linux release metadata from GitHub Releases API (prints "<tag>|<url>" or empty).
query_github_release() {
    local arch="$1"
    command -v python3 >/dev/null 2>&1 || return 1
    python3 - "$REPO" "$arch" "$RELEASE_TAG" "$PRERELEASE" <<'PY'
import json, sys, urllib.request

repo, arch, wanted_tag, include_pre = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "1"
url = f"https://api.github.com/repos/{repo}/releases"
req = urllib.request.Request(url, headers={"User-Agent": "throne-fork-installer"})
try:
    with urllib.request.urlopen(req, timeout=15) as resp:
        releases = json.loads(resp.read().decode("utf-8"))
except Exception:
    sys.exit(1)

if not isinstance(releases, list):
    sys.exit(1)

for rel in releases:
    if rel.get("draft"):
        continue
    tag = rel.get("tag_name") or ""
    if wanted_tag:
        if tag != wanted_tag:
            continue
    elif rel.get("prerelease") and not include_pre:
        continue
    for asset in rel.get("assets") or []:
        name = (asset.get("name") or "").lower()
        dl = asset.get("browser_download_url") or ""
        if "linux" in name and f"{arch}.zip" in name and dl:
            print(f"{tag}|{dl}")
            sys.exit(0)

sys.exit(1)
PY
}

installed_version() {
    if [[ -f "$PREFIX/Version" ]]; then
        tr -d '\r\n' < "$PREFIX/Version"
    elif [[ -x "$PREFIX/Throne" ]]; then
        echo "unknown"
    else
        echo ""
    fi
}

is_core_setuid() {
    [[ -u "$PREFIX/ThroneCore" ]]
}

stage_from_release() {
    local stage_dir="$1"
    local arch="$2"
    local rel_info tag url zip_path extract_dir

    rel_info="$(query_github_release "$arch")" || return 1
    tag="${rel_info%%|*}"
    url="${rel_info#*|}"
    [[ -n "$tag" && -n "$url" ]] || return 1

    require_cmd curl
    require_cmd unzip

    zip_path="$stage_dir/Throne.zip"
    extract_dir="$stage_dir/extracted"
    mkdir -p "$extract_dir"

    log "Downloading release $tag ($arch) from $REPO..."
    curl -fL --progress-bar -o "$zip_path" "$url"
    unzip -q "$zip_path" -d "$extract_dir"

    local payload="$extract_dir"
    if [[ -d "$extract_dir/Throne" ]]; then
        payload="$extract_dir/Throne"
    fi
    [[ -f "$payload/Throne" && -f "$payload/ThroneCore" ]] || die "Release archive is missing Throne or ThroneCore binaries."

    mkdir -p "$stage_dir/payload"
    cp -a "$payload/." "$stage_dir/payload/"
    printf '%s\n' "$tag" > "$stage_dir/payload/Version"
}

find_local_repo_root() {
    if [[ -n "$SCRIPT_DIR" && -f "$SCRIPT_DIR/../CMakeLists.txt" && -d "$SCRIPT_DIR/../core" ]]; then
        (cd "$SCRIPT_DIR/.." && pwd)
        return 0
    fi
    if [[ -f "$PWD/CMakeLists.txt" && -d "$PWD/core" ]]; then
        pwd
        return 0
    fi
    return 1
}

stage_from_source() {
    local stage_dir="$1"
    local is_update="$2"
    local repo_dir=""

    ensure_source_build_deps

    require_cmd git
    require_cmd cmake
    require_cmd ninja
    require_cmd go
    require_cmd protoc
    require_cmd curl

    mkdir -p "$WORK_DIR/tmp" "$WORK_DIR/gopath" "$WORK_DIR/gocache" "$WORK_DIR/gomodcache"
    export TMPDIR="$WORK_DIR/tmp"
    export GOTMPDIR="$WORK_DIR/tmp"
    export GOPATH="$WORK_DIR/gopath"
    export GOCACHE="$WORK_DIR/gocache"
    export GOMODCACHE="$WORK_DIR/gomodcache"
    export GOTOOLCHAIN="${GOTOOLCHAIN:-auto}"

    ensure_go_proto_plugins

    if repo_dir="$(find_local_repo_root)"; then
        log "Using local repository checkout: $repo_dir"
        if [[ "$is_update" -eq 1 ]]; then
            if git -C "$repo_dir" diff --quiet && git -C "$repo_dir" diff --cached --quiet; then
                log "Pulling latest commits on branch $BRANCH..."
                git -C "$repo_dir" pull --ff-only origin "$BRANCH" || warn "git pull skipped or failed; building current checkout."
            else
                warn "Local working tree has uncommitted changes; skipping git pull and building current checkout."
            fi
        fi
    else
        repo_dir="$WORK_DIR/src"
        if [[ -d "$repo_dir/.git" ]]; then
            log "Updating cached repository in $repo_dir ($BRANCH)..."
            git -C "$repo_dir" fetch origin "$BRANCH"
            git -C "$repo_dir" checkout "$BRANCH"
            git -C "$repo_dir" pull --ff-only origin "$BRANCH"
        else
            log "Cloning https://github.com/$REPO.git (branch: $BRANCH)..."
            git clone --depth 1 --branch "$BRANCH" "https://github.com/$REPO.git" "$repo_dir"
        fi
    fi

    local commit_sha version_str
    commit_sha="$(git -C "$repo_dir" rev-parse --short HEAD 2>/dev/null || echo "source")"
    version_str="fork-${BRANCH}-${commit_sha}"

    local core_out="$WORK_DIR/build-core"
    local cpp_out="$WORK_DIR/build-cpp"
    mkdir -p "$core_out" "$cpp_out"

    log "Generating Go protobuf definitions..."
    (
        cd "$repo_dir/core/gen"
        protoc -I . --go_out=. --go-grpc_out=. libcore.proto
    )

    local tags
    tags="$(go_build_tags)"
    if [[ "$WITH_NAIVE" -eq 1 ]]; then
        warn "Building with with_naive_outbound enabled; this requires a Chromium Clang/LLD cronet toolchain."
    fi

    log "Building ThroneCore (Go, tags: $tags)..."
    (
        cd "$repo_dir/core"
        local version_singbox
        version_singbox="$(go list -m -f '{{.Version}}' github.com/sagernet/sing-box)"
        CGO_ENABLED=1 go build \
            -o "$core_out/ThroneCore" \
            -trimpath \
            -ldflags "-w -s -X 'github.com/sagernet/sing-box/constant.Version=${version_singbox}' -X 'runtime.godebugDefault=multipathtcp=0,tlsdemote256ecc=0' -checklinkname=0" \
            -tags "$tags" .
    )

    # Remove generated protobuf files from the checkout so git status stays clean.
    rm -f "$repo_dir/core/gen/libcore.pb.go" "$repo_dir/core/gen/libcore_grpc.pb.go"

    if [[ ! -f "$cpp_out/srslist.h" ]]; then
        log "Downloading srslist.h into build directory..."
        curl -fLso "$cpp_out/srslist.h" "https://raw.githubusercontent.com/throneproj/routeprofiles/rule-set/srslist.h"
    fi

    log "Configuring and building Throne (C++/Qt6)..."
    local cmake_args=(-B "$cpp_out" -S "$repo_dir" -G Ninja "-DCMAKE_BUILD_TYPE=${THRONE_CMAKE_BUILD_TYPE:-Release}")
    if [[ -n "${Qt6LinguistTools_DIR:-}" ]]; then
        cmake_args+=("-DQt6LinguistTools_DIR=${Qt6LinguistTools_DIR}")
    fi
    cmake "${cmake_args[@]}"
    cmake --build "$cpp_out"

    mkdir -p "$stage_dir/payload"
    cp -a "$cpp_out/Throne" "$stage_dir/payload/Throne"
    cp -a "$core_out/ThroneCore" "$stage_dir/payload/ThroneCore"
    if [[ -f "$repo_dir/res/public/Throne.png" ]]; then
        cp -a "$repo_dir/res/public/Throne.png" "$stage_dir/payload/Throne.png"
    fi
    printf '%s\n' "$version_str" > "$stage_dir/payload/Version"
}

stage_from_local_build() {
    local stage_dir="$1"
    local src_dir="$FROM_BUILD"
    [[ -d "$src_dir" ]] || die "Build directory does not exist: $src_dir"
    [[ -x "$src_dir/Throne" ]] || die "Executable not found: $src_dir/Throne"
    [[ -x "$src_dir/ThroneCore" ]] || die "Executable not found: $src_dir/ThroneCore"

    mkdir -p "$stage_dir/payload"
    cp -a "$src_dir/Throne" "$stage_dir/payload/Throne"
    cp -a "$src_dir/ThroneCore" "$stage_dir/payload/ThroneCore"

    local repo_dir=""
    local version_str="local-build"
    if repo_dir="$(find_local_repo_root)"; then
        local sha
        sha="$(git -C "$repo_dir" rev-parse --short HEAD 2>/dev/null || true)"
        [[ -n "$sha" ]] && version_str="fork-${BRANCH}-${sha}"
        if [[ -f "$repo_dir/res/public/Throne.png" ]]; then
            cp -a "$repo_dir/res/public/Throne.png" "$stage_dir/payload/Throne.png"
        fi
    elif [[ -f "$src_dir/Throne.png" ]]; then
        cp -a "$src_dir/Throne.png" "$stage_dir/payload/Throne.png"
    fi

    if [[ -d "$src_dir/usr" ]]; then
        cp -a "$src_dir/usr" "$stage_dir/payload/usr"
    fi
    printf '%s\n' "$version_str" > "$stage_dir/payload/Version"
}

write_desktop_file() {
    local out_file="$1"
    local version="$2"
    cat > "$out_file" <<EOF
[Desktop Entry]
Version=${version}
Name=Throne
GenericName=Proxy Manager
Comment=Qt cross-platform proxy client with strict Kill Switch and provider routing control
Exec=${PREFIX}/Throne -appdata
Icon=${PREFIX}/Throne.png
StartupWMClass=Throne
Terminal=false
Type=Application
Categories=Network;Application;
Keywords=proxy;vpn;network;privacy;killswitch;
EOF
}

perform_install_or_update() {
    local action="$1"
    local arch current_ver setuid_flag=0

    arch="$(detect_arch)"
    current_ver="$(installed_version)"

    if [[ "$action" == "update" && -z "$current_ver" ]]; then
        warn "No existing installation found in $PREFIX; performing fresh installation."
    elif [[ -n "$current_ver" ]]; then
        log "Existing installation detected in $PREFIX ($current_ver)."
    fi

    if [[ "$ENABLE_KS" -eq 1 ]]; then
        setuid_flag=1
    elif [[ "$NO_SETUID" -eq 1 ]]; then
        setuid_flag=0
    elif [[ "$action" == "update" ]] && is_core_setuid; then
        log "Preserving setuid-root permission on ThroneCore for Kill Switch / TUN mode."
        setuid_flag=1
    fi

    local stage_dir
    mkdir -p "$WORK_DIR/tmp"
    stage_dir="$(mktemp -d "$WORK_DIR/tmp/stage.XXXXXX")"
    STAGE_DIR="$stage_dir"

    local resolved_mode="$MODE"
    if [[ -n "$FROM_BUILD" ]]; then
        resolved_mode="local"
    fi

    case "$resolved_mode" in
        local)
            [[ -n "$FROM_BUILD" ]] || die "--mode local requires --from-build <dir>."
            stage_from_local_build "$stage_dir"
            ;;
        release)
            stage_from_release "$stage_dir" "$arch" || die "No matching Linux ($arch) release found on GitHub repo $REPO."
            ;;
        source)
            stage_from_source "$stage_dir" "$([[ "$action" == "update" ]] && echo 1 || echo 0)"
            ;;
        auto)
            if stage_from_release "$stage_dir" "$arch"; then
                log "Selected GitHub Release mode ($REPO)."
            else
                log "No published Linux ($arch) release found on $REPO; falling back to source build."
                stage_from_source "$stage_dir" "$([[ "$action" == "update" ]] && echo 1 || echo 0)"
            fi
            ;;
        *)
            die "Invalid --mode value: $resolved_mode"
            ;;
    esac

    local new_ver
    new_ver="$(tr -d '\r\n' < "$stage_dir/payload/Version")"
    write_desktop_file "$stage_dir/Throne.desktop" "$new_ver"

    local force_root=0
    if [[ "$setuid_flag" -eq 1 ]]; then
        force_root=1
    fi

    log "Installing Throne ($new_ver) into $PREFIX..."
    local root_install_cmd='
set -euo pipefail
payload="$1"
desktop_src="$2"
prefix="$3"
bin_dir="$4"
desktop_dir="$5"
setuid_flag="$6"

install -d -m 0755 "$prefix" "$bin_dir" "$desktop_dir"

# Install binaries atomically to avoid ETXTBSY if an older instance is running.
install -m 0755 "$payload/Throne" "$prefix/Throne.new"
mv -f "$prefix/Throne.new" "$prefix/Throne"

install -m 0755 "$payload/ThroneCore" "$prefix/ThroneCore.new"
if [[ "$setuid_flag" -eq 1 ]]; then
    chown root:root "$prefix/ThroneCore.new"
    chmod 4755 "$prefix/ThroneCore.new"
fi
mv -f "$prefix/ThroneCore.new" "$prefix/ThroneCore"

if [[ -f "$payload/Throne.png" ]]; then
    install -m 0644 "$payload/Throne.png" "$prefix/Throne.png"
fi
if [[ -d "$payload/usr" ]]; then
    rm -rf "$prefix/usr"
    cp -a "$payload/usr" "$prefix/usr"
fi
install -m 0644 "$payload/Version" "$prefix/Version"
install -m 0644 "$desktop_src" "$desktop_dir/Throne.desktop"

cat > "$bin_dir/throne" <<WRAPPER
#!/usr/bin/env bash
exec "${prefix}/Throne" -appdata "\$@"
WRAPPER
chmod 0755 "$bin_dir/throne"
'
    run_privileged "$force_root" bash -c "$root_install_cmd" _ \
        "$stage_dir/payload" "$stage_dir/Throne.desktop" "$PREFIX" "$BIN_DIR" "$DESKTOP_DIR" "$setuid_flag"

    log "Done! Installed Throne ($new_ver) to $PREFIX."
    log "Launch with: $BIN_DIR/throne"
    if [[ "$setuid_flag" -eq 1 ]]; then
        log "ThroneCore has setuid-root enabled (04755) for strict Kill Switch and TUN mode."
    else
        log "ThroneCore is installed without setuid-root (0755). Re-run with --enable-ks to enable strict Kill Switch and TUN mode."
    fi
}

cmd_status() {
    local ver
    ver="$(installed_version)"
    if [[ -z "$ver" ]]; then
        log "Throne is not installed in $PREFIX."
        exit 0
    fi
    log "Install prefix: $PREFIX"
    log "Installed version: $ver"
    if is_core_setuid; then
        log "ThroneCore privileges: setuid-root (04755, ready for strict Kill Switch and TUN)"
    elif command -v getcap >/dev/null 2>&1 && getcap "$PREFIX/ThroneCore" 2>/dev/null | grep -q cap_net_admin; then
        log "ThroneCore privileges: Linux capabilities (TUN supported; strict Kill Switch requires setuid-root)"
    else
        log "ThroneCore privileges: unprivileged (0755)"
    fi
    if [[ -x "$PREFIX/ThroneCore" ]]; then
        local status_json
        status_json="$("$PREFIX/ThroneCore" --guard-status 2>/dev/null || true)"
        [[ -n "$status_json" ]] && log "OS Kill Switch status: $status_json"
    fi
}

cmd_disarm() {
    if [[ -x "$PREFIX/ThroneCore" ]]; then
        log "Disarming Throne Kill Switch rules via $PREFIX/ThroneCore --guard-disarm..."
        run_privileged 1 "$PREFIX/ThroneCore" --guard-disarm
    elif command -v nft >/dev/null 2>&1; then
        warn "$PREFIX/ThroneCore not found; removing nftables table inet throne-killswitch directly."
        run_privileged 1 nft delete table inet throne-killswitch || true
    else
        die "Neither $PREFIX/ThroneCore nor nft was found."
    fi
    log "Kill Switch firewall rules removed."
}

cmd_uninstall() {
    local ver
    ver="$(installed_version)"
    if [[ -z "$ver" ]]; then
        log "Throne is not installed in $PREFIX."
        exit 0
    fi

    if [[ "$ASSUME_YES" -ne 1 ]]; then
        printf 'Uninstall Throne (%s) from %s? [y/N] ' "$ver" "$PREFIX"
        local reply
        read -r reply
        case "$reply" in
            y|Y|yes|YES) ;;
            *) log "Uninstall cancelled."; exit 0 ;;
        esac
    fi

    # Always attempt to disarm persistent Kill Switch rules before deleting ThroneCore
    # in a single privileged step so the user only gets one elevation prompt.
    local root_uninstall_cmd='
set -euo pipefail
prefix="$1"
bin_dir="$2"
desktop_dir="$3"
if [[ -x "$prefix/ThroneCore" ]]; then
    "$prefix/ThroneCore" --guard-disarm >/dev/null 2>&1 || true
fi
rm -rf "$prefix"
rm -f "$bin_dir/throne" "$desktop_dir/Throne.desktop"
'
    log "Disarming persistent Kill Switch rules (if active) and removing $PREFIX..."
    run_privileged 0 bash -c "$root_uninstall_cmd" _ "$PREFIX" "$BIN_DIR" "$DESKTOP_DIR"

    if [[ "$PURGE_CONFIG" -eq 1 ]]; then
        log "Removing user configuration directory: $HOME/.config/Throne"
        rm -rf "$HOME/.config/Throne"
    else
        log "User profiles and settings preserved in $HOME/.config/Throne (pass --purge-config to delete)."
    fi
    log "Uninstallation complete."
}

main() {
    local cmd=""
    local print_go_tags=0
    local print_distro=0

    while [[ $# -gt 0 ]]; do
        case "$1" in
            install|update|deps|uninstall|status|disarm|help)
                [[ -z "$cmd" ]] || die "Multiple commands specified: $cmd and $1"
                cmd="$1"
                shift
                ;;
            --mode) MODE="$2"; shift 2 ;;
            --from-build) FROM_BUILD="$2"; shift 2 ;;
            --repo) REPO="$2"; shift 2 ;;
            --branch) BRANCH="$2"; shift 2 ;;
            --tag) RELEASE_TAG="$2"; shift 2 ;;
            --prerelease) PRERELEASE=1; shift ;;
            --prefix) PREFIX="$2"; shift 2 ;;
            --bin-dir) BIN_DIR="$2"; shift 2 ;;
            --desktop-dir) DESKTOP_DIR="$2"; shift 2 ;;
            --work-dir) WORK_DIR="$2"; shift 2 ;;
            --distro) DISTRO_OVERRIDE="$2"; shift 2 ;;
            --os-release) OS_RELEASE_FILE="$2"; shift 2 ;;
            --no-deps) AUTO_DEPS=0; shift ;;
            --with-naive) WITH_NAIVE=1; shift ;;
            --dry-run) DRY_RUN=1; shift ;;
            --print-go-tags) print_go_tags=1; shift ;;
            --print-distro) print_distro=1; shift ;;
            --enable-ks) ENABLE_KS=1; shift ;;
            --no-setuid) NO_SETUID=1; shift ;;
            --elevation) ELEVATION="$2"; shift 2 ;;
            --purge-config) PURGE_CONFIG=1; shift ;;
            -y|--yes) ASSUME_YES=1; shift ;;
            -h|--help) usage; exit 0 ;;
            *) die "Unknown option: $1 (use --help for usage)" ;;
        esac
    done

    if [[ "$print_go_tags" -eq 1 ]]; then
        go_build_tags
        exit 0
    fi
    if [[ "$print_distro" -eq 1 ]]; then
        detect_distro
        exit 0
    fi

    cmd="${cmd:-help}"
    case "$cmd" in
        install) perform_install_or_update "install" ;;
        update) perform_install_or_update "update" ;;
        deps) install_system_deps ;;
        uninstall) cmd_uninstall ;;
        status) cmd_status ;;
        disarm) cmd_disarm ;;
        help) usage ;;
        *) die "Unknown command: $cmd (use --help for usage)" ;;
    esac
}

main "$@"
