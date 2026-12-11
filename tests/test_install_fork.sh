#!/usr/bin/env bash
# Automated test suite for script/install_fork.sh (TDD).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$REPO_ROOT/script/install_fork.sh"

PASS_COUNT=0
FAIL_COUNT=0

pass() {
    PASS_COUNT=$((PASS_COUNT + 1))
    printf '  PASS: %s\n' "$1"
}

fail() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    printf '  FAIL: %s\n' "$1" >&2
}

assert_contains() {
    local haystack="$1" needle="$2" label="$3"
    if [[ "$haystack" == *"$needle"* ]]; then
        pass "$label"
    else
        fail "$label (expected to find '$needle' in '$haystack')"
    fi
}

assert_not_contains() {
    local haystack="$1" needle="$2" label="$3"
    if [[ "$haystack" != *"$needle"* ]]; then
        pass "$label"
    else
        fail "$label (expected NOT to find '$needle' in '$haystack')"
    fi
}

echo "=== [T-INS-01] Default Go build tags must omit with_naive_outbound (cronet-go LLD bug) ==="
if default_tags="$("$SCRIPT" --print-go-tags 2>&1)"; then
    assert_not_contains "$default_tags" "with_naive_outbound" "default Linux Go tags omit with_naive_outbound"
    assert_contains "$default_tags" "with_quic" "default Linux Go tags include with_quic"
    assert_contains "$default_tags" "with_wireguard" "default Linux Go tags include with_wireguard"
    assert_contains "$default_tags" "with_utls" "default Linux Go tags include with_utls"
    assert_contains "$default_tags" "badlinkname" "default Linux Go tags include badlinkname"
else
    fail "--print-go-tags failed: $default_tags"
fi

if naive_tags="$("$SCRIPT" --with-naive --print-go-tags 2>&1)"; then
    assert_contains "$naive_tags" "with_naive_outbound" "--with-naive opts into with_naive_outbound"
else
    fail "--with-naive --print-go-tags failed: $naive_tags"
fi

echo "=== [T-INS-02] Distro detection and dependency commands (Debian, Arch, Void) ==="
for tc in \
    "debian|apt-get|qt6-base-dev|qt6-tools-dev|qt6-l10n-tools|golang-go|protobuf-compiler|nftables|ninja-build" \
    "ubuntu|apt-get|qt6-base-dev|qt6-tools-dev|qt6-l10n-tools|golang-go|protobuf-compiler|nftables|ninja-build" \
    "kali|apt-get|qt6-base-dev|qt6-tools-dev|qt6-l10n-tools|golang-go|protobuf-compiler|nftables|ninja-build" \
    "arch|pacman|qt6-base|qt6-tools|go|protobuf|nftables|ninja|base-devel" \
    "manjaro|pacman|qt6-base|qt6-tools|go|protobuf|nftables|ninja|base-devel" \
    "void|xbps-install|qt6-base-devel|qt6-tools-devel|qt6-tools|go|protobuf|nftables|ninja|base-devel"
do
    IFS='|' read -r distro pm p1 p2 p3 p4 p5 p6 p7 p8 <<< "$tc"
    if out="$("$SCRIPT" deps --distro "$distro" --dry-run --elevation none 2>&1)"; then
        assert_contains "$out" "$pm" "distro=$distro uses $pm"
        for pkg in "$p1" "$p2" "$p3" "$p4" "$p5" "$p6" "$p7" "$p8"; do
            [[ -n "$pkg" ]] && assert_contains "$out" "$pkg" "distro=$distro includes $pkg"
        done
    else
        fail "deps --distro $distro --dry-run failed: $out"
    fi
done

if bad_out="$("$SCRIPT" deps --distro unsupported-os-xyz --dry-run --elevation none 2>&1)"; then
    fail "expected unsupported distro to fail, got: $bad_out"
else
    pass "unsupported distro fails cleanly"
fi

echo "=== [T-INS-03] /etc/os-release parsing for Debian/Ubuntu/Kali/Arch/Void ==="
TMP_TEST_DIR="$(mktemp -d "${TMPDIR:-/tmp}/throne-ins-test.XXXXXX")"
trap 'rm -rf "$TMP_TEST_DIR"' EXIT

for os_case in \
    $'ID=debian\n|debian' \
    $'ID=ubuntu\nID_LIKE=debian\n|debian' \
    $'ID=kali\nID_LIKE=debian\n|debian' \
    $'ID=arch\n|arch' \
    $'ID=endeavouros\nID_LIKE=arch\n|arch' \
    $'ID=cachyos\nID_LIKE="arch"\n|arch' \
    $'ID="void"\n|void'
do
    os_content="${os_case%|*}"
    expected_family="${os_case#*|}"
    os_file="$TMP_TEST_DIR/os-release.$expected_family.$RANDOM"
    printf '%s' "$os_content" > "$os_file"
    if detected="$("$SCRIPT" --os-release "$os_file" --print-distro 2>&1)"; then
        if [[ "$detected" == "$expected_family" ]]; then
            pass "os-release detected '$expected_family'"
        else
            fail "os-release expected '$expected_family', got '$detected'"
        fi
    else
        fail "--print-distro failed for $expected_family: $detected"
    fi
done

echo "=== [T-INS-04] Syntax check and --no-deps / --yes / help flags ==="
if bash -n "$SCRIPT"; then
    pass "bash -n syntax check"
else
    fail "bash -n syntax check"
fi

if help_out="$("$SCRIPT" --help 2>&1)"; then
    assert_contains "$help_out" "deps" "help documents deps command"
    assert_contains "$help_out" "--no-deps" "help documents --no-deps option"
    assert_contains "$help_out" "--with-naive" "help documents --with-naive option"
else
    fail "--help failed"
fi

echo "=== [T-INS-05] Isolated local install/status/update/uninstall E2E ==="
FAKE_BUILD="$TMP_TEST_DIR/fake-build"
mkdir -p "$FAKE_BUILD"
cat > "$FAKE_BUILD/Throne" <<'EOF'
#!/usr/bin/env bash
echo "fake-throne $*"
EOF
cat > "$FAKE_BUILD/ThroneCore" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "--guard-status" ]]; then
    echo '{"armed":false,"persistent":false,"backend":"nftables"}'
    exit 0
fi
if [[ "${1:-}" == "--guard-disarm" ]]; then
    echo "DISARMED"
    exit 0
fi
echo "fake-core $*"
EOF
chmod +x "$FAKE_BUILD/Throne" "$FAKE_BUILD/ThroneCore"

if "$SCRIPT" install \
    --from-build "$FAKE_BUILD" \
    --prefix "$TMP_TEST_DIR/opt/Throne" \
    --bin-dir "$TMP_TEST_DIR/bin" \
    --desktop-dir "$TMP_TEST_DIR/applications" \
    --work-dir "$TMP_TEST_DIR/work" \
    --elevation none >/dev/null 2>&1; then
    pass "local install succeeded"
else
    fail "local install failed"
fi

if st_out="$("$SCRIPT" status --prefix "$TMP_TEST_DIR/opt/Throne" 2>&1)"; then
    assert_contains "$st_out" '"armed":false' "status queries ThroneCore --guard-status"
else
    fail "status failed: $st_out"
fi

if "$SCRIPT" update \
    --from-build "$FAKE_BUILD" \
    --prefix "$TMP_TEST_DIR/opt/Throne" \
    --bin-dir "$TMP_TEST_DIR/bin" \
    --desktop-dir "$TMP_TEST_DIR/applications" \
    --work-dir "$TMP_TEST_DIR/work" \
    --elevation none >/dev/null 2>&1; then
    pass "local update succeeded"
else
    fail "local update failed"
fi

if "$SCRIPT" uninstall \
    --prefix "$TMP_TEST_DIR/opt/Throne" \
    --bin-dir "$TMP_TEST_DIR/bin" \
    --desktop-dir "$TMP_TEST_DIR/applications" \
    --elevation none \
    --yes >/dev/null 2>&1 \
    && [[ ! -e "$TMP_TEST_DIR/opt/Throne" ]] \
    && [[ ! -e "$TMP_TEST_DIR/bin/throne" ]] \
    && [[ ! -e "$TMP_TEST_DIR/applications/Throne.desktop" ]]; then
    pass "uninstall removed installed files cleanly"
else
    fail "uninstall failed or left files behind"
fi

echo ""
printf 'Summary: %d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
[[ "$FAIL_COUNT" -eq 0 ]]
