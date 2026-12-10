// Package guard is the kill switch: a privileged process the GUI spawns with --guard that blocks every
// packet not sent by Throne or routed into its tun. In persistent (strict) mode, rules survive GUI exit,
// crash, and disconnect until explicitly disarmed via stdin "DISARM" or --guard-disarm.
package guard

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/logger"
)

// GID marks Throne's sockets on Linux and macOS; it sits outside systemd's nspawn range (524288–1879048191).
const GID = 0x7448524F

// EnvIdentity makes a root core adopt GID before it opens any socket.
const EnvIdentity = "THRONE_GUARD"

// IdentityExitCode is the core's exit code when ApplyIdentity fails; it must match Sys::KillSwitch::kCoreIdentityExitCode.
const IdentityExitCode = 86

const (
	CodePrivilege   = "privilege"
	CodeUnsupported = "unsupported"
	CodeConfig      = "config"
	CodeTampered    = "tampered"
	CodeInternal    = "internal"
)

// Config is the single JSON line the GUI writes to the guard's stdin.
type Config struct {
	AllowLAN   bool     `json:"allow_lan"`
	TunName    string   `json:"tun_name"`
	TunCIDRs   []string `json:"tun_cidrs"`
	ExtraPaths []string `json:"extra_paths"`
	BridgeName string   `json:"bridge_name"`
	// APIPort is the Throne API's TCP port, 0 when it does not listen; replies on connections peers open to it pass.
	APIPort uint16 `json:"api_port"`
	// KeepStates skips macOS's global pf state flush; set only when replacing a READY guard whose anchor stays loaded meanwhile.
	KeepStates bool `json:"keep_states"`
	// Persistent keeps OS firewall rules installed across GUI exit, crash, and disconnect until explicit DISARM / --guard-disarm.
	Persistent bool `json:"persistent"`
}

type config struct {
	AllowLAN    bool
	TunName     string
	TunPrefixes []netip.Prefix
	ExtraPaths  []string
	BridgeName  string
	APIPort     uint16
	KeepStates  bool
	Persistent  bool
}

// Status reports the confirmed OS firewall state for --guard-status.
type Status struct {
	Armed      bool   `json:"armed"`
	Persistent bool   `json:"persistent"`
	Backend    string `json:"backend"`
	Error      string `json:"error,omitempty"`
}

// Event is a runtime report from a backend; a Fatal one makes the guard report FAIL and exit.
type Event struct {
	Fatal   bool
	Code    string
	Message string
}

type backend interface {
	// Arm installs the whole ruleset atomically and returns only once it is enforced; on error nothing stays installed.
	Arm(cfg *config, events chan<- Event) error
	// Detach stops monitoring and closes handles without removing persistent OS firewall rules.
	Detach()
	// Disarm removes everything Arm installed; it must be safe to call more than once and after a failed Arm.
	Disarm()
	// Verify synchronously confirms that the OS firewall rules are still installed and active.
	Verify() error
}

type Error struct {
	Code string
	Err  error
}

func (e *Error) Error() string { return e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

func newError(code string, format string, args ...any) error {
	return &Error{Code: code, Err: fmt.Errorf(format, args...)}
}

func errorCode(err error) string {
	var guardErr *Error
	if errors.As(err, &guardErr) {
		return guardErr.Code
	}
	return CodeInternal
}

var (
	lanPrefixes4 = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("255.255.255.255/32"),
	}
	lanPrefixes6 = []netip.Prefix{
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("ff00::/8"),
	}
	// Blocked towards LAN even when LAN is allowed: a LAN resolver forwards upstream, outside the tunnel.
	lanDNSPorts = []uint16{53, 853}
)

var interfaceNamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]*$`)

func parseConfig(line string) (*config, error) {
	var raw Config
	if err := json.Unmarshal([]byte(line), &raw); err != nil {
		return nil, newError(CodeConfig, "invalid configuration: %v", err)
	}
	if len(raw.TunName) > 15 || !interfaceNamePattern.MatchString(raw.TunName) {
		return nil, newError(CodeConfig, "invalid tun name %q", raw.TunName)
	}
	if len(raw.BridgeName) > 12 || !interfaceNamePattern.MatchString(raw.BridgeName) {
		return nil, newError(CodeConfig, "invalid bridge name %q", raw.BridgeName)
	}
	cfg := &config{
		AllowLAN:   raw.AllowLAN,
		TunName:    raw.TunName,
		BridgeName: raw.BridgeName,
		APIPort:    raw.APIPort,
		KeepStates: raw.KeepStates,
		Persistent: raw.Persistent,
	}
	for _, cidr := range raw.TunCIDRs {
		if strings.TrimSpace(cidr) == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr))
		if err != nil {
			return nil, newError(CodeConfig, "invalid tun address %q", cidr)
		}
		cfg.TunPrefixes = append(cfg.TunPrefixes, prefix)
	}
	seen := make(map[string]bool)
	for _, path := range raw.ExtraPaths {
		path = filepath.Clean(strings.TrimSpace(path))
		if path == "." || !filepath.IsAbs(path) {
			continue
		}
		key := path
		if runtime.GOOS == "windows" {
			key = strings.ToLower(path)
		}
		if !seen[key] {
			seen[key] = true
			cfg.ExtraPaths = append(cfg.ExtraPaths, path)
		}
	}
	return cfg, nil
}

type reporter struct {
	access sync.Mutex
}

func (r *reporter) line(fields ...string) {
	r.access.Lock()
	defer r.access.Unlock()
	text := strings.Join(fields, " ")
	text = strings.NewReplacer("\r", " ", "\n", " ").Replace(text)
	_, _ = fmt.Fprintln(os.Stdout, text)
}

var permittedExecutables []string

// PermitExecutable makes the Windows guard pass an executable's traffic like its own: an elevated guard runs from the
// grant's protected copy, while a core that fell back to running unelevated runs from the install.
func PermitExecutable(path string) {
	path = filepath.Clean(path)
	for _, known := range permittedExecutables {
		if strings.EqualFold(known, path) {
			return
		}
	}
	permittedExecutables = append(permittedExecutables, path)
}

// RunDisarm explicitly removes Throne's persistent OS firewall rules and never returns.
func RunDisarm() {
	signal.Ignore(syscall.SIGPIPE)
	log.SetOutput(os.Stderr)
	out := &reporter{}
	if err := disarmPersistent(); err != nil {
		out.line("ERROR", errorCode(err), err.Error())
		os.Exit(1)
	}
	out.line("DISARMED")
	os.Exit(0)
}

// RunStatus prints confirmed OS firewall status as a single JSON line and never returns.
func RunStatus() {
	signal.Ignore(syscall.SIGPIPE)
	log.SetOutput(os.Stderr)
	status := queryPersistentStatus()
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(status); err != nil {
		fmt.Fprintf(os.Stderr, "guard status: %v\n", err)
		os.Exit(1)
	}
	os.Exit(0)
}

// Run never returns. Stdout carries READY, DISARMED, VERIFIED, ERROR <code> <message>, WARN <message> and FAIL <code> <message> lines.
// In non-persistent mode, the guard disarms once its parent or any of alsoWatch exits.
// In persistent mode, parent/stdin exit detaches while keeping OS firewall rules armed; only stdin "DISARM" removes rules.
func Run(parentPID int, alsoWatch ...int) {
	signal.Ignore(syscall.SIGPIPE)
	log.SetOutput(os.Stderr)
	out := &reporter{}
	// Registered before Arm: a default-action SIGTERM mid-Arm would leave macOS pf rules behind.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)

	var active backend
	persistent := false
	defer func() {
		if r := recover(); r != nil {
			if active != nil {
				if persistent {
					active.Detach()
				} else {
					active.Disarm()
				}
			}
			fmt.Fprintf(os.Stderr, "guard panicked: %v\n%s\n", r, debug.Stack())
			os.Exit(2)
		}
	}()

	reader := bufio.NewReader(os.Stdin)
	cfg, err := readConfig(reader, 10*time.Second)
	if err != nil {
		out.line("ERROR", errorCode(err), err.Error())
		os.Exit(1)
	}
	persistent = cfg.Persistent

	events := make(chan Event, 16)
	active, err = newBackend()
	if err == nil {
		err = active.Arm(cfg, events)
	}
	if err != nil {
		if active != nil {
			if persistent {
				active.Detach()
			} else {
				active.Disarm()
			}
		}
		out.line("ERROR", errorCode(err), err.Error())
		os.Exit(1)
	}
	out.line("READY")

	done := make(chan string, 4+len(alsoWatch))
	cmds := make(chan string, 4)
	go func() {
		for {
			line, readErr := reader.ReadString('\n')
			cmd := strings.TrimSpace(line)
			if cmd != "" {
				cmds <- cmd
				if cmd == "DISARM" {
					return
				}
			}
			if readErr != nil {
				done <- "stdin closed"
				return
			}
		}
	}()
	go watchParent(parentPID, done)
	for _, pid := range alsoWatch {
		if pid > 1 {
			go watchProcess(pid, fmt.Sprintf("process %d", pid), done)
		}
	}

	for {
		select {
		case cmd := <-cmds:
			switch cmd {
			case "DISARM":
				log.Printf("guard: explicit disarm requested")
				active.Disarm()
				out.line("DISARMED")
				os.Exit(0)
			case "VERIFY":
				if verifyErr := active.Verify(); verifyErr != nil {
					log.Printf("guard: verify failed: %v", verifyErr)
					out.line("FAIL", CodeTampered, verifyErr.Error())
					if persistent {
						active.Detach()
					} else {
						active.Disarm()
					}
					os.Exit(3)
				}
				out.line("VERIFIED")
			}
		case reason := <-done:
			if persistent {
				log.Printf("guard: %s, detaching (persistent rules kept active)", reason)
				active.Detach()
			} else {
				log.Printf("guard: %s, disarming", reason)
				active.Disarm()
			}
			os.Exit(0)
		case received := <-signals:
			if persistent {
				log.Printf("guard: %v, detaching (persistent rules kept active)", received)
				active.Detach()
			} else {
				log.Printf("guard: %v, disarming", received)
				active.Disarm()
			}
			os.Exit(0)
		case event := <-events:
			if !event.Fatal {
				out.line("WARN", event.Message)
				continue
			}
			out.line("FAIL", event.Code, event.Message)
			if persistent {
				active.Detach()
			} else {
				active.Disarm()
			}
			os.Exit(3)
		}
	}
}

func readConfig(reader *bufio.Reader, timeout time.Duration) (*config, error) {
	type result struct {
		line string
		err  error
	}
	received := make(chan result, 1)
	go func() {
		line, err := reader.ReadString('\n')
		received <- result{line, err}
	}()
	select {
	case r := <-received:
		if r.err != nil && strings.TrimSpace(r.line) == "" {
			return nil, newError(CodeConfig, "no configuration received: %v", r.err)
		}
		return parseConfig(r.line)
	case <-time.After(timeout):
		return nil, newError(CodeConfig, "no configuration received within %v", timeout)
	}
}

// A reparented guard means the GUI died without its pipe closing, e.g. while a descendant still held it.
func watchParent(parentPID int, done chan<- string) {
	if parentPID <= 1 {
		return
	}
	if runtime.GOOS == "windows" {
		watchProcess(parentPID, "parent", done)
		return
	}
	for range time.Tick(time.Second) {
		if os.Getppid() != parentPID {
			done <- "parent exited"
			return
		}
	}
}

func watchProcess(pid int, name string, done chan<- string) {
	process, err := os.FindProcess(pid)
	if err != nil {
		done <- name + " not found"
		return
	}
	if runtime.GOOS == "windows" {
		_, _ = process.Wait()
	} else {
		for range time.Tick(time.Second) {
			if process.Signal(syscall.Signal(0)) != nil {
				break
			}
		}
	}
	done <- name + " exited"
}

// goSafe runs fn on its own goroutine; a panic there must disarm through Run, not kill the process with rules installed.
func goSafe(events chan<- Event, fn func()) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("guard: panic: %v\n%s", r, debug.Stack())
				events <- Event{Fatal: true, Code: CodeInternal, Message: fmt.Sprint("internal error: ", r)}
			}
		}()
		fn()
	}()
}

// watchInterfaces calls onChange after every interface/route change, wall-clock sleep/wake jump, and every interval.
func watchInterfaces(stop <-chan struct{}, interval time.Duration, onChange func()) {
	trigger := make(chan struct{}, 1)
	notify := func() {
		select {
		case trigger <- struct{}{}:
		default:
		}
	}
	monitor, err := tun.NewNetworkUpdateMonitor(logger.NOP())
	if err == nil {
		monitor.RegisterCallback(notify)
		if err = monitor.Start(); err != nil {
			log.Printf("guard: network monitor unavailable, polling only: %v", err)
		} else {
			defer monitor.Close()
		}
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	lastWall := time.Now().Round(0)
	for {
		select {
		case <-stop:
			return
		case <-trigger:
			lastWall = time.Now().Round(0)
			onChange()
		case <-ticker.C:
			nowWall := time.Now().Round(0)
			if jump := nowWall.Sub(lastWall); jump > 2*interval || jump < -interval {
				log.Printf("guard: wall-clock jump detected (%v), re-verifying kill switch state", jump)
			}
			lastWall = nowWall
			onChange()
		}
	}
}
