package guard

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/nftables"
	"golang.org/x/sys/unix"
)

const (
	tableFlagOwner      = 0x2 // NFT_TABLE_F_OWNER
	persistentTableName = "throne-killswitch"
)

const (
	ownershipMessage = "the kill switch needs Linux 5.12 or newer (nftables table ownership)"
	labelsMessage    = "the kill switch needs nftables conntrack labels in the kernel (CONFIG_NFT_CT and CONFIG_NF_CONNTRACK_LABELS)"
)

type nftBackend struct {
	conn       *nftables.Conn
	table      *nftables.Table
	persistent bool
	committed  bool

	access   sync.Mutex
	stop     chan struct{}
	stopOnce sync.Once
	workers  sync.WaitGroup
}

func newBackend() (backend, error) {
	if os.Geteuid() == 0 {
		return &nftBackend{}, nil
	}
	if hasNetAdmin() {
		return nil, newError(CodeUnsupported, "this installation gives the core capabilities instead of root; the kill switch needs the setuid-root core so the core can switch to the guard group")
	}
	return nil, newError(CodePrivilege, "the kill switch needs the core to have root privileges")
}

func (b *nftBackend) Arm(cfg *config, events chan<- Event) error {
	b.persistent = cfg.Persistent
	if err := b.arm(cfg); err != nil {
		if b.persistent {
			b.closeSocket()
		} else {
			b.teardown()
		}
		return err
	}
	if resolvers := lanResolvers("/etc/resolv.conf"); len(resolvers) > 0 {
		select {
		case events <- Event{Message: fmt.Sprintf("the system DNS server %v is on the local network and the kill switch blocks DNS to it; in Tun mode use systemd-resolved (Throne points it at the tunnel) or a DNS server outside the LAN", resolvers)}:
		default:
		}
	}
	b.stop = make(chan struct{})
	b.workers.Add(1)
	goSafe(events, func() {
		defer b.workers.Done()
		b.watchdog(events)
	})
	return nil
}

func lanResolvers(path string) []netip.Addr {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var resolvers []netip.Addr
	for line := range strings.Lines(string(content)) {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		addr, err := netip.ParseAddr(fields[1])
		if err != nil {
			continue
		}
		addr = addr.Unmap().WithZone("")
		if slices.ContainsFunc(slices.Concat(lanPrefixes4, lanPrefixes6), func(prefix netip.Prefix) bool { return prefix.Contains(addr) }) {
			resolvers = append(resolvers, addr)
		}
	}
	return resolvers
}

func (b *nftBackend) arm(cfg *config) error {
	if cfg.Persistent {
		b.table = &nftables.Table{Name: persistentTableName, Family: nftables.TableFamilyINet}
	} else {
		b.table = &nftables.Table{Name: fmt.Sprintf("throne-guard-%d", os.Getpid()), Family: nftables.TableFamilyINet, Flags: tableFlagOwner}
	}
	rules, err := newRuleset(b.table, cfg)
	if err != nil {
		return newError(CodeInternal, "build the kill switch rules: %w", err)
	}
	if cfg.Persistent {
		b.conn, err = nftables.New()
	} else {
		// The creating socket owns the table: other sockets get EPERM, and the kernel deletes it when this one closes.
		b.conn, err = nftables.New(nftables.AsLasting())
	}
	if err != nil {
		return nftablesError("open the nftables socket", err)
	}
	// A batch to a missing nf_tables draws a single error while Flush waits for an ack per message.
	if _, err = b.conn.ListTablesOfFamily(nftables.TableFamilyINet); err != nil {
		return nftablesError("list the nftables tables", err)
	}
	if err = rules.queue(b.conn, cfg.Persistent); err != nil {
		return newError(CodeInternal, "queue the kill switch rules: %w", err)
	}
	// Set before Flush: the batch can commit even if reading its acks fails.
	b.committed = true
	if err = b.conn.Flush(); err != nil {
		return installError(err, cfg.Persistent)
	}
	if err = b.Verify(); err != nil {
		if !cfg.Persistent && errors.Is(err, errOwnerMissing) {
			return newError(CodeUnsupported, ownershipMessage)
		}
		return newError(CodeInternal, "read back the kill switch table: %w", err)
	}
	log.Printf("guard: nftables table inet %s armed (persistent=%v)", b.table.Name, cfg.Persistent)
	return nil
}

var errOwnerMissing = errors.New("nftables table ownership flag missing")

func installError(err error, persistent bool) error {
	if errnoIn(err, unix.EPERM, unix.EACCES) {
		return newError(CodePrivilege, "install the kill switch rules: %w", err)
	}
	log.Printf("guard: install the kill switch rules: %v", err)
	if !persistent {
		switch ownerErr := probe(false, false); {
		case errnoIn(ownerErr, unix.EOPNOTSUPP, unix.EINVAL):
			return newError(CodeUnsupported, ownershipMessage)
		case ownerErr == nil && errnoIn(probe(true, false), unix.EOPNOTSUPP, unix.ENOENT):
			return newError(CodeUnsupported, labelsMessage)
		}
	} else if errnoIn(probe(true, true), unix.EOPNOTSUPP, unix.ENOENT) {
		return newError(CodeUnsupported, labelsMessage)
	}
	return newError(CodeInternal, "install the kill switch rules: %w", err)
}

// probe uses a socket of its own: a failed batch can leave replies unread on the owner socket.
func probe(labels bool, persistent bool) error {
	conn, err := nftables.New()
	if err != nil {
		return err
	}
	table := &nftables.Table{Name: fmt.Sprintf("throne-guard-%d-probe", os.Getpid()), Family: nftables.TableFamilyINet}
	if !persistent {
		table.Flags = tableFlagOwner
	}
	table = conn.AddTable(table)
	if labels {
		chain := conn.AddChain(&nftables.Chain{Name: "probe", Table: table})
		conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: matchLabel()})
		conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: setLabel()})
	}
	conn.DelTable(table)
	return conn.Flush()
}

func (b *nftBackend) stopWorkers() {
	b.stopOnce.Do(func() {
		if b.stop != nil {
			close(b.stop)
		}
	})
	// Flush and a concurrent dump on one socket would read each other's replies.
	b.workers.Wait()
}

func (b *nftBackend) Detach() {
	b.stopWorkers()
	b.closeSocket()
}

func (b *nftBackend) Disarm() {
	b.stopWorkers()
	b.teardown()
}

func (b *nftBackend) closeSocket() {
	b.access.Lock()
	defer b.access.Unlock()
	if b.conn == nil {
		return
	}
	if !b.persistent {
		_ = b.conn.CloseLasting()
	}
	b.conn = nil
}

func (b *nftBackend) teardown() {
	b.access.Lock()
	defer b.access.Unlock()
	if b.conn == nil {
		return
	}
	if b.committed {
		b.conn.DelTable(b.table)
		if err := b.conn.Flush(); err != nil && !errors.Is(err, unix.ENOENT) {
			log.Printf("guard: delete nftables table %s: %v", b.table.Name, err)
		}
		b.committed = false
	}
	if !b.persistent {
		_ = b.conn.CloseLasting()
	}
	b.conn = nil
}

func (b *nftBackend) watchdog(events chan<- Event) {
	failing := false
	reported := false
	watchInterfaces(b.stop, 5*time.Second, func() {
		if reported {
			return
		}
		err := b.Verify()
		if err == nil {
			failing = false
			return
		}
		if errors.Is(err, errTableTampered) {
			reported = true
			select {
			case events <- Event{Fatal: true, Code: CodeTampered, Message: "the kill switch nftables table or drop chains were removed"}:
			case <-b.stop:
			}
			return
		}
		if !failing {
			log.Printf("guard: nftables check failed: %v", err)
		}
		failing = true
	})
}

var errTableTampered = errors.New("kill switch nftables table or chains missing")

func (b *nftBackend) Verify() error {
	b.access.Lock()
	defer b.access.Unlock()
	if b.conn == nil || b.table == nil {
		return errTableTampered
	}
	table, err := b.conn.ListTableOfFamily(b.table.Name, nftables.TableFamilyINet)
	if errors.Is(err, unix.ENOENT) {
		return errTableTampered
	}
	if err != nil {
		return err
	}
	if !b.persistent && table.Flags&tableFlagOwner == 0 {
		return errOwnerMissing
	}
	chains, err := b.conn.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		return err
	}
	hasPost := false
	hasForward := false
	for _, c := range chains {
		if c.Table == nil || c.Table.Name != b.table.Name || c.Policy == nil || *c.Policy != nftables.ChainPolicyDrop {
			continue
		}
		if c.Name == "postrouting" {
			hasPost = true
		} else if c.Name == "forward" {
			hasForward = true
		}
	}
	if !hasPost || !hasForward {
		return errTableTampered
	}
	return nil
}

func queryPersistentStatus() Status {
	status := Status{Backend: "nftables"}
	if os.Geteuid() != 0 {
		status.Error = "the kill switch needs the core to have root privileges"
		return status
	}
	conn, err := nftables.New()
	if err != nil {
		status.Error = err.Error()
		return status
	}
	if _, err = conn.ListTableOfFamily(persistentTableName, nftables.TableFamilyINet); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return status
		}
		status.Error = err.Error()
		return status
	}
	chains, err := conn.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		status.Error = err.Error()
		return status
	}
	hasPost, hasForward := false, false
	for _, c := range chains {
		if c.Table == nil || c.Table.Name != persistentTableName || c.Policy == nil || *c.Policy != nftables.ChainPolicyDrop {
			continue
		}
		if c.Name == "postrouting" {
			hasPost = true
		} else if c.Name == "forward" {
			hasForward = true
		}
	}
	status.Armed = hasPost && hasForward
	status.Persistent = status.Armed
	return status
}

func disarmPersistent() error {
	if os.Geteuid() != 0 {
		return newError(CodePrivilege, "the kill switch needs the core to have root privileges")
	}
	conn, err := nftables.New()
	if err != nil {
		return nftablesError("open the nftables socket", err)
	}
	conn.DelTable(&nftables.Table{Name: persistentTableName, Family: nftables.TableFamilyINet})
	if err := conn.Flush(); err != nil && !errors.Is(err, unix.ENOENT) {
		return nftablesError("delete the kill switch table", err)
	}
	log.Printf("guard: nftables table inet %s disarmed", persistentTableName)
	return nil
}

func nftablesError(op string, err error) error {
	switch {
	case errnoIn(err, unix.EPERM, unix.EACCES):
		return newError(CodePrivilege, "%s: %w", op, err)
	// nfnetlink answers EINVAL when it cannot load the nf_tables subsystem.
	case errnoIn(err, unix.EPROTONOSUPPORT, unix.ENOENT, unix.EINVAL, unix.EOPNOTSUPP, unix.EAFNOSUPPORT):
		log.Printf("guard: %s: %v", op, err)
		return newError(CodeUnsupported, "nftables is not available in this kernel")
	}
	return newError(CodeInternal, "%s: %w", op, err)
}

func errnoIn(err error, errnos ...unix.Errno) bool {
	return slices.ContainsFunc(errnos, func(errno unix.Errno) bool { return errors.Is(err, errno) })
}

func hasNetAdmin() bool {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&header, &data[0]); err != nil {
		return false
	}
	return data[unix.CAP_NET_ADMIN/32].Effective&(1<<(unix.CAP_NET_ADMIN%32)) != 0
}
