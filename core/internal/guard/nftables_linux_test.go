package guard

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sagernet/nftables"
)

func TestNewRulesetStrictNoLanSets(t *testing.T) {
	table := &nftables.Table{Name: persistentTableName, Family: nftables.TableFamilyINet}
	cfg, err := parseConfig(`{"allow_lan":false,"persistent":true,"tun_name":"throne-tun","tun_cidrs":["172.19.0.1/24"]}`)
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	rs, err := newRuleset(table, cfg)
	if err != nil {
		t.Fatalf("newRuleset: %v", err)
	}
	if len(rs.sets) != 0 {
		t.Fatalf("expected 0 LAN sets when AllowLAN=false, got %d", len(rs.sets))
	}
	if len(rs.chains) != 2 {
		t.Fatalf("expected 2 drop chains (postrouting, forward), got %d", len(rs.chains))
	}
	for _, ch := range rs.chains {
		if ch.Policy == nil || *ch.Policy != nftables.ChainPolicyDrop {
			t.Fatalf("chain %s must have default policy DROP", ch.Name)
		}
	}
}

func TestLanResolversLinux(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resolv.conf")
	content := "# comment\nnameserver 192.168.1.1\nnameserver 1.1.1.1\nnameserver fd00::1\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp resolv.conf: %v", err)
	}
	got := lanResolvers(path)
	if len(got) != 2 {
		t.Fatalf("expected 2 LAN resolvers, got %v", got)
	}
}
