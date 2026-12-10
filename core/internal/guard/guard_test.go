package guard

import (
	"testing"
)

func TestParseConfigPersistentAndStrict(t *testing.T) {
	line := `{"allow_lan":false,"persistent":true,"tun_name":"throne-tun","tun_cidrs":["172.19.0.1/24","fdfe:dcba:9876::1/96"],"api_port":9095}`
	cfg, err := parseConfig(line)
	if err != nil {
		t.Fatalf("parseConfig returned error: %v", err)
	}
	if cfg.AllowLAN {
		t.Fatalf("expected AllowLAN=false in strict mode")
	}
	if !cfg.Persistent {
		t.Fatalf("expected Persistent=true")
	}
	if cfg.TunName != "throne-tun" {
		t.Fatalf("unexpected TunName: %q", cfg.TunName)
	}
	if len(cfg.TunPrefixes) != 2 {
		t.Fatalf("expected 2 tun prefixes, got %d", len(cfg.TunPrefixes))
	}
	if cfg.APIPort != 9095 {
		t.Fatalf("expected APIPort=9095, got %d", cfg.APIPort)
	}
}

func TestParseConfigRejectsInvalidInputs(t *testing.T) {
	cases := []string{
		`not json`,
		`{"tun_name":"../bad"}`,
		`{"tun_name":"this-name-is-way-too-long"}`,
		`{"bridge_name":"bad;name"}`,
		`{"tun_cidrs":["not-a-cidr"]}`,
	}
	for _, tc := range cases {
		if _, err := parseConfig(tc); err == nil {
			t.Errorf("expected error for input %s, got nil", tc)
		} else if errorCode(err) != CodeConfig {
			t.Errorf("expected CodeConfig for %s, got %s", tc, errorCode(err))
		}
	}
}
