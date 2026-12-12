package boxmain

import (
	"testing"

	"ThroneCore/internal/xray"
	_ "ThroneCore/internal/distro/all"
)

func TestProviderRoutingFilteredSingBoxConfigValid(t *testing.T) {
	// Mirrors the effective sing-box config built by Throne when use_provider_routing=false
	// after extracting the provider's VLESS+selector proxy graph and applying Throne's local route/DNS.
	filteredSingBox := []byte(`{
		"log": {"level": "info"},
		"dns": {
			"servers": [{"tag": "dns-remote", "type": "udp", "server": "1.1.1.1", "detour": "proxy"}],
			"final": "dns-remote"
		},
		"inbounds": [
			{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 0}
		],
		"outbounds": [
			{
				"type": "selector",
				"tag": "proxy",
				"outbounds": ["vless-main"],
				"default": "vless-main"
			},
			{
				"type": "vless",
				"tag": "vless-main",
				"server": "198.51.100.10",
				"server_port": 443,
				"uuid": "11111111-2222-3333-4444-555555555555",
				"tls": {"enabled": true, "server_name": "example.com"},
				"transport": {"type": "ws", "path": "/ws"}
			},
			{"type": "direct", "tag": "direct"}
		],
		"route": {
			"rules": [
				{"action": "sniff"},
				{"protocol": "dns", "action": "hijack-dns"}
			],
			"final": "proxy",
			"default_domain_resolver": "dns-remote"
		}
	}`)
	if err := Check(filteredSingBox); err != nil {
		t.Fatalf("filtered sing-box config rejected by real sing-box Check(): %v", err)
	}
}

func TestKillSwitchEnforcedSingBoxFullConfigValid(t *testing.T) {
	// Mirrors EnforceKillSwitchOnSingBoxFullConfig output (KS=on, RT=on):
	// provider direct rules and final are rewritten to the primary proxy outbound.
	ksEnforced := []byte(`{
		"log": {"level": "info"},
		"inbounds": [
			{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 0}
		],
		"outbounds": [
			{
				"type": "vless",
				"tag": "proxy-main",
				"server": "198.51.100.10",
				"server_port": 443,
				"uuid": "11111111-2222-3333-4444-555555555555"
			},
			{"type": "direct", "tag": "direct"}
		],
		"route": {
			"rules": [
				{"domain_suffix": [".local"], "outbound": "proxy-main"}
			],
			"final": "proxy-main"
		}
	}`)
	if err := Check(ksEnforced); err != nil {
		t.Fatalf("kill-switch-enforced sing-box config rejected by real sing-box Check(): %v", err)
	}
}

func TestBypassLanWithKillSwitchSingBoxConfigValid(t *testing.T) {
	// Mirrors generated sing-box config with Bypass LAN + Kill Switch + Provider Routing OFF:
	// DNS is hijacked first, raw LAN DNS ports 53/853 are rejected, and private LAN CIDRs go direct.
	cfg := []byte(`{
		"log": {"level": "info"},
		"dns": {
			"servers": [{"tag": "dns-remote", "type": "udp", "server": "1.1.1.1", "detour": "proxy"}],
			"final": "dns-remote"
		},
		"inbounds": [
			{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 0}
		],
		"outbounds": [
			{
				"type": "vless",
				"tag": "proxy",
				"server": "198.51.100.10",
				"server_port": 443,
				"uuid": "11111111-2222-3333-4444-555555555555"
			},
			{"type": "direct", "tag": "direct"}
		],
		"route": {
			"rules": [
				{"action": "sniff"},
				{"protocol": "dns", "action": "hijack-dns"},
				{
					"ip_cidr": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"],
					"port": [53, 853],
					"action": "reject"
				},
				{
					"ip_cidr": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10", "127.0.0.0/8", "::1/128"],
					"action": "route",
					"outbound": "direct"
				}
			],
			"final": "proxy",
			"default_domain_resolver": "dns-remote"
		}
	}`)
	if err := Check(cfg); err != nil {
		t.Fatalf("Bypass LAN + Kill Switch sing-box config rejected by real sing-box Check(): %v", err)
	}
}

func TestBrokenOutboundReferenceRejectedBySingBox(t *testing.T) {
	broken := []byte(`{
		"outbounds": [
			{"type": "selector", "tag": "proxy", "outbounds": ["missing-outbound"]}
		],
		"route": {"final": "proxy"}
	}`)
	if err := Check(broken); err == nil {
		t.Fatal("expected real sing-box Check() to reject broken selector reference")
	}
}

func TestProviderRoutingFilteredXrayConfigValid(t *testing.T) {
	// Mirrors FilterXrayFullConfig output (use_provider_routing=false):
	// provider routing/dns/fakedns stripped, VLESS outbound preserved.
	filteredXray := `{
		"inbounds": [
			{
				"tag": "bridge-in",
				"listen": "127.0.0.1",
				"port": 0,
				"protocol": "socks",
				"settings": {"udp": true}
			}
		],
		"outbounds": [
			{
				"tag": "proxy",
				"protocol": "vless",
				"settings": {
					"vnext": [{
						"address": "198.51.100.10",
						"port": 443,
						"users": [{"id": "11111111-2222-3333-4444-555555555555", "encryption": "none"}]
					}]
				}
			}
		]
	}`
	inst, err := xray.CreateXrayInstance(filteredXray)
	if err != nil {
		t.Fatalf("filtered Xray config rejected by real xray-core CreateXrayInstance(): %v", err)
	}
	if err := inst.Close(); err != nil {
		t.Fatalf("close Xray instance: %v", err)
	}
}
