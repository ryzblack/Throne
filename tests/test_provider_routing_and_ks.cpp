#include "test_provider_routing_and_ks.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include "include/configs/ProviderRouting.h"
#include "include/database/SettingsSchema.h"
#include "include/database/SettingsValues.h"
#include "include/database/entities/RouteProfile.h"
#include "include/sys/KillSwitch.hpp"

namespace {
    QJsonObject parseObj(const char *json) {
        QJsonParseError err{};
        const auto doc = QJsonDocument::fromJson(QByteArray(json), &err);
        Q_ASSERT(err.error == QJsonParseError::NoError && doc.isObject());
        return doc.object();
    }
} // namespace

// T01: Backward compatibility & defaults of SettingsValues and SettingsSchema.
void ProviderRoutingAndKillSwitchTest::settingsDefaultsAndSchemaCompatibility() {
        Configs::SettingsValues defaults;
        QCOMPARE(defaults.kill_switch, false);
        QCOMPARE(defaults.use_provider_routing, true);

        const auto *rtKey = Configs::SettingsSchema::Find(QStringLiteral("use_provider_routing"));
        QVERIFY(rtKey != nullptr);
        QCOMPARE(rtKey->scope, Configs::SettingsSchema::Scope::Portable);
        QVERIFY((rtKey->effects & Configs::SettingsSchema::RestartRouting) != 0);
        QVERIFY((rtKey->effects & Configs::SettingsSchema::RestartProfile) != 0);

        const auto *ksKey = Configs::SettingsSchema::Find(QStringLiteral("kill_switch"));
        QVERIFY(ksKey != nullptr);
        QVERIFY((ksKey->effects & Configs::SettingsSchema::KillSwitch) != 0);

        // Simulate loading an old database (neither key present) -> defaults remain safe.
        Configs::SettingsValues loaded;
        QCOMPARE(loaded.kill_switch, false);
        QCOMPARE(loaded.use_provider_routing, true);

        // Round-trip serialization/parsing.
        loaded.use_provider_routing = false;
        loaded.kill_switch = true;
        QCOMPARE(Configs::SettingsSchema::Serialize(loaded, *rtKey), std::string("false"));
        QCOMPARE(Configs::SettingsSchema::Serialize(loaded, *ksKey), std::string("true"));

        Configs::SettingsValues parsed;
        Configs::SettingsSchema::Parse(parsed, *rtKey, QStringLiteral("false"));
        Configs::SettingsSchema::Parse(parsed, *ksKey, QStringLiteral("1"));
        QCOMPARE(parsed.use_provider_routing, false);
        QCOMPARE(parsed.kill_switch, true);
    }

    // T07/T08: Sing-box full config with provider routing/DNS -> proxy graph extracted, original untouched.
void ProviderRoutingAndKillSwitchTest::singBoxFullConfigExtractPreservesProxyAndOriginal() {
        const auto original = parseObj(R"({
            "inbounds": [{"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"]}],
            "dns": {
                "servers": [{"tag": "prov-dns", "type": "udp", "server": "1.1.1.1"}],
                "rules": [{"domain_suffix": ["ru"], "server": "prov-dns"}]
            },
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "vpn-main",
                    "server": "vpn.example.com",
                    "server_port": 443,
                    "uuid": "11111111-1111-1111-1111-111111111111",
                    "domain_resolver": "prov-dns",
                    "tls": {"enabled": true, "server_name": "vpn.example.com"}
                },
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"}
            ],
            "route": {
                "final": "vpn-main",
                "rules": [
                    {"rule_set": ["geosite-ru"], "outbound": "direct"},
                    {"geosite": ["category-ads"], "outbound": "block"}
                ],
                "rule_set": [{"type": "remote", "tag": "geosite-ru", "url": "https://example.com/ru.srs"}]
            }
        })");
        const auto originalCopy = original;

        const QJsonObject directResolver{{"server", "dns-direct"}, {"strategy", "prefer_ipv4"}};
        const auto graph = Configs::ProviderRouting::ExtractSingBoxProxyGraph(
            original, QStringLiteral("proxy"), QStringLiteral("provider-ob"), directResolver);

        QVERIFY2(graph.error.isEmpty(), qPrintable(graph.error));
        QCOMPARE(graph.hadProviderRouting, true);
        QCOMPARE(graph.primaryTag, QStringLiteral("proxy"));
        QCOMPARE(graph.outbounds.size(), 1);
        QCOMPARE(graph.endpoints.size(), 0);

        const auto ob = graph.outbounds.first().toObject();
        QCOMPARE(ob["tag"].toString(), QStringLiteral("proxy"));
        QCOMPARE(ob["type"].toString(), QStringLiteral("vless"));
        QCOMPARE(ob["server"].toString(), QStringLiteral("vpn.example.com"));
        QCOMPARE(ob["server_port"].toInt(), 443);
        QCOMPARE(ob["uuid"].toString(), QStringLiteral("11111111-1111-1111-1111-111111111111"));
        QCOMPARE(ob["tls"].toObject()["server_name"].toString(), QStringLiteral("vpn.example.com"));
        QCOMPARE(ob["domain_resolver"].toObject(), directResolver);

        // Original JSON object must remain completely unmodified.
        QCOMPARE(original, originalCopy);
    }

    // T07: Sing-box full config with selector group + direct/block members + detour chain.
void ProviderRoutingAndKillSwitchTest::singBoxSelectorStripsInfraAndRewritesDetour() {
        const auto original = parseObj(R"({
            "outbounds": [
                {"type": "selector", "tag": "select", "outbounds": ["direct", "node-exit", "block"], "default": "direct"},
                {"type": "vless", "tag": "node-exit", "server": "exit.example.com", "server_port": 443, "detour": "node-relay"},
                {"type": "trojan", "tag": "node-relay", "server": "relay.example.com", "server_port": 8443},
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"}
            ],
            "route": {"final": "select"}
        })");

        const auto graph = Configs::ProviderRouting::ExtractSingBoxProxyGraph(
            original, QStringLiteral("proxy"), QStringLiteral("provider-ob"), QJsonObject{});
        QVERIFY2(graph.error.isEmpty(), qPrintable(graph.error));
        QCOMPARE(graph.outbounds.size(), 3);
        QVERIFY(!graph.warnings.isEmpty());

        const auto sel = graph.outbounds[0].toObject();
        QCOMPARE(sel["tag"].toString(), QStringLiteral("proxy"));
        QCOMPARE(sel["outbounds"].toArray().size(), 1);
        const QString exitTag = sel["outbounds"].toArray()[0].toString();
        QCOMPARE(sel["default"].toString(), exitTag);

        const auto exitOb = graph.outbounds[1].toObject();
        const auto relayOb = graph.outbounds[2].toObject();
        QCOMPARE(exitOb["tag"].toString(), exitTag);
        QCOMPARE(exitOb["detour"].toString(), relayOb["tag"].toString());
        QVERIFY(exitTag != QStringLiteral("proxy") && relayOb["tag"].toString() != QStringLiteral("proxy"));
    }

    // T07: Sing-box whitelist config where route.final is direct, with a single unambiguous proxy outbound.
void ProviderRoutingAndKillSwitchTest::singBoxWhitelistDirectFinalResolvesProxy() {
        const auto original = parseObj(R"({
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "vless", "tag": "vpn", "server": "1.2.3.4", "server_port": 443}
            ],
            "route": {
                "final": "direct",
                "rules": [{"domain_suffix": ["blocked.org"], "outbound": "vpn"}]
            }
        })");

        const auto graph = Configs::ProviderRouting::ExtractSingBoxProxyGraph(
            original, QStringLiteral("proxy"), QStringLiteral("provider-ob"), QJsonObject{});
        QVERIFY2(graph.error.isEmpty(), qPrintable(graph.error));
        QCOMPARE(graph.outbounds.size(), 1);
        QCOMPARE(graph.outbounds[0].toObject()["type"].toString(), QStringLiteral("vless"));
        QCOMPARE(graph.outbounds[0].toObject()["tag"].toString(), QStringLiteral("proxy"));
    }

    // T09: Malformed, broken-ref, direct-only, and ambiguous sing-box configs fail explicitly.
void ProviderRoutingAndKillSwitchTest::singBoxErrorCasesNeverFallbackToDirect() {
        // Direct-only config.
        {
            const auto cfg = parseObj(R"({"outbounds": [{"type": "direct", "tag": "direct"}, {"type": "block", "tag": "block"}]})");
            const auto res = Configs::ProviderRouting::ExtractSingBoxProxyGraph(cfg, "proxy", "p", {});
            QVERIFY(!res.error.isEmpty());
        }
        // Broken route.final reference.
        {
            const auto cfg = parseObj(R"({
                "outbounds": [{"type": "vless", "tag": "vpn", "server": "1.1.1.1", "server_port": 443}],
                "route": {"final": "nonexistent"}
            })");
            const auto res = Configs::ProviderRouting::ExtractSingBoxProxyGraph(cfg, "proxy", "p", {});
            QVERIFY(!res.error.isEmpty());
        }
        // Broken detour reference.
        {
            const auto cfg = parseObj(R"({
                "outbounds": [{"type": "vless", "tag": "vpn", "server": "1.1.1.1", "server_port": 443, "detour": "missing-hop"}],
                "route": {"final": "vpn"}
            })");
            const auto res = Configs::ProviderRouting::ExtractSingBoxProxyGraph(cfg, "proxy", "p", {});
            QVERIFY(!res.error.isEmpty());
        }
        // Ambiguous multiple independent proxies with route.final = direct.
        {
            const auto cfg = parseObj(R"({
                "outbounds": [
                    {"type": "direct", "tag": "direct"},
                    {"type": "vless", "tag": "vpn-a", "server": "1.1.1.1", "server_port": 443},
                    {"type": "vless", "tag": "vpn-b", "server": "2.2.2.2", "server_port": 443}
                ],
                "route": {"final": "direct"}
            })");
            const auto res = Configs::ProviderRouting::ExtractSingBoxProxyGraph(cfg, "proxy", "p", {});
            QVERIFY(!res.error.isEmpty());
        }
    }

    // T07/T08/T09: Xray full config filtering, dialerProxy fragment preservation, and error handling.
void ProviderRoutingAndKillSwitchTest::xrayFullConfigFilteringAndSafety() {
        const auto original = parseObj(R"({
            "dns": {"servers": ["1.1.1.1", {"address": "77.88.8.8", "domains": ["geosite:ru"]}]},
            "fakedns": [{"ipPool": "198.18.0.0/15"}],
            "outbounds": [
                {"protocol": "freedom", "tag": "direct"},
                {
                    "protocol": "vless",
                    "tag": "proxy-vless",
                    "settings": {"vnext": [{"address": "vpn.example.com", "port": 443, "users": [{"id": "uuid-1"}]}]},
                    "streamSettings": {"network": "tcp", "security": "reality", "sockopt": {"dialerProxy": "frag"}}
                },
                {"protocol": "freedom", "tag": "frag", "settings": {"fragment": {"packets": "tlshello"}}},
                {"protocol": "blackhole", "tag": "block"}
            ],
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "rules": [
                    {"type": "field", "domain": ["geosite:ru"], "outboundTag": "direct"},
                    {"type": "field", "domain": ["geosite:category-ads"], "outboundTag": "block"},
                    {"type": "field", "network": "tcp,udp", "outboundTag": "proxy-vless"}
                ]
            }
        })");
        const auto originalCopy = original;

        // RT OFF, KS OFF: strips provider routing/dns/fakedns/direct/block, keeps proxy + fragment dialerProxy, puts proxy first.
        const auto rtOff = Configs::ProviderRouting::FilterXrayFullConfig(original, QStringLiteral("xray-full-in"), false, false);
        QVERIFY2(rtOff.error.isEmpty(), qPrintable(rtOff.error));
        QCOMPARE(rtOff.hadProviderRouting, true);
        QVERIFY(!rtOff.config.contains("dns"));
        QVERIFY(!rtOff.config.contains("fakedns"));
        const auto obs = rtOff.config["outbounds"].toArray();
        QCOMPARE(obs.size(), 2);
        QCOMPARE(obs[0].toObject()["tag"].toString(), QStringLiteral("proxy-vless"));
        QCOMPARE(obs[1].toObject()["tag"].toString(), QStringLiteral("frag"));
        const auto rules = rtOff.config["routing"].toObject()["rules"].toArray();
        QCOMPARE(rules.size(), 1);
        QCOMPARE(rules[0].toObject()["outboundTag"].toString(), QStringLiteral("proxy-vless"));
        QCOMPARE(rules[0].toObject()["inboundTag"].toArray()[0].toString(), QStringLiteral("xray-full-in"));
        QCOMPARE(original, originalCopy);

        // RT ON, KS OFF: untouched verbatim.
        const auto rtOn = Configs::ProviderRouting::FilterXrayFullConfig(original, QStringLiteral("xray-full-in"), true, false);
        QVERIFY2(rtOn.error.isEmpty(), qPrintable(rtOn.error));
        QCOMPARE(rtOn.config, original);

        // RT ON, KS ON (T11): direct rule rewritten to proxy-vless, outbounds[0] promoted to proxy, block rule kept, provider DNS stripped.
        const auto ksOnRtOn = Configs::ProviderRouting::FilterXrayFullConfig(original, QStringLiteral("xray-full-in"), true, true);
        QVERIFY2(ksOnRtOn.error.isEmpty(), qPrintable(ksOnRtOn.error));
        QVERIFY(!ksOnRtOn.config.contains("dns"));
        QCOMPARE(ksOnRtOn.config["outbounds"].toArray()[0].toObject()["tag"].toString(), QStringLiteral("proxy-vless"));
        const auto ksRules = ksOnRtOn.config["routing"].toObject()["rules"].toArray();
        QCOMPARE(ksRules[0].toObject()["outboundTag"].toString(), QStringLiteral("proxy-vless"));
        QCOMPARE(ksRules[1].toObject()["outboundTag"].toString(), QStringLiteral("block"));

        // Broken dialerProxy -> explicit error (T09).
        const auto broken = parseObj(R"({
            "outbounds": [
                {"protocol": "vless", "tag": "p", "streamSettings": {"sockopt": {"dialerProxy": "missing"}}}
            ]
        })");
        const auto brokenRes = Configs::ProviderRouting::FilterXrayFullConfig(broken, QStringLiteral("xray-full-in"), false, false);
        QVERIFY(!brokenRes.error.isEmpty());

        // Freedom-only Xray config -> explicit error (T09).
        const auto directOnly = parseObj(R"({"outbounds": [{"protocol": "freedom", "tag": "direct"}]})");
        const auto directOnlyRes = Configs::ProviderRouting::FilterXrayFullConfig(directOnly, QStringLiteral("xray-full-in"), false, false);
        QVERIFY(!directOnlyRes.error.isEmpty());
    }

    // T10 & T11: Subscription RouteProfile, local rules, raw routes, and all 4 KS x RT combinations.
void ProviderRoutingAndKillSwitchTest::routeProfileAllFourCombinations() {
        auto subProfile = std::make_shared<Configs::RouteProfile>();
        subProfile->id = 42;
        subProfile->source_gid = 7; // subscription-owned
        subProfile->defaultOutboundID = Configs::directID;

        auto providerDirect = std::make_shared<Configs::RouteRule>();
        providerDirect->name = QStringLiteral("provider-ru");
        providerDirect->remote = true;
        providerDirect->outboundID = Configs::directID;
        providerDirect->domain_suffix << QStringLiteral("ru");

        auto localDirect = std::make_shared<Configs::RouteRule>();
        localDirect->name = QStringLiteral("local-work");
        localDirect->remote = false;
        localDirect->outboundID = Configs::directID;
        localDirect->domain_suffix << QStringLiteral("corp.local");

        auto localBlock = std::make_shared<Configs::RouteRule>();
        localBlock->name = QStringLiteral("local-ads");
        localBlock->remote = false;
        localBlock->action = QStringLiteral("reject");
        localBlock->domain_suffix << QStringLiteral("ads.example");

        subProfile->Rules << providerDirect << localDirect << localBlock;

        // 1. KS=OFF, RT=ON: all rules and direct default preserved.
        {
            const auto eff = Configs::ProviderRouting::EffectiveRouteProfile(subProfile, true, false);
            QCOMPARE(eff->Rules.size(), 3);
            QCOMPARE(eff->Rules[0]->outboundID, Configs::directID);
            QCOMPARE(eff->Rules[1]->outboundID, Configs::directID);
            QCOMPARE(eff->defaultOutboundID, Configs::directID);
        }
        // 2. KS=OFF, RT=OFF: provider remote rule removed, local direct & block kept, provider direct default becomes proxyID.
        {
            const auto eff = Configs::ProviderRouting::EffectiveRouteProfile(subProfile, false, false);
            QCOMPARE(eff->Rules.size(), 2);
            QCOMPARE(eff->Rules[0]->name, QStringLiteral("local-work"));
            QCOMPARE(eff->Rules[0]->outboundID, Configs::directID);
            QCOMPARE(eff->Rules[1]->name, QStringLiteral("local-ads"));
            QCOMPARE(eff->defaultOutboundID, Configs::proxyID);
        }
        // 3. KS=ON, RT=ON: KS overrides direct rules & default to proxyID, reject preserved.
        {
            const auto eff = Configs::ProviderRouting::EffectiveRouteProfile(subProfile, true, true);
            QCOMPARE(eff->Rules.size(), 3);
            QCOMPARE(eff->Rules[0]->outboundID, Configs::proxyID);
            QCOMPARE(eff->Rules[1]->outboundID, Configs::proxyID);
            QCOMPARE(eff->Rules[2]->action, QStringLiteral("reject"));
            QCOMPARE(eff->defaultOutboundID, Configs::proxyID);
        }
        // 4. KS=ON, RT=OFF: provider remote rule stripped AND local direct rule overridden to proxyID.
        {
            const auto eff = Configs::ProviderRouting::EffectiveRouteProfile(subProfile, false, true);
            QCOMPARE(eff->Rules.size(), 2);
            QCOMPARE(eff->Rules[0]->name, QStringLiteral("local-work"));
            QCOMPARE(eff->Rules[0]->outboundID, Configs::proxyID);
            QCOMPARE(eff->Rules[1]->action, QStringLiteral("reject"));
            QCOMPARE(eff->defaultOutboundID, Configs::proxyID);
        }
        // Original stored RouteProfile must never be mutated.
        QCOMPARE(subProfile->Rules.size(), 3);
        QCOMPARE(subProfile->Rules[0]->outboundID, Configs::directID);
        QCOMPARE(subProfile->Rules[1]->outboundID, Configs::directID);
        QCOMPARE(subProfile->defaultOutboundID, Configs::directID);

        // Raw route with preventModifications + direct rules -> KS still overrides direct to proxy.
        auto rawProfile = std::make_shared<Configs::RouteProfile>();
        rawProfile->isRaw = true;
        rawProfile->preventModifications = true;
        rawProfile->rawRoute = QStringLiteral(R"({"rules":[{"domain":["example.com"],"outbound":"direct"},{"domain":["ad.com"],"action":"reject"}],"final":"direct"})");
        const auto rawEff = Configs::ProviderRouting::EffectiveRouteProfile(rawProfile, false, true);
        QVERIFY(rawEff != nullptr);
        const auto rawObj = QJsonDocument::fromJson(rawEff->rawRoute.toUtf8()).object();
        QCOMPARE(rawObj["final"].toString(), QStringLiteral("proxy"));
        QCOMPARE(rawObj["rules"].toArray()[0].toObject()["outbound"].toString(), QStringLiteral("proxy"));
        QCOMPARE(rawObj["rules"].toArray()[1].toObject()["action"].toString(), QStringLiteral("reject"));
    }

    // T11: EnforceKillSwitchOnSingBoxFullConfig strips non-loopback TUN exclusions, direct routes, and direct DNS.
void ProviderRoutingAndKillSwitchTest::singBoxFullConfigKillSwitchEnforcement() {
        const auto cfg = parseObj(R"({
            "inbounds": [{
                "type": "tun",
                "tag": "tun-in",
                "route_exclude_address": ["127.0.0.0/8", "192.168.0.0/16", "10.0.0.0/8", "::1/128", "fe80::/10"],
                "route_exclude_address_set": ["geoip-cn"]
            }],
            "dns": {
                "servers": [
                    {"tag": "dns-local", "type": "udp", "server": "192.168.1.1"},
                    {"tag": "dns-remote", "type": "https", "server": "1.1.1.1", "detour": "vpn"}
                ],
                "rules": [{"domain_suffix": ["ru"], "server": "dns-local"}],
                "final": "dns-local"
            },
            "outbounds": [
                {"type": "vless", "tag": "vpn", "server": "vpn.example.com", "server_port": 443},
                {"type": "direct", "tag": "direct"}
            ],
            "route": {
                "rules": [{"domain_suffix": ["ru"], "outbound": "direct"}],
                "final": "direct"
            }
        })");

        const auto res = Configs::ProviderRouting::EnforceKillSwitchOnSingBoxFullConfig(cfg);
        QVERIFY2(res.error.isEmpty(), qPrintable(res.error));
        QCOMPARE(res.modified, true);

        const auto tun = res.config["inbounds"].toArray()[0].toObject();
        QVERIFY(!tun.contains("route_exclude_address_set"));
        const auto excl = tun["route_exclude_address"].toArray();
        QCOMPARE(excl.size(), 2);
        QCOMPARE(excl[0].toString(), QStringLiteral("127.0.0.0/8"));
        QCOMPARE(excl[1].toString(), QStringLiteral("::1/128"));

        const auto route = res.config["route"].toObject();
        QCOMPARE(route["final"].toString(), QStringLiteral("vpn"));
        QCOMPARE(route["rules"].toArray()[0].toObject()["outbound"].toString(), QStringLiteral("vpn"));

        const auto dns = res.config["dns"].toObject();
        QCOMPARE(dns["final"].toString(), QStringLiteral("dns-remote"));
        QCOMPARE(dns["rules"].toArray()[0].toObject()["server"].toString(), QStringLiteral("dns-remote"));
    }

void ProviderRoutingAndKillSwitchTest::bypassLanCidrValidationAndKillSwitchFiltering() {
        // Required LAN ranges + sub-ranges + loopback must be accepted.
        for (const auto &cidr : {
                 QStringLiteral("10.0.0.0/8"),
                 QStringLiteral("10.20.30.0/24"),
                 QStringLiteral("172.16.0.0/12"),
                 QStringLiteral("172.16.5.1/32"),
                 QStringLiteral("192.168.0.0/16"),
                 QStringLiteral("192.168.1.10/32"),
                 QStringLiteral("169.254.0.0/16"),
                 QStringLiteral("fc00::/7"),
                 QStringLiteral("fd12:3456::/32"),
                 QStringLiteral("fe80::/10"),
                 QStringLiteral("127.0.0.0/8"),
                 QStringLiteral("::1/128"),
             }) {
            QVERIFY2(Configs::ProviderRouting::IsPrivateLanCidr(cidr), qPrintable("Expected private LAN CIDR: " + cidr));
        }

        // Public IPs and overly broad prefixes must be strictly rejected under Kill Switch.
        for (const auto &cidr : {
                 QStringLiteral("0.0.0.0/0"),
                 QStringLiteral("127.0.0.0/0"),
                 QStringLiteral("10.0.0.0/4"),
                 QStringLiteral("172.32.0.0/12"),
                 QStringLiteral("1.1.1.1/32"),
                 QStringLiteral("8.8.8.8/32"),
                 QStringLiteral("::/0"),
                 QStringLiteral("2001:db8::/32"),
                 QStringLiteral("not-a-cidr"),
             }) {
            QVERIFY2(!Configs::ProviderRouting::IsPrivateLanCidr(cidr), qPrintable("Expected non-LAN CIDR to be rejected: " + cidr));
        }

        const QStringList mixed = {
            QStringLiteral("10.0.0.0/8"),
            QStringLiteral("192.168.0.0/16"),
            QStringLiteral("8.8.8.8/32"),
            QStringLiteral("fc00::/7"),
            QStringLiteral("fe80::/10"),
            QStringLiteral("0.0.0.0/0"),
        };
        const auto noKs = Configs::ProviderRouting::FilterEffectiveLanCidrs(mixed, false);
        QVERIFY(noKs.contains(QStringLiteral("8.8.8.8/32")));
        const auto withKs = Configs::ProviderRouting::FilterEffectiveLanCidrs(mixed, true);
        QVERIFY(withKs.contains(QStringLiteral("10.0.0.0/8")));
        QVERIFY(withKs.contains(QStringLiteral("192.168.0.0/16")));
        QVERIFY(withKs.contains(QStringLiteral("fc00::/7")));
        QVERIFY(withKs.contains(QStringLiteral("fe80::/10")));
        QVERIFY(!withKs.contains(QStringLiteral("8.8.8.8/32")));
        QVERIFY(!withKs.contains(QStringLiteral("0.0.0.0/0")));

        // Verify schema restarts routing, TUN, and Kill Switch when Bypass LAN changes.
        const auto *bypassKey = Configs::SettingsSchema::Find(QStringLiteral("disable_private_range_bypass"));
        QVERIFY(bypassKey != nullptr);
        QVERIFY((bypassKey->effects & Configs::SettingsSchema::RestartTun) != 0);
        QVERIFY((bypassKey->effects & Configs::SettingsSchema::RestartRouting) != 0);
        QVERIFY((bypassKey->effects & Configs::SettingsSchema::KillSwitch) != 0);
    }

void ProviderRoutingAndKillSwitchTest::bypassLanMatrixWithKillSwitchAndProviderRouting() {
        // 1. EffectiveRouteProfile: under KS=on + allowLan=true, pure private direct rule must NOT be
        // inverted to proxy (which would hijack LAN), while public direct rules & final STILL go to proxy.
        auto profile = std::make_shared<Configs::RouteProfile>();
        profile->source_gid = 7;
        profile->defaultOutboundID = Configs::directID;

        auto lanDirect = std::make_shared<Configs::RouteRule>();
        lanDirect->name = QStringLiteral("local-lan");
        lanDirect->ip_is_private = true;
        lanDirect->outboundID = Configs::directID;

        auto publicDirect = std::make_shared<Configs::RouteRule>();
        publicDirect->name = QStringLiteral("local-public-direct");
        publicDirect->domain_suffix = {QStringLiteral("example.org")};
        publicDirect->outboundID = Configs::directID;

        auto remoteDirect = std::make_shared<Configs::RouteRule>();
        remoteDirect->name = QStringLiteral("provider-rule");
        remoteDirect->remote = true;
        remoteDirect->domain_suffix = {QStringLiteral("provider.example")};
        remoteDirect->outboundID = Configs::directID;

        profile->Rules = {lanDirect, publicDirect, remoteDirect};

        const auto effKsLanRtOff = Configs::ProviderRouting::EffectiveRouteProfile(profile, false, true, nullptr, true);
        QVERIFY(effKsLanRtOff != nullptr);
        QCOMPARE(effKsLanRtOff->defaultOutboundID, Configs::proxyID);
        QCOMPARE(effKsLanRtOff->Rules.size(), 2); // remote provider rule stripped
        QCOMPARE(effKsLanRtOff->Rules[0]->disabled, true); // private direct disabled instead of inverted to proxy
        QCOMPARE(effKsLanRtOff->Rules[0]->outboundID, Configs::directID);
        QCOMPARE(effKsLanRtOff->Rules[1]->outboundID, Configs::proxyID); // public direct rewritten to proxy

        // Under KS=on + allowLan=false, private direct rule IS rewritten to proxy.
        const auto effKsNoLan = Configs::ProviderRouting::EffectiveRouteProfile(profile, false, true, nullptr, false);
        QCOMPARE(effKsNoLan->Rules[0]->disabled, false);
        QCOMPARE(effKsNoLan->Rules[0]->outboundID, Configs::proxyID);

        // 2. EnforceKillSwitchOnSingBoxFullConfig with allowLan=true keeps private LAN exclusions,
        // strips public exclusions, injects LAN DNS port 53/853 reject guard BEFORE LAN direct rule,
        // keeps provider direct rules rewritten to VPN, and preserves original JSON untouched.
        const auto cfg = parseObj(R"({
            "dns": {
                "servers": [
                    {"tag": "dns-remote", "type": "https", "server": "1.1.1.1", "detour": "vpn"},
                    {"tag": "dns-direct", "type": "udp", "server": "192.168.1.1"}
                ],
                "rules": [{"domain_suffix": ["local"], "server": "dns-direct"}],
                "final": "dns-direct"
            },
            "inbounds": [
                {
                    "type": "tun",
                    "tag": "tun-in",
                    "route_exclude_address": ["127.0.0.0/8", "192.168.0.0/16", "8.8.8.8/32"],
                    "route_exclude_address_set": ["geoip-private"]
                }
            ],
            "outbounds": [
                {"type": "vless", "tag": "vpn", "server": "vpn.example.com", "server_port": 443},
                {"type": "direct", "tag": "direct"}
            ],
            "route": {
                "rules": [
                    {"action": "sniff"},
                    {"protocol": "dns", "action": "hijack-dns"},
                    {"domain_suffix": ["ru"], "outbound": "direct"}
                ],
                "final": "direct"
            }
        })");
        const auto originalSnapshot = cfg;

        const QStringList configuredRanges = {
            QStringLiteral("10.0.0.0/8"),
            QStringLiteral("172.16.0.0/12"),
            QStringLiteral("192.168.0.0/16"),
            QStringLiteral("169.254.0.0/16"),
            QStringLiteral("fc00::/7"),
            QStringLiteral("fe80::/10"),
            QStringLiteral("1.1.1.1/32"),
        };
        const auto res = Configs::ProviderRouting::EnforceKillSwitchOnSingBoxFullConfig(cfg, true, configuredRanges);
        QVERIFY2(res.error.isEmpty(), qPrintable(res.error));
        QCOMPARE(cfg, originalSnapshot); // Original JSON never modified!

        const auto tun = res.config["inbounds"].toArray()[0].toObject();
        QVERIFY(!tun.contains("route_exclude_address_set"));
        QStringList exclList;
        for (const auto &v : tun["route_exclude_address"].toArray()) exclList << v.toString();
        QVERIFY(exclList.contains(QStringLiteral("127.0.0.0/8")));
        QVERIFY(exclList.contains(QStringLiteral("10.0.0.0/8")));
        QVERIFY(exclList.contains(QStringLiteral("172.16.0.0/12")));
        QVERIFY(exclList.contains(QStringLiteral("192.168.0.0/16")));
        QVERIFY(exclList.contains(QStringLiteral("169.254.0.0/16")));
        QVERIFY(exclList.contains(QStringLiteral("fc00::/7")));
        QVERIFY(exclList.contains(QStringLiteral("fe80::/10")));
        QVERIFY(!exclList.contains(QStringLiteral("8.8.8.8/32")));
        QVERIFY(!exclList.contains(QStringLiteral("1.1.1.1/32")));

        const auto route = res.config["route"].toObject();
        QCOMPARE(route["final"].toString(), QStringLiteral("vpn"));
        const auto rules = route["rules"].toArray();
        // Order: [0] sniff, [1] hijack-dns, [2] LAN DNS reject (53,853), [3] LAN direct, [4] rewritten provider rule -> vpn
        QCOMPARE(rules.size(), 5);
        QCOMPARE(rules[0].toObject()["action"].toString(), QStringLiteral("sniff"));
        QCOMPARE(rules[1].toObject()["action"].toString(), QStringLiteral("hijack-dns"));
        QCOMPARE(rules[2].toObject()["action"].toString(), QStringLiteral("reject"));
        QCOMPARE(rules[2].toObject()["port"].toArray(), (QJsonArray{53, 853}));
        QCOMPARE(rules[3].toObject()["outbound"].toString(), QStringLiteral("direct"));
        QCOMPARE(rules[4].toObject()["outbound"].toString(), QStringLiteral("vpn"));

        // DNS must still stay on proxy DNS (zero DNS leaks!).
        const auto dns = res.config["dns"].toObject();
        QCOMPARE(dns["final"].toString(), QStringLiteral("dns-remote"));
        QCOMPARE(dns["rules"].toArray()[0].toObject()["server"].toString(), QStringLiteral("dns-remote"));
    }

    // T05: KillSwitch 6-state effective lifecycle & honest OS state reporting.
void ProviderRoutingAndKillSwitchTest::killSwitchEffectiveStateTransitions() {
        using S = Sys::KillSwitch::State;
        using E = Sys::KillSwitch::EffectiveState;

        QCOMPARE(Sys::KillSwitch::ComputeEffectiveState(S::Disabled, false, false, false), E::Disabled);
        // Orphaned persistent OS rules while setting is off -> must report Blocked, never Disabled!
        QCOMPARE(Sys::KillSwitch::ComputeEffectiveState(S::Disabled, false, true, false), E::Blocked);
        QCOMPARE(Sys::KillSwitch::ComputeEffectiveState(S::Arming, false, false, false), E::Arming);
        QCOMPARE(Sys::KillSwitch::ComputeEffectiveState(S::Armed, false, false, false), E::Blocked);
        QCOMPARE(Sys::KillSwitch::ComputeEffectiveState(S::Armed, true, false, false), E::Protected);
        QCOMPARE(Sys::KillSwitch::ComputeEffectiveState(S::Disarming, false, false, false), E::Disarming);
        // Failure must NEVER show Protected even if tunnelActive flag were stale true!
        QCOMPARE(Sys::KillSwitch::ComputeEffectiveState(S::Failed, true, false, false), E::Error);
        QCOMPARE(Sys::KillSwitch::ComputeEffectiveState(S::Failed, false, false, true), E::Blocked);

        QCOMPARE(QString::fromLatin1(Sys::KillSwitch::EffectiveStateName(E::Disabled)), QStringLiteral("disabled"));
        QCOMPARE(QString::fromLatin1(Sys::KillSwitch::EffectiveStateName(E::Arming)), QStringLiteral("arming"));
        QCOMPARE(QString::fromLatin1(Sys::KillSwitch::EffectiveStateName(E::Blocked)), QStringLiteral("blocked"));
        QCOMPARE(QString::fromLatin1(Sys::KillSwitch::EffectiveStateName(E::Protected)), QStringLiteral("protected"));
        QCOMPARE(QString::fromLatin1(Sys::KillSwitch::EffectiveStateName(E::Disarming)), QStringLiteral("disarming"));
        QCOMPARE(QString::fromLatin1(Sys::KillSwitch::EffectiveStateName(E::Error)), QStringLiteral("error"));

        QVERIFY(!Sys::KillSwitch::EmergencyRecoveryHint().isEmpty());
        QVERIFY(Sys::KillSwitch::EmergencyRecoveryHint().contains(QStringLiteral("--guard-disarm")));
}

QTEST_MAIN(ProviderRoutingAndKillSwitchTest)
