#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>

#include <memory>

namespace Configs {
    class RouteProfile;

    // Pure, non-destructive filtering of provider routing rules and strict Kill Switch
    // egress enforcement. None of these helpers mutate stored profiles or database rows.
    namespace ProviderRouting {
        struct SingBoxProxyGraph {
            QJsonArray outbounds;
            QJsonArray endpoints;
            QString primaryTag;
            QString error;
            QStringList warnings;
            bool hadProviderRouting = false;
        };

        struct SingBoxConfigResult {
            QJsonObject config;
            QString error;
            QStringList warnings;
            bool modified = false;
        };

        struct XrayConfigResult {
            QJsonObject config;
            QString error;
            QStringList warnings;
            bool hadProviderRouting = false;
            bool modified = false;
        };

        // Extracts the VPN proxy outbound/endpoint graph from a provider sing-box full JSON config
        // so Throne can wrap it with its own local inbounds, DNS, and routing profile.
        // Returns an error instead of falling back to direct if no unambiguous proxy outbound exists
        // or if internal detour/group references are broken.
        SingBoxProxyGraph ExtractSingBoxProxyGraph(const QJsonObject &original,
                                                   const QString &targetPrimaryTag,
                                                   const QString &tagPrefix,
                                                   const QJsonObject &directDomainResolver);

        // Enforces strict Kill Switch invariants on a sing-box full config when provider routing
        // stays enabled (rewrites direct route rules / final / non-loopback TUN exclusions so user
        // traffic cannot bypass the VPN tunnel). When allowLan is true, private LAN ranges stay
        // directly reachable while LAN DNS (ports 53/853) and all external traffic remain blocked.
        SingBoxConfigResult EnforceKillSwitchOnSingBoxFullConfig(const QJsonObject &original,
                                                                 bool allowLan = false,
                                                                 const QStringList &lanCidrs = {});

        // Filters provider routing/DNS from an Xray full JSON config when useProviderRouting is false,
        // or enforces strict Kill Switch (no direct/freedom bypass) when strictKillSwitch is true.
        XrayConfigResult FilterXrayFullConfig(const QJsonObject &original,
                                              const QString &bridgeInboundTag,
                                              bool useProviderRouting,
                                              bool strictKillSwitch);

        // Returns a working copy of a RouteProfile with provider/remote rules stripped when
        // useProviderRouting is false, and direct egress overridden to proxy when strictKillSwitch
        // is true (preserving private-only LAN rules from being inverted to proxy when allowLan is true).
        // Never mutates the input profile.
        std::shared_ptr<RouteProfile> EffectiveRouteProfile(const std::shared_ptr<RouteProfile> &profile,
                                                            bool useProviderRouting,
                                                            bool strictKillSwitch,
                                                            QString *error = nullptr,
                                                            bool allowLan = false);

        // Rewrites direct/l3-direct outbound references in a raw sing-box route JSON object to
        // proxy when strict Kill Switch is enabled.
        QJsonObject EnforceKillSwitchOnRawRoute(const QJsonObject &rawRoute);

        // Returns true if a RouteProfile originates from a subscription provider.
        bool IsProviderRouteProfile(const RouteProfile &profile);

        // Returns true if cidr is a valid IPv4/IPv6 CIDR strictly contained within standard
        // private/LAN, link-local, loopback, or multicast address space (never public internet).
        bool IsPrivateLanCidr(const QString &cidr);

        // Normalizes configured LAN/private CIDR entries; under strictKillSwitch, drops any
        // non-private/public CIDR so external traffic can never bypass Kill Switch.
        QStringList FilterEffectiveLanCidrs(const QStringList &configuredRanges, bool strictKillSwitch);
    } // namespace ProviderRouting
} // namespace Configs
