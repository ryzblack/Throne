#include "include/configs/ProviderRouting.h"

#include "include/configs/common/xrayStreamSetting.h"
#include "include/database/entities/RouteProfile.h"
#include "include/global/Utils.hpp"

#include <QCoreApplication>
#include <QHash>
#include <QHostAddress>
#include <QJsonDocument>
#include <QSet>

#include <algorithm>

namespace Configs::ProviderRouting {
    namespace {
        QStringList keysNamed(const QJsonObject &obj, QLatin1String name) {
            QStringList matched;
            for (auto it = obj.constBegin(); it != obj.constEnd(); ++it) {
                if (it.key().compare(name, Qt::CaseInsensitive) == 0) matched << it.key();
            }
            return matched;
        }

        QJsonValue valueNamed(const QJsonObject &obj, QLatin1String name) {
            const auto keys = keysNamed(obj, name);
            return keys.isEmpty() ? QJsonValue(QJsonValue::Undefined) : obj.value(keys.first());
        }

        void removeAllNamed(QJsonObject &obj, QLatin1String name) {
            for (const auto &key : keysNamed(obj, name)) obj.remove(key);
        }

        bool isSingBoxInfraType(const QString &type) {
            const auto lower = type.trimmed().toLower();
            return lower == QLatin1String("direct") || lower == QLatin1String("block") || lower == QLatin1String("dns");
        }

        bool isSingBoxDirectType(const QString &type) {
            return type.trimmed().toLower() == QLatin1String("direct");
        }

        bool isSingBoxGroupType(const QString &type) {
            const auto lower = type.trimmed().toLower();
            return lower == QLatin1String("selector") || lower == QLatin1String("urltest");
        }

        bool isXrayInfraProtocol(const QString &protocol) {
            const auto lower = protocol.trimmed().toLower();
            return lower == QLatin1String("freedom") || lower == QLatin1String("direct")
                   || lower == QLatin1String("blackhole") || lower == QLatin1String("block")
                   || lower == QLatin1String("dns") || lower == QLatin1String("loopback");
        }

        bool isXrayDirectProtocol(const QString &protocol) {
            const auto lower = protocol.trimmed().toLower();
            return lower == QLatin1String("freedom") || lower == QLatin1String("direct");
        }

        bool isSubnetContainedIn(const QHostAddress &addr, int prefixLen, const char *parentCidr) {
            const auto parent = QHostAddress::parseSubnet(QLatin1String(parentCidr));
            if (parent.second < 0 || prefixLen < parent.second) return false;
            if (addr.protocol() != parent.first.protocol()) return false;
            return addr.isInSubnet(parent.first, parent.second);
        }

        bool isLoopbackCidr(const QString &cidr) {
            const auto trimmed = cidr.trimmed();
            if (trimmed.isEmpty()) return false;
            const auto parsed = QHostAddress::parseSubnet(trimmed);
            if (parsed.second < 0) return false;
            return isSubnetContainedIn(parsed.first, parsed.second, "127.0.0.0/8")
                   || isSubnetContainedIn(parsed.first, parsed.second, "::1/128");
        }

        QString normalizeCidrEntry(const QString &raw) {
            const auto trimmed = raw.trimmed();
            if (trimmed.isEmpty()) return {};
            const auto parsed = QHostAddress::parseSubnet(trimmed);
            if (parsed.second < 0 || parsed.first.isNull()) return {};
            if (trimmed.contains(u'/')) {
                return QStringLiteral("%1/%2").arg(parsed.first.toString()).arg(parsed.second);
            }
            const int bits = parsed.first.protocol() == QAbstractSocket::IPv6Protocol ? 128 : 32;
            return QStringLiteral("%1/%2").arg(parsed.first.toString()).arg(bits);
        }

        bool isPrivateOnlyDirectRule(const RouteRule &rule) {
            if (rule.invert) return false;
            if (!rule.domain.isEmpty() || !rule.domain_suffix.isEmpty() || !rule.domain_keyword.isEmpty()
                || !rule.domain_regex.isEmpty() || !rule.rule_set.isEmpty()) {
                return false;
            }
            if (!rule.ip_is_private && rule.ip_cidr.isEmpty()) return false;
            for (const auto &cidr : rule.ip_cidr) {
                if (!IsPrivateLanCidr(cidr)) return false;
            }
            return true;
        }

        QStringList defaultStrictLanCidrs() {
            return {
                QStringLiteral("10.0.0.0/8"),
                QStringLiteral("172.16.0.0/12"),
                QStringLiteral("192.168.0.0/16"),
                QStringLiteral("169.254.0.0/16"),
                QStringLiteral("fc00::/7"),
                QStringLiteral("fe80::/10"),
            };
        }

        struct SingBoxNode {
            QString tag;
            QString type;
            bool isEndpoint = false;
            QJsonObject object;
        };

        struct SingBoxGraphIndex {
            QList<SingBoxNode> nodes;
            QHash<QString, qsizetype> byTag;
            QString error;
        };

        SingBoxGraphIndex indexSingBoxNodes(const QJsonObject &root) {
            SingBoxGraphIndex idx;
            const auto readList = [&](QLatin1String keyName, bool isEndpoint) -> bool {
                const auto val = valueNamed(root, keyName);
                if (val.isUndefined() || val.isNull()) return true;
                if (!val.isArray()) {
                    idx.error = QCoreApplication::translate("Validation", "\"%1\" must be a JSON array.").arg(keyName);
                    return false;
                }
                const auto arr = val.toArray();
                for (qsizetype i = 0; i < arr.size(); ++i) {
                    if (!arr[i].isObject()) {
                        idx.error = QCoreApplication::translate("Validation", "\"%1[%2]\" must be a JSON object.").arg(keyName).arg(i);
                        return false;
                    }
                    const auto obj = arr[i].toObject();
                    const auto type = valueNamed(obj, QLatin1String("type")).toString().trimmed();
                    if (type.isEmpty()) {
                        idx.error = QCoreApplication::translate("Validation", "\"%1[%2]\" is missing a \"type\" field.").arg(keyName).arg(i);
                        return false;
                    }
                    const auto tag = valueNamed(obj, QLatin1String("tag")).toString();
                    if (!tag.isEmpty() && idx.byTag.contains(tag)) {
                        idx.error = QCoreApplication::translate("Validation", "Duplicate outbound/endpoint tag \"%1\" in provider configuration.").arg(tag);
                        return false;
                    }
                    const qsizetype pos = idx.nodes.size();
                    idx.nodes.append(SingBoxNode{tag, type, isEndpoint, obj});
                    if (!tag.isEmpty()) idx.byTag.insert(tag, pos);
                }
                return true;
            };
            if (!readList(QLatin1String("outbounds"), false)) return idx;
            if (!readList(QLatin1String("endpoints"), true)) return idx;
            return idx;
        }

        // Checks whether node at `pos` can reach at least one concrete non-infra proxy outbound/endpoint.
        bool singBoxNodeReachesProxy(const SingBoxGraphIndex &idx, qsizetype pos, QSet<qsizetype> &visiting) {
            if (pos < 0 || pos >= idx.nodes.size()) return false;
            if (visiting.contains(pos)) return false;
            const auto &node = idx.nodes[pos];
            if (isSingBoxInfraType(node.type)) return false;
            if (!isSingBoxGroupType(node.type)) return true;
            visiting.insert(pos);
            const auto members = valueNamed(node.object, QLatin1String("outbounds")).toArray();
            bool reaches = false;
            for (const auto &member : members) {
                const auto memberTag = member.toString();
                if (!idx.byTag.contains(memberTag)) continue;
                if (singBoxNodeReachesProxy(idx, idx.byTag.value(memberTag), visiting)) {
                    reaches = true;
                    break;
                }
            }
            visiting.remove(pos);
            return reaches;
        }

        // Resolves the primary VPN proxy node index, returning -1 and setting error on ambiguity or absence.
        qsizetype resolveSingBoxPrimary(const SingBoxGraphIndex &idx, const QJsonObject &root, QString &error) {
            const auto routeVal = valueNamed(root, QLatin1String("route"));
            const auto routeObj = routeVal.isObject() ? routeVal.toObject() : QJsonObject{};
            const auto finalTag = valueNamed(routeObj, QLatin1String("final")).toString();

            if (!finalTag.isEmpty()) {
                if (!idx.byTag.contains(finalTag)) {
                    error = QCoreApplication::translate("Validation",
                        "Provider configuration route.final references unknown outbound \"%1\".").arg(finalTag);
                    return -1;
                }
                const qsizetype finalPos = idx.byTag.value(finalTag);
                QSet<qsizetype> visiting;
                if (singBoxNodeReachesProxy(idx, finalPos, visiting)) {
                    return finalPos;
                }
                // Whitelist-style config where route.final is direct/block: try to identify an unambiguous proxy target below.
            }

            // Collect all non-infra proxy nodes (groups that reach a proxy + concrete proxy outbounds/endpoints).
            QList<qsizetype> proxyGroups;
            QList<qsizetype> concreteProxies;
            QSet<QString> referencedAsChild;
            for (const auto &node : idx.nodes) {
                if (const auto detour = valueNamed(node.object, QLatin1String("detour")).toString(); !detour.isEmpty()) {
                    referencedAsChild.insert(detour);
                }
                if (isSingBoxGroupType(node.type)) {
                    for (const auto &m : valueNamed(node.object, QLatin1String("outbounds")).toArray()) {
                        referencedAsChild.insert(m.toString());
                    }
                }
            }

            for (qsizetype i = 0; i < idx.nodes.size(); ++i) {
                const auto &node = idx.nodes[i];
                if (isSingBoxInfraType(node.type)) continue;
                if (isSingBoxGroupType(node.type)) {
                    QSet<qsizetype> visiting;
                    if (singBoxNodeReachesProxy(idx, i, visiting)) proxyGroups << i;
                } else {
                    concreteProxies << i;
                }
            }

            if (proxyGroups.isEmpty() && concreteProxies.isEmpty()) {
                error = QCoreApplication::translate("Validation",
                    "Provider configuration contains no VPN proxy outbound; refusing to fall back to direct egress.");
                return -1;
            }

            // Prefer a single top-level proxy group (selector/urltest) not nested inside another group.
            QList<qsizetype> topGroups;
            for (const qsizetype pos : proxyGroups) {
                if (idx.nodes[pos].tag.isEmpty() || !referencedAsChild.contains(idx.nodes[pos].tag)) topGroups << pos;
            }
            if (topGroups.size() == 1) return topGroups.first();

            // Next, check if provider routing rules point to a single unambiguous proxy outbound/group.
            QList<qsizetype> ruleProxyTargets;
            for (const auto &ruleVal : valueNamed(routeObj, QLatin1String("rules")).toArray()) {
                if (!ruleVal.isObject()) continue;
                const auto outTag = valueNamed(ruleVal.toObject(), QLatin1String("outbound")).toString();
                if (outTag.isEmpty() || !idx.byTag.contains(outTag)) continue;
                const qsizetype pos = idx.byTag.value(outTag);
                QSet<qsizetype> visiting;
                if (singBoxNodeReachesProxy(idx, pos, visiting) && !ruleProxyTargets.contains(pos)) {
                    ruleProxyTargets << pos;
                }
            }
            if (ruleProxyTargets.size() == 1) return ruleProxyTargets.first();

            // Next, check top-level concrete proxies (not merely detour hops or group members).
            QList<qsizetype> topConcrete;
            for (const qsizetype pos : concreteProxies) {
                if (idx.nodes[pos].tag.isEmpty() || !referencedAsChild.contains(idx.nodes[pos].tag)) topConcrete << pos;
            }
            if (topConcrete.size() == 1) return topConcrete.first();
            if (concreteProxies.size() == 1) return concreteProxies.first();

            // If route.final was absent and the very first outbound is a concrete proxy or proxy group (sing-box default egress),
            // only trust it when there is no competing top-level group/proxy ambiguity.
            if (finalTag.isEmpty() && !idx.nodes.isEmpty()) {
                QSet<qsizetype> visiting;
                if (singBoxNodeReachesProxy(idx, 0, visiting) && topGroups.size() <= 1 && topConcrete.size() <= 1) {
                    return 0;
                }
            }

            error = QCoreApplication::translate("Validation",
                "Cannot reliably separate provider routing: configuration defines multiple independent proxy outbounds without a single default proxy.");
            return -1;
        }

        // Collects transitive closure of required sing-box nodes starting from `primaryPos`.
        bool collectSingBoxClosure(const SingBoxGraphIndex &idx, qsizetype pos, QSet<qsizetype> &visited,
                                   QList<qsizetype> &order, QString &error, QStringList &warnings) {
            if (visited.contains(pos)) return true;
            visited.insert(pos);
            order << pos;

            const auto &node = idx.nodes[pos];
            if (const auto detour = valueNamed(node.object, QLatin1String("detour")).toString(); !detour.isEmpty()) {
                if (!idx.byTag.contains(detour)) {
                    error = QCoreApplication::translate("Validation",
                        "Outbound \"%1\" references missing detour \"%2\".").arg(node.tag, detour);
                    return false;
                }
                const qsizetype detourPos = idx.byTag.value(detour);
                if (!isSingBoxInfraType(idx.nodes[detourPos].type)) {
                    if (!collectSingBoxClosure(idx, detourPos, visited, order, error, warnings)) return false;
                } else if (!isSingBoxDirectType(idx.nodes[detourPos].type)) {
                    error = QCoreApplication::translate("Validation",
                        "Outbound \"%1\" detours through non-proxy outbound \"%2\".").arg(node.tag, detour);
                    return false;
                }
            }

            if (isSingBoxGroupType(node.type)) {
                const auto membersVal = valueNamed(node.object, QLatin1String("outbounds"));
                if (!membersVal.isArray() || membersVal.toArray().isEmpty()) {
                    error = QCoreApplication::translate("Validation",
                        "Proxy group \"%1\" has no member outbounds.").arg(node.tag);
                    return false;
                }
                int keptMembers = 0;
                for (const auto &memberVal : membersVal.toArray()) {
                    const auto memberTag = memberVal.toString();
                    if (!idx.byTag.contains(memberTag)) {
                        error = QCoreApplication::translate("Validation",
                            "Proxy group \"%1\" references unknown outbound \"%2\".").arg(node.tag, memberTag);
                        return false;
                    }
                    const qsizetype memberPos = idx.byTag.value(memberTag);
                    if (isSingBoxInfraType(idx.nodes[memberPos].type)) {
                        warnings << QCoreApplication::translate("Validation",
                            "Removed provider non-proxy member \"%1\" from group \"%2\".").arg(memberTag, node.tag);
                        continue;
                    }
                    ++keptMembers;
                    if (!collectSingBoxClosure(idx, memberPos, visited, order, error, warnings)) return false;
                }
                if (keptMembers == 0) {
                    error = QCoreApplication::translate("Validation",
                        "Proxy group \"%1\" contains no VPN proxy outbounds after stripping provider policy.").arg(node.tag);
                    return false;
                }
            }
            return true;
        }

        // Xray helper: collect balancer selector prefixes.
        QStringList xrayBalancerSelectors(const QJsonObject &balancer) {
            QStringList selectors;
            const auto val = valueNamed(balancer, QLatin1String("selector"));
            if (val.isString()) {
                for (const auto &part : val.toString().split(u',', Qt::SkipEmptyParts)) {
                    if (!part.trimmed().isEmpty()) selectors << part.trimmed();
                }
            } else if (val.isArray()) {
                for (const auto &item : val.toArray()) {
                    if (item.isString() && !item.toString().trimmed().isEmpty()) selectors << item.toString().trimmed();
                }
            }
            return selectors;
        }

        // Returns true if an Xray balancer matches at least one proxy outbound and zero infra outbounds.
        bool isSafeXrayProxyBalancer(const QJsonObject &balancer, const QJsonArray &outbounds, QList<qsizetype> &matchedIndices) {
            matchedIndices.clear();
            const auto selectors = xrayBalancerSelectors(balancer);
            if (selectors.isEmpty()) return false;
            for (qsizetype i = 0; i < outbounds.size(); ++i) {
                const auto ob = outbounds[i].toObject();
                const auto tag = valueNamed(ob, QLatin1String("tag")).toString();
                if (tag.isEmpty()) continue;
                const bool matched = std::any_of(selectors.cbegin(), selectors.cend(),
                    [&tag](const QString &prefix) { return tag.startsWith(prefix); });
                if (!matched) continue;
                const auto proto = valueNamed(ob, QLatin1String("protocol")).toString();
                if (isXrayInfraProtocol(proto)) return false;
                matchedIndices << i;
            }
            return !matchedIndices.isEmpty();
        }

        bool collectXrayDialerClosure(const QJsonArray &outbounds, const QHash<QString, qsizetype> &byTag,
                                      qsizetype pos, QSet<qsizetype> &visited, QList<qsizetype> &order, QString &error) {
            if (visited.contains(pos)) return true;
            visited.insert(pos);
            order << pos;

            const auto ob = outbounds[pos].toObject();
            const auto tag = valueNamed(ob, QLatin1String("tag")).toString();
            QStringList dialers = XrayDialerProxyTags(ob);
            if (const auto psVal = valueNamed(ob, QLatin1String("proxySettings")); psVal.isObject()) {
                if (const auto psTag = valueNamed(psVal.toObject(), QLatin1String("tag")).toString(); !psTag.isEmpty()) {
                    if (!dialers.contains(psTag)) dialers << psTag;
                }
            }
            for (const auto &nextTag : std::as_const(dialers)) {
                if (nextTag == tag) continue;
                if (!byTag.contains(nextTag)) {
                    error = QCoreApplication::translate("Validation",
                        "Xray outbound \"%1\" references missing dialerProxy \"%2\".").arg(tag, nextTag);
                    return false;
                }
                if (!collectXrayDialerClosure(outbounds, byTag, byTag.value(nextTag), visited, order, error)) {
                    return false;
                }
            }
            return true;
        }
    } // namespace

    SingBoxProxyGraph ExtractSingBoxProxyGraph(const QJsonObject &original,
                                               const QString &targetPrimaryTag,
                                               const QString &tagPrefix,
                                               const QJsonObject &directDomainResolver) {
        SingBoxProxyGraph result;
        if (original.isEmpty()) {
            result.error = QCoreApplication::translate("Validation", "Provider sing-box configuration is empty or not valid JSON.");
            return result;
        }
        result.hadProviderRouting = !valueNamed(original, QLatin1String("route")).isUndefined()
                                    || !valueNamed(original, QLatin1String("dns")).isUndefined();

        const auto idx = indexSingBoxNodes(original);
        if (!idx.error.isEmpty()) {
            result.error = idx.error;
            return result;
        }
        if (idx.nodes.isEmpty()) {
            result.error = QCoreApplication::translate("Validation", "Provider sing-box configuration has no outbounds or endpoints.");
            return result;
        }

        const qsizetype primaryPos = resolveSingBoxPrimary(idx, original, result.error);
        if (primaryPos < 0) return result;

        QSet<qsizetype> visited;
        QList<qsizetype> order;
        if (!collectSingBoxClosure(idx, primaryPos, visited, order, result.error, result.warnings)) {
            return result;
        }

        // Build deterministic tag rename map so provider tags cannot collide with Throne tags.
        QHash<QString, QString> renameMap;
        QHash<qsizetype, QString> tagByPos;
        int auxIndex = 0;
        for (const qsizetype pos : order) {
            const QString newTag = (pos == primaryPos) ? targetPrimaryTag : QStringLiteral("%1-%2").arg(tagPrefix).arg(auxIndex++);
            tagByPos.insert(pos, newTag);
            if (!idx.nodes[pos].tag.isEmpty()) {
                renameMap.insert(idx.nodes[pos].tag, newTag);
            }
        }

        for (const qsizetype pos : order) {
            const auto &node = idx.nodes[pos];
            QJsonObject obj = node.object;

            removeAllNamed(obj, QLatin1String("tag"));
            obj.insert(QStringLiteral("tag"), tagByPos.value(pos));

            // Rewrite detour reference (drop detour to direct because sing-box dials direct by default).
            if (const auto detour = valueNamed(obj, QLatin1String("detour")).toString(); !detour.isEmpty()) {
                removeAllNamed(obj, QLatin1String("detour"));
                if (renameMap.contains(detour)) {
                    obj.insert(QStringLiteral("detour"), renameMap.value(detour));
                }
            }

            // Replace provider domain_resolver that may name a stripped provider DNS tag.
            if (!valueNamed(obj, QLatin1String("domain_resolver")).isUndefined()) {
                removeAllNamed(obj, QLatin1String("domain_resolver"));
                if (!directDomainResolver.isEmpty()) {
                    obj.insert(QStringLiteral("domain_resolver"), directDomainResolver);
                }
            }

            if (isSingBoxGroupType(node.type)) {
                QJsonArray rewrittenMembers;
                for (const auto &memberVal : valueNamed(obj, QLatin1String("outbounds")).toArray()) {
                    const auto oldTag = memberVal.toString();
                    if (renameMap.contains(oldTag)) {
                        rewrittenMembers.append(renameMap.value(oldTag));
                    }
                }
                removeAllNamed(obj, QLatin1String("outbounds"));
                obj.insert(QStringLiteral("outbounds"), rewrittenMembers);

                if (const auto defVal = valueNamed(obj, QLatin1String("default")); !defVal.isUndefined()) {
                    const auto oldDef = defVal.toString();
                    removeAllNamed(obj, QLatin1String("default"));
                    if (renameMap.contains(oldDef)) {
                        obj.insert(QStringLiteral("default"), renameMap.value(oldDef));
                    } else if (!rewrittenMembers.isEmpty()) {
                        obj.insert(QStringLiteral("default"), rewrittenMembers.first());
                    }
                }
            }

            if (node.isEndpoint) result.endpoints.append(obj);
            else result.outbounds.append(obj);
        }

        result.primaryTag = targetPrimaryTag;
        return result;
    }

    SingBoxConfigResult EnforceKillSwitchOnSingBoxFullConfig(const QJsonObject &original,
                                                             bool allowLan,
                                                             const QStringList &lanCidrs) {
        SingBoxConfigResult res;
        if (original.isEmpty()) {
            res.error = QCoreApplication::translate("Validation", "Provider sing-box configuration is empty or not valid JSON.");
            return res;
        }
        const auto idx = indexSingBoxNodes(original);
        if (!idx.error.isEmpty()) {
            res.error = idx.error;
            return res;
        }

        QSet<QString> directTags;
        QString firstDirectTag;
        for (const auto &node : idx.nodes) {
            if (isSingBoxDirectType(node.type) && !node.tag.isEmpty()) {
                directTags.insert(node.tag);
                if (firstDirectTag.isEmpty()) firstDirectTag = node.tag;
            }
        }

        const qsizetype primaryPos = resolveSingBoxPrimary(idx, original, res.error);
        if (primaryPos < 0) return res;
        const QString primaryTag = idx.nodes[primaryPos].tag;
        if (primaryTag.isEmpty()) {
            res.error = QCoreApplication::translate("Validation",
                "Provider sing-box proxy outbound has no tag; cannot enforce Kill Switch routing.");
            return res;
        }

        QStringList effectiveLanCidrs;
        if (allowLan) {
            effectiveLanCidrs = FilterEffectiveLanCidrs(lanCidrs.isEmpty() ? defaultStrictLanCidrs() : lanCidrs, true);
        }

        QJsonObject cfg = original;

        // Strip public/non-allowed route exclusions from any provider TUN inbound so external IPs cannot bypass the tunnel.
        if (const auto inboundsVal = valueNamed(cfg, QLatin1String("inbounds")); inboundsVal.isArray()) {
            auto inbounds = inboundsVal.toArray();
            bool inboundsChanged = false;
            for (qsizetype i = 0; i < inbounds.size(); ++i) {
                if (!inbounds[i].isObject()) continue;
                auto inb = inbounds[i].toObject();
                if (valueNamed(inb, QLatin1String("type")).toString().trimmed().toLower() != QLatin1String("tun")) continue;
                if (!valueNamed(inb, QLatin1String("route_exclude_address_set")).isUndefined()) {
                    removeAllNamed(inb, QLatin1String("route_exclude_address_set"));
                    inboundsChanged = true;
                }
                QJsonArray kept;
                QSet<QString> seen;
                const auto appendUnique = [&](const QString &cidr) {
                    if (cidr.isEmpty() || seen.contains(cidr)) return;
                    seen.insert(cidr);
                    kept.append(cidr);
                };
                const auto exclVal = valueNamed(inb, QLatin1String("route_exclude_address"));
                const auto origExcl = exclVal.isArray() ? exclVal.toArray() : QJsonArray{};
                for (const auto &entry : origExcl) {
                    const auto s = entry.toString();
                    if (isLoopbackCidr(s) || (allowLan && IsPrivateLanCidr(s))) {
                        appendUnique(s);
                    }
                }
                if (allowLan) {
                    for (const auto &cidr : effectiveLanCidrs) appendUnique(cidr);
                }
                if (kept != origExcl) {
                    removeAllNamed(inb, QLatin1String("route_exclude_address"));
                    inb.insert(QStringLiteral("route_exclude_address"), kept);
                    inboundsChanged = true;
                }
                inbounds[i] = inb;
            }
            if (inboundsChanged) {
                removeAllNamed(cfg, QLatin1String("inbounds"));
                cfg.insert(QStringLiteral("inbounds"), inbounds);
                res.modified = true;
            }
        }

        // Ensure a direct outbound exists if Bypass LAN needs to route private ranges directly.
        if (allowLan && !effectiveLanCidrs.isEmpty() && firstDirectTag.isEmpty()) {
            firstDirectTag = QStringLiteral("throne-lan-direct");
            while (idx.byTag.contains(firstDirectTag)) firstDirectTag += QLatin1Char('_');
            auto outbounds = valueNamed(cfg, QLatin1String("outbounds")).toArray();
            outbounds.append(QJsonObject{{QStringLiteral("type"), QStringLiteral("direct")}, {QStringLiteral("tag"), firstDirectTag}});
            removeAllNamed(cfg, QLatin1String("outbounds"));
            cfg.insert(QStringLiteral("outbounds"), outbounds);
            res.modified = true;
        }

        // Override provider direct route rules and direct route.final to the primary VPN outbound,
        // then (when Bypass LAN is enabled) inject DNS-guarded private LAN direct rules.
        QJsonObject route = valueNamed(cfg, QLatin1String("route")).isObject()
            ? valueNamed(cfg, QLatin1String("route")).toObject()
            : QJsonObject{};
        bool routeChanged = !valueNamed(cfg, QLatin1String("route")).isObject();
        QJsonArray rules = valueNamed(route, QLatin1String("rules")).isArray()
            ? valueNamed(route, QLatin1String("rules")).toArray()
            : QJsonArray{};
        bool rulesChanged = false;
        for (qsizetype i = 0; i < rules.size(); ++i) {
            if (!rules[i].isObject()) continue;
            auto rule = rules[i].toObject();
            const auto out = valueNamed(rule, QLatin1String("outbound")).toString();
            if (!out.isEmpty() && (directTags.contains(out) || out == QLatin1String("direct") || out == QLatin1String("l3-direct"))) {
                removeAllNamed(rule, QLatin1String("outbound"));
                rule.insert(QStringLiteral("outbound"), primaryTag);
                rules[i] = rule;
                rulesChanged = true;
            }
        }
        if (allowLan && !effectiveLanCidrs.isEmpty()) {
            QJsonArray nonLoopbackLanCidrs;
            QJsonArray lanCidrsJson;
            for (const auto &c : effectiveLanCidrs) {
                lanCidrsJson.append(c);
                if (!isLoopbackCidr(c)) nonLoopbackLanCidrs.append(c);
            }
            for (const auto &lo : {QStringLiteral("127.0.0.0/8"), QStringLiteral("::1/128")}) {
                if (!effectiveLanCidrs.contains(lo)) lanCidrsJson.append(lo);
            }
            // Insert right after leading sniff / hijack-dns / resolve rules so DNS is hijacked first.
            qsizetype insertPos = 0;
            while (insertPos < rules.size() && rules[insertPos].isObject()) {
                const auto action = valueNamed(rules[insertPos].toObject(), QLatin1String("action")).toString();
                if (action == QLatin1String("sniff") || action == QLatin1String("hijack-dns") || action == QLatin1String("resolve")) {
                    ++insertPos;
                } else {
                    break;
                }
            }
            const QJsonObject lanDirect{
                {QStringLiteral("ip_cidr"), lanCidrsJson},
                {QStringLiteral("action"), QStringLiteral("route")},
                {QStringLiteral("outbound"), firstDirectTag},
            };
            rules.insert(insertPos, lanDirect);
            if (!nonLoopbackLanCidrs.isEmpty()) {
                const QJsonObject lanDnsGuard{
                    {QStringLiteral("ip_cidr"), nonLoopbackLanCidrs},
                    {QStringLiteral("port"), QJsonArray{53, 853}},
                    {QStringLiteral("action"), QStringLiteral("reject")},
                };
                rules.insert(insertPos, lanDnsGuard);
            }
            rulesChanged = true;
        }
        if (rulesChanged) {
            removeAllNamed(route, QLatin1String("rules"));
            route.insert(QStringLiteral("rules"), rules);
            routeChanged = true;
        }
        const auto finalTag = valueNamed(route, QLatin1String("final")).toString();
        if (finalTag.isEmpty() || directTags.contains(finalTag) || finalTag == QLatin1String("direct")) {
            removeAllNamed(route, QLatin1String("final"));
            route.insert(QStringLiteral("final"), primaryTag);
            routeChanged = true;
        }
        if (routeChanged) {
            removeAllNamed(cfg, QLatin1String("route"));
            cfg.insert(QStringLiteral("route"), route);
            res.modified = true;
        }

        // Ensure DNS rules do not send user queries to direct/local DNS servers when a proxy-detoured DNS server exists.
        if (const auto dnsVal = valueNamed(cfg, QLatin1String("dns")); dnsVal.isObject()) {
            auto dns = dnsVal.toObject();
            QSet<QString> directDnsTags;
            QString proxyDnsTag;
            for (const auto &sVal : valueNamed(dns, QLatin1String("servers")).toArray()) {
                if (!sVal.isObject()) continue;
                const auto srv = sVal.toObject();
                const auto tag = valueNamed(srv, QLatin1String("tag")).toString();
                if (tag.isEmpty()) continue;
                const auto type = valueNamed(srv, QLatin1String("type")).toString().trimmed().toLower();
                const auto detour = valueNamed(srv, QLatin1String("detour")).toString();
                if (type == QLatin1String("fakeip") || type == QLatin1String("hosts") || type == QLatin1String("rcode")) {
                    continue;
                }
                if (!detour.isEmpty() && !directTags.contains(detour) && detour != QLatin1String("direct")) {
                    if (proxyDnsTag.isEmpty()) proxyDnsTag = tag;
                } else {
                    directDnsTags.insert(tag);
                }
            }
            if (!proxyDnsTag.isEmpty() && !directDnsTags.isEmpty()) {
                bool dnsChanged = false;
                if (const auto rulesVal = valueNamed(dns, QLatin1String("rules")); rulesVal.isArray()) {
                    auto rules = rulesVal.toArray();
                    for (qsizetype i = 0; i < rules.size(); ++i) {
                        if (!rules[i].isObject()) continue;
                        auto rule = rules[i].toObject();
                        const auto srv = valueNamed(rule, QLatin1String("server")).toString();
                        if (!srv.isEmpty() && directDnsTags.contains(srv)) {
                            removeAllNamed(rule, QLatin1String("server"));
                            rule.insert(QStringLiteral("server"), proxyDnsTag);
                            rules[i] = rule;
                            dnsChanged = true;
                        }
                    }
                    if (dnsChanged) {
                        removeAllNamed(dns, QLatin1String("rules"));
                        dns.insert(QStringLiteral("rules"), rules);
                    }
                }
                const auto finalDns = valueNamed(dns, QLatin1String("final")).toString();
                if (finalDns.isEmpty() || directDnsTags.contains(finalDns)) {
                    removeAllNamed(dns, QLatin1String("final"));
                    dns.insert(QStringLiteral("final"), proxyDnsTag);
                    dnsChanged = true;
                }
                if (dnsChanged) {
                    removeAllNamed(cfg, QLatin1String("dns"));
                    cfg.insert(QStringLiteral("dns"), dns);
                    res.modified = true;
                }
            }
        }

        res.config = cfg;
        return res;
    }

    XrayConfigResult FilterXrayFullConfig(const QJsonObject &original,
                                          const QString &bridgeInboundTag,
                                          bool useProviderRouting,
                                          bool strictKillSwitch) {
        XrayConfigResult res;
        if (original.isEmpty()) {
            res.error = QCoreApplication::translate("Validation", "Custom Xray full config is not valid JSON.");
            return res;
        }
        const auto outboundsVal = valueNamed(original, QLatin1String("outbounds"));
        if (!outboundsVal.isArray() || outboundsVal.toArray().isEmpty()) {
            res.error = QCoreApplication::translate("Validation", "Custom Xray config has no \"outbounds\" list.");
            return res;
        }
        const auto outbounds = outboundsVal.toArray();
        const auto routingVal = valueNamed(original, QLatin1String("routing"));
        const auto routingObj = routingVal.isObject() ? routingVal.toObject() : QJsonObject{};
        res.hadProviderRouting = !routingObj.isEmpty()
                                 || !valueNamed(original, QLatin1String("dns")).isUndefined()
                                 || !valueNamed(original, QLatin1String("fakedns")).isUndefined();

        if (useProviderRouting && !strictKillSwitch) {
            res.config = original;
            return res;
        }

        QHash<QString, qsizetype> byTag;
        QList<qsizetype> proxyIndices;
        QSet<QString> directTags;
        QSet<QString> dialerTargets;
        for (qsizetype i = 0; i < outbounds.size(); ++i) {
            if (!outbounds[i].isObject()) {
                res.error = QCoreApplication::translate("Validation", "Custom Xray config \"outbounds[%1]\" must be a JSON object.").arg(i);
                return res;
            }
            const auto ob = outbounds[i].toObject();
            const auto proto = valueNamed(ob, QLatin1String("protocol")).toString().trimmed();
            if (proto.isEmpty()) {
                res.error = QCoreApplication::translate("Validation", "Custom Xray config \"outbounds[%1]\" is missing \"protocol\".").arg(i);
                return res;
            }
            const auto tag = valueNamed(ob, QLatin1String("tag")).toString();
            if (!tag.isEmpty() && !byTag.contains(tag)) byTag.insert(tag, i);
            if (isXrayDirectProtocol(proto) && !tag.isEmpty()) directTags.insert(tag);
            if (!isXrayInfraProtocol(proto)) proxyIndices << i;
            for (const auto &d : XrayDialerProxyTags(ob)) dialerTargets.insert(d);
            if (const auto psVal = valueNamed(ob, QLatin1String("proxySettings")); psVal.isObject()) {
                if (const auto psTag = valueNamed(psVal.toObject(), QLatin1String("tag")).toString(); !psTag.isEmpty()) {
                    dialerTargets.insert(psTag);
                }
            }
        }

        if (proxyIndices.isEmpty()) {
            res.error = QCoreApplication::translate("Validation",
                "Custom Xray config contains no VPN proxy outbound; refusing to fall back to direct egress.");
            return res;
        }

        // Case 1: Provider routing disabled -> strip provider routing/DNS/fakedns and route bridge directly to VPN proxy.
        if (!useProviderRouting) {
            // Check if a safe proxy-only balancer exists when multiple top-level proxy outbounds are present.
            QJsonObject keptBalancer;
            QList<qsizetype> balancerMatched;
            QString balancerTag;
            if (const auto balancersVal = valueNamed(routingObj, QLatin1String("balancers")); balancersVal.isArray()) {
                QList<QPair<QJsonObject, QList<qsizetype>>> safeBalancers;
                for (const auto &bVal : balancersVal.toArray()) {
                    if (!bVal.isObject()) continue;
                    const auto bObj = bVal.toObject();
                    QList<qsizetype> matched;
                    if (isSafeXrayProxyBalancer(bObj, outbounds, matched) && !valueNamed(bObj, QLatin1String("tag")).toString().isEmpty()) {
                        safeBalancers << qMakePair(bObj, matched);
                    }
                }
                if (safeBalancers.size() == 1) {
                    keptBalancer = safeBalancers.first().first;
                    balancerMatched = safeBalancers.first().second;
                    balancerTag = valueNamed(keptBalancer, QLatin1String("tag")).toString();
                }
            }

            QList<qsizetype> seeds;
            qsizetype primaryIndex = -1;
            if (!balancerTag.isEmpty()) {
                seeds = balancerMatched;
                primaryIndex = balancerMatched.first();
            } else {
                // Xray routes to outbounds[0] by default. If outbounds[0] is a proxy outbound, it is the explicit primary.
                if (!isXrayInfraProtocol(valueNamed(outbounds[0].toObject(), QLatin1String("protocol")).toString())) {
                    primaryIndex = 0;
                } else {
                    // Otherwise look for a single top-level proxy outbound (not solely a dialerProxy target).
                    QList<qsizetype> topProxies;
                    for (const qsizetype idx : proxyIndices) {
                        const auto tag = valueNamed(outbounds[idx].toObject(), QLatin1String("tag")).toString();
                        if (tag.isEmpty() || !dialerTargets.contains(tag)) topProxies << idx;
                    }
                    if (topProxies.size() == 1) {
                        primaryIndex = topProxies.first();
                    } else if (proxyIndices.size() == 1) {
                        primaryIndex = proxyIndices.first();
                    } else {
                        res.error = QCoreApplication::translate("Validation",
                            "Cannot reliably separate provider routing from Xray config: multiple proxy outbounds exist and the first outbound is not a proxy.");
                        return res;
                    }
                }
                seeds << primaryIndex;
            }

            // Collect transitive dialerProxy closure for every kept proxy outbound (preserving fragment/chain hops).
            QSet<qsizetype> visited;
            QList<qsizetype> order;
            for (const qsizetype seed : seeds) {
                if (!collectXrayDialerClosure(outbounds, byTag, seed, visited, order, res.error)) {
                    return res;
                }
            }

            // Build clean effective outbounds list with primaryIndex first (Xray default).
            QJsonArray effectiveOutbounds;
            QString primaryTag = valueNamed(outbounds[primaryIndex].toObject(), QLatin1String("tag")).toString();
            if (primaryTag.isEmpty()) {
                primaryTag = QStringLiteral("throne-xray-proxy");
            }
            for (const qsizetype idx : order) {
                auto ob = outbounds[idx].toObject();
                if (idx == primaryIndex && valueNamed(ob, QLatin1String("tag")).toString().isEmpty()) {
                    ob.insert(QStringLiteral("tag"), primaryTag);
                }
                effectiveOutbounds.append(ob);
            }

            QJsonObject cfg = original;
            removeAllNamed(cfg, QLatin1String("outbounds"));
            cfg.insert(QStringLiteral("outbounds"), effectiveOutbounds);

            // Remove provider DNS, FakeDNS, and routing policy.
            removeAllNamed(cfg, QLatin1String("dns"));
            removeAllNamed(cfg, QLatin1String("fakedns"));
            removeAllNamed(cfg, QLatin1String("routing"));
            if (balancerTag.isEmpty()) {
                removeAllNamed(cfg, QLatin1String("observatory"));
                removeAllNamed(cfg, QLatin1String("burstObservatory"));
            }

            QJsonObject routeRule{
                {QStringLiteral("type"), QStringLiteral("field")},
                {QStringLiteral("inboundTag"), QJsonArray{bridgeInboundTag}},
            };
            if (!balancerTag.isEmpty()) {
                routeRule.insert(QStringLiteral("balancerTag"), balancerTag);
            } else {
                routeRule.insert(QStringLiteral("outboundTag"), primaryTag);
            }

            QJsonObject newRouting{
                {QStringLiteral("domainStrategy"), QStringLiteral("AsIs")},
                {QStringLiteral("rules"), QJsonArray{routeRule}},
            };
            if (!balancerTag.isEmpty()) {
                newRouting.insert(QStringLiteral("balancers"), QJsonArray{keptBalancer});
            }
            cfg.insert(QStringLiteral("routing"), newRouting);

            res.config = cfg;
            res.modified = true;
            return res;
        }

        // Case 2: Provider routing enabled + strict Kill Switch enabled -> keep non-direct provider rules,
        // but prevent any rule, balancer, or default outbound from sending traffic to freedom/direct.
        const qsizetype primaryIndex = proxyIndices.first();
        QJsonObject cfg = original;
        auto effectiveOutbounds = outbounds;
        QString primaryTag = valueNamed(effectiveOutbounds[primaryIndex].toObject(), QLatin1String("tag")).toString();
        if (primaryTag.isEmpty()) {
            primaryTag = QStringLiteral("throne-xray-proxy");
            auto primaryObj = effectiveOutbounds[primaryIndex].toObject();
            primaryObj.insert(QStringLiteral("tag"), primaryTag);
            effectiveOutbounds[primaryIndex] = primaryObj;
            res.modified = true;
        }

        // Ensure outbounds[0] is not a freedom/direct outbound (which Xray uses as unmatched fallthrough).
        if (isXrayDirectProtocol(valueNamed(effectiveOutbounds[0].toObject(), QLatin1String("protocol")).toString())) {
            const QJsonObject promoted = effectiveOutbounds[primaryIndex].toObject();
            effectiveOutbounds.removeAt(primaryIndex);
            effectiveOutbounds.prepend(promoted);
            res.modified = true;
        }
        if (res.modified) {
            removeAllNamed(cfg, QLatin1String("outbounds"));
            cfg.insert(QStringLiteral("outbounds"), effectiveOutbounds);
        }

        QJsonObject routing = routingObj;
        bool routingChanged = false;

        // Identify unsafe balancers that match any freedom/direct outbound.
        QSet<QString> unsafeBalancers;
        if (const auto balancersVal = valueNamed(routing, QLatin1String("balancers")); balancersVal.isArray()) {
            QJsonArray safeBalancers;
            for (const auto &bVal : balancersVal.toArray()) {
                if (!bVal.isObject()) continue;
                const auto bObj = bVal.toObject();
                const auto bTag = valueNamed(bObj, QLatin1String("tag")).toString();
                QList<qsizetype> matched;
                if (!isSafeXrayProxyBalancer(bObj, effectiveOutbounds, matched)) {
                    if (!bTag.isEmpty()) unsafeBalancers.insert(bTag);
                    routingChanged = true;
                    continue;
                }
                safeBalancers.append(bObj);
            }
            if (routingChanged) {
                removeAllNamed(routing, QLatin1String("balancers"));
                routing.insert(QStringLiteral("balancers"), safeBalancers);
            }
        }

        if (const auto rulesVal = valueNamed(routing, QLatin1String("rules")); rulesVal.isArray()) {
            auto rules = rulesVal.toArray();
            for (qsizetype i = 0; i < rules.size(); ++i) {
                if (!rules[i].isObject()) continue;
                auto rule = rules[i].toObject();
                const auto outTag = valueNamed(rule, QLatin1String("outboundTag")).toString();
                const auto balTag = valueNamed(rule, QLatin1String("balancerTag")).toString();
                if (!outTag.isEmpty() && directTags.contains(outTag)) {
                    removeAllNamed(rule, QLatin1String("outboundTag"));
                    rule.insert(QStringLiteral("outboundTag"), primaryTag);
                    rules[i] = rule;
                    routingChanged = true;
                } else if (!balTag.isEmpty() && unsafeBalancers.contains(balTag)) {
                    removeAllNamed(rule, QLatin1String("balancerTag"));
                    rule.insert(QStringLiteral("outboundTag"), primaryTag);
                    rules[i] = rule;
                    routingChanged = true;
                }
            }
            if (routingChanged) {
                removeAllNamed(routing, QLatin1String("rules"));
                routing.insert(QStringLiteral("rules"), rules);
            }
        }

        if (routingChanged) {
            removeAllNamed(cfg, QLatin1String("routing"));
            cfg.insert(QStringLiteral("routing"), routing);
            res.modified = true;
        }
        // Under strict KS, strip provider Xray DNS so queries cannot bypass the tunnel.
        if (!valueNamed(cfg, QLatin1String("dns")).isUndefined()) {
            removeAllNamed(cfg, QLatin1String("dns"));
            res.modified = true;
        }

        res.config = cfg;
        return res;
    }

    QJsonObject EnforceKillSwitchOnRawRoute(const QJsonObject &rawRoute) {
        QJsonObject route = rawRoute;
        if (const auto rulesVal = valueNamed(route, QLatin1String("rules")); rulesVal.isArray()) {
            auto rules = rulesVal.toArray();
            bool changed = false;
            for (qsizetype i = 0; i < rules.size(); ++i) {
                if (!rules[i].isObject()) continue;
                auto rule = rules[i].toObject();
                const auto out = valueNamed(rule, QLatin1String("outbound")).toString();
                if (out == QLatin1String("direct") || out == QLatin1String("l3-direct")) {
                    removeAllNamed(rule, QLatin1String("outbound"));
                    rule.insert(QStringLiteral("outbound"), QStringLiteral("proxy"));
                    rules[i] = rule;
                    changed = true;
                }
            }
            if (changed) {
                removeAllNamed(route, QLatin1String("rules"));
                route.insert(QStringLiteral("rules"), rules);
            }
        }
        const auto finalTag = valueNamed(route, QLatin1String("final")).toString();
        if (finalTag == QLatin1String("direct") || finalTag == QLatin1String("l3-direct")) {
            removeAllNamed(route, QLatin1String("final"));
            route.insert(QStringLiteral("final"), QStringLiteral("proxy"));
        }
        return route;
    }

    bool IsProviderRouteProfile(const RouteProfile &profile) {
        return profile.source_gid >= 0;
    }

    bool IsPrivateLanCidr(const QString &cidr) {
        const auto trimmed = cidr.trimmed();
        if (trimmed.isEmpty()) return false;
        const auto parsed = QHostAddress::parseSubnet(trimmed);
        if (parsed.second < 0 || parsed.first.isNull()) return false;
        static constexpr const char *kAllowedParents[] = {
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "127.0.0.0/8",
            "224.0.0.0/4",
            "255.255.255.255/32",
            "fc00::/7",
            "fe80::/10",
            "::1/128",
            "ff00::/8",
        };
        for (const auto *parent : kAllowedParents) {
            if (isSubnetContainedIn(parsed.first, parsed.second, parent)) return true;
        }
        return false;
    }

    QStringList FilterEffectiveLanCidrs(const QStringList &configuredRanges, bool strictKillSwitch) {
        QStringList out;
        QSet<QString> seen;
        for (const auto &raw : configuredRanges) {
            const auto norm = normalizeCidrEntry(raw);
            if (norm.isEmpty()) continue;
            if (strictKillSwitch && !IsPrivateLanCidr(norm)) continue;
            if (!seen.contains(norm)) {
                seen.insert(norm);
                out << norm;
            }
        }
        return out;
    }

    std::shared_ptr<RouteProfile> EffectiveRouteProfile(const std::shared_ptr<RouteProfile> &profile,
                                                        bool useProviderRouting,
                                                        bool strictKillSwitch,
                                                        QString *error,
                                                        bool allowLan) {
        if (!profile) return nullptr;
        auto effective = std::make_shared<RouteProfile>(*profile);

        // Strip subscription-shipped remote rules when provider routing is disabled.
        if (!useProviderRouting && IsProviderRouteProfile(*effective)) {
            QList<std::shared_ptr<RouteRule>> localOnly;
            for (const auto &rule : effective->Rules) {
                if (!rule->remote) localOnly << rule;
            }
            effective->Rules = std::move(localOnly);
            // A provider profile with a direct default must not leak when provider routing is off.
            if (effective->defaultOutboundID == directID) {
                effective->defaultOutboundID = proxyID;
            }
        }

        // Strict Kill Switch takes priority over non-LAN direct rules.
        if (strictKillSwitch) {
            if (effective->isRaw) {
                const auto parsed = QString2QJsonObject(effective->rawRoute);
                if (parsed.isEmpty()) {
                    if (error) *error = QCoreApplication::translate("Validation", "Raw routing profile is not a valid JSON object");
                    return nullptr;
                }
                effective->rawRoute = QJsonObject2QString(EnforceKillSwitchOnRawRoute(parsed), false);
            } else {
                for (auto &rule : effective->Rules) {
                    if (rule->disabled || rule->type == endpointPreferredBy) continue;
                    const bool isRouteAction = rule->action.isEmpty() || rule->action == QLatin1String("route");
                    if (rule->action == QLatin1String("bypass")) {
                        if (allowLan && isPrivateOnlyDirectRule(*rule)) {
                            // Handled by the DNS-guarded Bypass LAN rule; do not invert into proxy/hijacked IP.
                            rule->disabled = true;
                        } else {
                            rule->action = QStringLiteral("route");
                            rule->outboundID = proxyID;
                        }
                    } else if (isRouteAction && rule->outboundID == directID) {
                        if (allowLan && isPrivateOnlyDirectRule(*rule)) {
                            rule->disabled = true;
                        } else {
                            rule->outboundID = proxyID;
                        }
                    }
                }
                if (effective->defaultOutboundID == directID) {
                    effective->defaultOutboundID = proxyID;
                }
            }
        }

        return effective;
    }
} // namespace Configs::ProviderRouting
