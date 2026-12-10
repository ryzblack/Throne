#include "include/configs/common/xrayStreamSetting.h"
#include "include/database/entities/RouteProfile.h"
#include "include/global/Utils.hpp"

#include <QJsonDocument>

// Minimal glue stubs for isolated unit tests of ProviderRouting, SettingsSchema, and KillSwitchState.
// None of the tested logic itself is mocked or reimplemented here.

QJsonObject QString2QJsonObject(const QString &jsonString) {
    QJsonParseError err{};
    const auto doc = QJsonDocument::fromJson(jsonString.toUtf8(), &err);
    return (err.error == QJsonParseError::NoError && doc.isObject()) ? doc.object() : QJsonObject{};
}

QString QJsonObject2QString(const QJsonObject &jsonObject, bool compact) {
    return QString::fromUtf8(QJsonDocument(jsonObject).toJson(compact ? QJsonDocument::Compact : QJsonDocument::Indented));
}

namespace Configs {
    RouteRule::RouteRule(const RouteRule &other) = default;

    RouteProfile::RouteProfile(const RouteProfile &other)
        : id(other.id),
          name(other.name),
          defaultOutboundID(other.defaultOutboundID),
          isRaw(other.isRaw),
          rawRoute(other.rawRoute),
          preventModifications(other.preventModifications),
          isRemote(other.isRemote),
          remoteURL(other.remoteURL),
          autoUpdate(other.autoUpdate),
          remoteLastUpdate(other.remoteLastUpdate),
          source_gid(other.source_gid),
          endpointProfileIDs(other.endpointProfileIDs),
          innerHopEndpointIDs(other.innerHopEndpointIDs),
          customDns(other.customDns),
          dns(other.dns) {
        for (const auto &r : other.Rules) {
            if (r) Rules << std::make_shared<RouteRule>(*r);
        }
    }

    QStringList XrayDialerProxyTags(const QJsonObject &outbound) {
        QStringList tags;
        for (auto it = outbound.constBegin(); it != outbound.constEnd(); ++it) {
            if (it.key().compare(QLatin1String("streamSettings"), Qt::CaseInsensitive) != 0) continue;
            const auto stream = it.value().toObject();
            for (auto sit = stream.constBegin(); sit != stream.constEnd(); ++sit) {
                if (sit.key().compare(QLatin1String("sockopt"), Qt::CaseInsensitive) != 0) continue;
                const auto sockopt = sit.value().toObject();
                for (auto oit = sockopt.constBegin(); oit != sockopt.constEnd(); ++oit) {
                    if (oit.key().compare(QLatin1String("dialerProxy"), Qt::CaseInsensitive) != 0) continue;
                    if (const auto val = oit.value().toString().trimmed(); !val.isEmpty() && !tags.contains(val)) tags << val;
                }
            }
        }
        return tags;
    }
} // namespace Configs
