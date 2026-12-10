#include "include/sys/KillSwitch.hpp"

namespace Sys {
    KillSwitch::EffectiveState KillSwitch::ComputeEffectiveState(State state, bool tunnelActive,
                                                                 bool osBlockedWhileDisabled, bool identityBlocked) {
        switch (state) {
            case State::Disabled:
                return osBlockedWhileDisabled ? EffectiveState::Blocked : EffectiveState::Disabled;
            case State::Arming:
                return EffectiveState::Arming;
            case State::Armed:
                return tunnelActive ? EffectiveState::Protected : EffectiveState::Blocked;
            case State::Disarming:
                return EffectiveState::Disarming;
            case State::Failed:
                return identityBlocked ? EffectiveState::Blocked : EffectiveState::Error;
        }
        return EffectiveState::Error;
    }

    const char *KillSwitch::EffectiveStateName(EffectiveState state) {
        switch (state) {
            case EffectiveState::Disabled: return "disabled";
            case EffectiveState::Arming: return "arming";
            case EffectiveState::Blocked: return "blocked";
            case EffectiveState::Protected: return "protected";
            case EffectiveState::Disarming: return "disarming";
            case EffectiveState::Error: return "error";
        }
        return "error";
    }

    QString KillSwitch::EmergencyRecoveryHint() {
#ifdef Q_OS_WIN
        return QStringLiteral("Run as Administrator: ThroneCore.exe --guard-disarm");
#elif defined(Q_OS_MACOS)
        return QStringLiteral("Run with sudo: sudo ThroneCore --guard-disarm (or: sudo pfctl -a com.apple/000.throne-killswitch -F all)");
#else
        return QStringLiteral("Run with sudo: sudo ThroneCore --guard-disarm (or: sudo nft delete table inet throne-killswitch)");
#endif
    }
} // namespace Sys
