#pragma once

#include <QElapsedTimer>
#include <QList>
#include <QObject>
#include <QPointer>
#include <QString>

#include <atomic>
#include <functional>

namespace Sys {
    class GuardProcess;
    struct GuardConfig;

    // Pure state computation helper, kept free of QProcess/Qt GUI so transitions can be verified in isolated tests.
    enum class KillSwitchEffectiveState {
        Disabled,
        Arming,
        Blocked,
        Protected,
        Disarming,
        Error,
    };

    // UI thread only, except state(), effectiveState(), tunnelActive(), and permitExtraCore().
    class KillSwitch : public QObject {
        Q_OBJECT

    public:
        enum class State { Disabled, Arming, Armed, Disarming, Failed };
        using EffectiveState = KillSwitchEffectiveState;

        // ThroneCore's exit code when THRONE_GUARD is set but it cannot adopt the guard group (no CAP_SETGID, or the GID is not
        // mapped in this user namespace). Must match guard.IdentityExitCode in core/internal/guard/guard.go.
        static constexpr int kCoreIdentityExitCode = 86;

        static KillSwitch *instance();

        // Pure helper mapping internal guard state + OS/tunnel facts to the user-visible lifecycle state.
        static EffectiveState ComputeEffectiveState(State state, bool tunnelActive, bool osBlockedWhileDisabled, bool identityBlocked);

        // Human-readable name for logging/API ("disabled", "arming", "blocked", "protected", "disarming", "error").
        static const char *EffectiveStateName(EffectiveState state);

        // Documented emergency recovery command for the current platform.
        static QString EmergencyRecoveryHint();

        // Any thread: a guard is armed, arming, disarming, or OS rules remain active, so the app's own direct requests are dropped.
        static bool BlocksAppTraffic();

        [[nodiscard]] State state() const { return state_.load(); }
        [[nodiscard]] EffectiveState effectiveState() const;
        [[nodiscard]] bool tunnelActive() const { return tunnelActive_.load(); }
        [[nodiscard]] bool osBlockedWhileDisabled() const { return osBlockedWhileDisabled_.load(); }
        [[nodiscard]] bool allowsStart() const;
        [[nodiscard]] QString failureCode() const { return failureCode_; }
        [[nodiscard]] QString failureMessage() const { return failureMessage_; }
        [[nodiscard]] bool failedForPrivileges() const;
        // Failed with a code a respawn cannot fix while nothing changes: privilege, unsupported, config, overridden.
        [[nodiscard]] bool failedPersistently() const;
        // UI thread. Failed (unsupported) only because the core cannot adopt the guard group while a guard still runs and blocks:
        // profiles are refused, but the kill switch is not "not active".
        [[nodiscard]] bool failedForIdentity() const;
        [[nodiscard]] QString failureText() const;
        [[nodiscard]] QString statusSummary() const;

        // Any thread. Set by noteIdentityUnsupported(); CoreProcess::Start then omits THRONE_GUARD.
        [[nodiscard]] bool identityUnsupported() const { return identityUnsupported_.load(); }

        // Main thread, when a core exited with kCoreIdentityExitCode. Sticky until kill_switch is turned off (never saved): the
        // guard keeps being armed and blocking, but the state reports Failed with code "unsupported" (detail as the message), so
        // starts stay refused and the process lives.
        void noteIdentityUnsupported(const QString &detail);

        // Main thread, before the first apply(); headless --no-kill-switch. A saved kill_switch=true then fails closed with code
        // "overridden" instead of arming, so profiles stay refused while the API can turn the setting off. Never saved.
        void setOverride(bool overridden);

        // Main thread: updated by ConnectionManager when a protected TUN tunnel becomes active or inactive.
        void setTunnelActive(bool active);

        // Main thread: probes actual OS firewall state via ThroneCore --guard-status when kill_switch is disabled,
        // so orphaned persistent rules from a previous session are surfaced honestly instead of showing Disabled.
        void reconcileOnStartup();

        // Main thread: explicitly removes Throne's persistent OS firewall rules (e.g., when disabling or clearing orphaned rules).
        void disarmExplicit();

        // Main thread: asks the active guard to re-verify OS firewall rules immediately (e.g., after reconnect or resume).
        void verifyNow();

        // Any thread: the Throne API's TCP listen port, 0 when it does not listen. The guard lets the replies of inbound connections
        // to it out, so a kill switch never cuts the API off. A change re-applies an armed or arming guard on the UI thread.
        static void SetApiPort(quint16 port);

        void apply();

        void whenSettled(QObject *context, std::function<void(bool armed)> callback);

        // Worker threads only: blocks until the guard permits the extra core's executable or gives up (Windows).
        bool permitExtraCore(const QString &path);

        // Detaches from persistent guards on exit so OS firewall rules keep blocking traffic across GUI exit/crash.
        void shutdown();

    signals:
        void stateChanged();

    private:
        struct Waiter {
            QPointer<QObject> context;
            bool bound = false;
            // Waits for the pending guard to resolve, not only for the state to leave Arming.
            bool idle = false;
            std::function<void(bool)> callback;
        };

        KillSwitch() = default;

        void spawn(const GuardConfig &config);
        void spawnDisarm();
        void detachGuard(GuardProcess *guard);
        void disarmGuard(GuardProcess *guard);
        void readOutput(GuardProcess *guard);
        void readErrors(GuardProcess *guard, bool flush);
        void handleLine(GuardProcess *guard, const QString &line);
        void onReady(GuardProcess *guard);
        void onDisarmed(GuardProcess *guard);
        void onReadyTimeout(GuardProcess *guard);
        void onStartFailed(GuardProcess *guard);
        void onFinished(GuardProcess *guard, int exitCode, bool crashed);
        void armFailed(const QString &code, const QString &message);
        void disarmFailed(const QString &code, const QString &message);
        void protectionLost(const QString &code, const QString &message);
        void fail(const QString &code, const QString &message);
        // Identity unsupported: report Failed (unsupported) while any guard keeps running and blocking.
        void failIdentity();
        void setState(State state);
        void settle();
        void whenIdle(std::function<void()> callback);

        std::atomic<State> state_ = State::Disabled;
        std::atomic<bool> tunnelActive_ = false;
        std::atomic<bool> osBlockedWhileDisabled_ = false;
        std::atomic<bool> identityUnsupported_ = false;
        QString identityDetail_;
        bool overridden_ = false;
        quint64 generation_ = 0;
        GuardProcess *active_ = nullptr;
        GuardProcess *pending_ = nullptr;
        GuardProcess *disarming_ = nullptr;
        QString failureCode_;
        QString failureMessage_;
        QElapsedTimer lastRespawn_;
        QList<Waiter> waiters_;
        bool shutdown_ = false;
    };
} // namespace Sys
