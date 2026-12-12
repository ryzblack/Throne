#pragma once

#include <QtTest/QtTest>

class ProviderRoutingAndKillSwitchTest : public QObject {
    Q_OBJECT

private slots:
    void settingsDefaultsAndSchemaCompatibility();
    void singBoxFullConfigExtractPreservesProxyAndOriginal();
    void singBoxSelectorStripsInfraAndRewritesDetour();
    void singBoxWhitelistDirectFinalResolvesProxy();
    void singBoxErrorCasesNeverFallbackToDirect();
    void xrayFullConfigFilteringAndSafety();
    void routeProfileAllFourCombinations();
    void singBoxFullConfigKillSwitchEnforcement();
    void bypassLanCidrValidationAndKillSwitchFiltering();
    void bypassLanMatrixWithKillSwitchAndProviderRouting();
    void killSwitchEffectiveStateTransitions();
};
