#pragma once

#include <QObject>

class BundledFontsTest : public QObject {
    Q_OBJECT
private slots:
    void interFontResourcesLoadAndCoverLatinAndCyrillic();
    void twemojiFlagFontLoadsFirstAndRendersColoredFlags();
};
