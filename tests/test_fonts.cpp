#include "test_fonts.h"

#include <QApplication>
#include <QFont>
#include <QFontDatabase>
#include <QFontMetrics>
#include <QImage>
#include <QPainter>
#include <QTest>

#include "include/global/CountryHelper.hpp"

void BundledFontsTest::interFontResourcesLoadAndCoverLatinAndCyrillic() {
    const QStringList interResources = {
        QStringLiteral(":/font/Inter-Regular.otf"),
        QStringLiteral(":/font/Inter-Medium.otf"),
        QStringLiteral(":/font/Inter-SemiBold.otf"),
        QStringLiteral(":/font/Inter-Bold.otf"),
        QStringLiteral(":/font/Inter-Italic.otf"),
    };

    QString primaryFamily;
    for (const auto &resPath : interResources) {
        const int id = QFontDatabase::addApplicationFont(resPath);
        QVERIFY2(id >= 0, qPrintable("Failed to load bundled font: " + resPath));
        const QStringList families = QFontDatabase::applicationFontFamilies(id);
        QVERIFY2(!families.isEmpty(), qPrintable("No font families in: " + resPath));
        if (primaryFamily.isEmpty()) {
            primaryFamily = families.first();
        }
    }

    QCOMPARE(primaryFamily, QStringLiteral("Inter"));

    const int origPt = QApplication::font().pointSize();
    QFont appFont = QApplication::font();
    appFont.setFamily(primaryFamily);
    QApplication::setFont(appFont);

    QCOMPARE(QApplication::font().family(), QStringLiteral("Inter"));
    if (origPt > 0) {
        QCOMPARE(QApplication::font().pointSize(), origPt);
    }

    const QFontMetrics fm(QApplication::font());
    QVERIFY(fm.inFont(QChar('A')));
    QVERIFY(fm.inFont(QChar(0x041F))); // Cyrillic 'П'
    QVERIFY(fm.horizontalAdvance(QStringLiteral("Throne Привет")) > 0);
}

void BundledFontsTest::twemojiFlagFontLoadsFirstAndRendersColoredFlags() {
#if QT_VERSION >= QT_VERSION_CHECK(6, 9, 0)
    QStringList emojiFamilies;
    const int twemojiId = QFontDatabase::addApplicationFont(QStringLiteral(":/font/Twemoji"));
    QVERIFY2(twemojiId >= 0, "Failed to load bundled TwemojiCOLR.ttf");
    const QStringList twemojiFamilies = QFontDatabase::applicationFontFamilies(twemojiId);
    QVERIFY(!twemojiFamilies.isEmpty());
    emojiFamilies.append(twemojiFamilies);

    const int notoId = QFontDatabase::addApplicationFont(QStringLiteral(":/font/notoEmoji"));
    QVERIFY2(notoId >= 0, "Failed to load fallback NotoColorEmoji.ttf");
    for (const auto &family : QFontDatabase::applicationFontFamilies(notoId)) {
        if (!emojiFamilies.contains(family)) {
            emojiFamilies.append(family);
        }
    }

    QFontDatabase::setApplicationEmojiFontFamilies(emojiFamilies);
    const QStringList activeEmoji = QFontDatabase::applicationEmojiFontFamilies();
    QVERIFY(!activeEmoji.isEmpty());
    QVERIFY2(activeEmoji.first().contains(QStringLiteral("Twemoji"), Qt::CaseInsensitive),
             qPrintable("Expected Twemoji as primary emoji font, got: " + activeEmoji.join(", ")));

    // Render country flag emoji alongside Inter text and confirm colored pixels are painted.
    QImage canvas(240, 64, QImage::Format_ARGB32);
    canvas.fill(Qt::white);
    {
        QPainter painter(&canvas);
        QFont uiFont(QStringLiteral("Inter"), 24);
        painter.setFont(uiFont);
        painter.setPen(Qt::black);
        const QString flags = CountryCodeToFlag(QStringLiteral("US")) + QLatin1Char(' ')
            + CountryCodeToFlag(QStringLiteral("DE")) + QLatin1Char(' ')
            + CountryCodeToFlag(QStringLiteral("RU"));
        painter.drawText(canvas.rect(), Qt::AlignCenter, flags);
    }

    int nonWhitePixels = 0;
    int coloredPixels = 0;
    for (int y = 0; y < canvas.height(); ++y) {
        const QRgb *row = reinterpret_cast<const QRgb *>(canvas.constScanLine(y));
        for (int x = 0; x < canvas.width(); ++x) {
            const QColor c(row[x]);
            if (c != Qt::white) {
                ++nonWhitePixels;
                if (c.red() != c.green() || c.green() != c.blue()) {
                    ++coloredPixels;
                }
            }
        }
    }
    QVERIFY2(nonWhitePixels > 50, "Expected rendered flag glyphs on canvas");
    QVERIFY2(coloredPixels > 50, "Expected colored Twemoji COLR flag pixels");
#else
    QSKIP("setApplicationEmojiFontFamilies requires Qt 6.9+");
#endif
}

QTEST_MAIN(BundledFontsTest)
