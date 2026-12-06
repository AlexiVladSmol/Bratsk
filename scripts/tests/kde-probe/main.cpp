// Persistent resolver: queries after updates must see the changed configuration.
#include <QCoreApplication>
#include <QSocketNotifier>
#include <QTextStream>
#include <QUrl>
#ifdef KDE_TEST_QT6
#include <QNetworkProxyFactory>
#include <QNetworkProxyQuery>
#else
#include <KProtocolManager>
#include <KIO/Scheduler>
#endif
int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
#ifndef KDE_TEST_QT6
    // Instantiate KIO's scheduler and its real D-Bus reparse subscription.
    (void) KIO::Scheduler::isWorkerOnHoldFor(QUrl("file:///"));
#endif
    QTextStream out(stdout);
    QTextStream in(stdin);
    QSocketNotifier input(0, QSocketNotifier::Read);
    QObject::connect(&input, &QSocketNotifier::activated, &app, [&] {
        const auto line = in.readLine();
        if (line.isNull()) { app.quit(); return; }
        const QUrl url(line);
#ifdef KDE_TEST_QT6
        const auto proxies = QNetworkProxyFactory::systemProxyForQuery(QNetworkProxyQuery(url));
        QString result = "DIRECT";
        if (!proxies.isEmpty() && proxies.first().type() != QNetworkProxy::NoProxy) {
            const auto proxy = proxies.first();
            QUrl address;
            address.setScheme(proxy.type() == QNetworkProxy::Socks5Proxy ? "socks" : "http");
            address.setHost(proxy.hostName()); address.setPort(proxy.port());
            result = address.toString();
        }
#else
        const QString result = KProtocolManager::proxyForUrl(url);
#endif
        out << result << Qt::endl;
    });
    out << "READY" << Qt::endl;
    return app.exec();
}
