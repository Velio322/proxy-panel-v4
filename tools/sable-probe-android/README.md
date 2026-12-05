# Sable Probe (Android APK)

Минимальное нативное Android-приложение (`io.sable.probe`, `minSdk 24`, `targetSdk 34`) без внешних библиотек для диагностики маршрутизации, белых списков, CDN/S3 `<=64KB` stall-порога, матрицы SNI, DNS-серверов мобильного оператора и UDP/QUIC прямо с телефона.

## Что проверяет приложение

1. **Базовая доступность (IPv4 / IPv6)**: TCP + TLS handshake к российским и глобальным базам (`ya.ru`, `vk.com`, `gosuslugi.ru`, `cloudflare.com`, `google.com`) и опциональной exit-ноде.
2. **RU Cloud / CDN / S3 / Serverless + 64KB stall-тест**: чтение первых `64 KB` HTTPS-ответа с `storage.yandexcloud.net`, `functions.yandexcloud.net`, `yastatic.net`, `cloud-api.yandex.net`, `hb.vkcs.cloud`, `s3.twcstorage.ru`, `s3.storage.selcloud.ru`, `s3.cloud.ru`, `vk.com` и custom URL для выявления `L7_FREEZE` или `L7_RST`.
2B. **RU Streaming CDN / Cloud Proxies (TLS + ALPN)**: проверка доступности и согласования `ALPN` (`h2` / `http/1.1`) для российских CDN и облачных прокси (`Selectel CDN`, `EdgeCenter`, `Ngenix`, `CDNvideo`, `Cloud.ru`, `MTS Cloud`, `VK Cloud`, `Mail.ru Cloud`, `Reg.ru`, `FirstVDS`, `Beget`).
3. **Матрица Target IP × Decoy SNI** *(при заполнении Target IP)*: проверка рукопожатий с SNI `<no-sni>`, `ya.ru`, `vk.com`, `gosuslugi.ru`, `ozon.ru`, `sberbank.ru`, `storage.yandexcloud.net`.
4. **DNS-резолверы оператора**: автоматически считывает активные DNS-серверы через Android `LinkProperties.getDnsServers()`, проверяет `ya.ru (A)`, `example.com (A)` и некэшируемый `TXT` (при указании DNS-домена), а также `8.8.8.8` / `1.1.1.1`.
5. **UDP / QUIC & Intra-ASN**: RFC 9000 Version Negotiation UDP:443 пакет и тест доступности Intra-ASN узла по TCP и UDP.

## Сборка из исходников (без Gradle)

Требуется JDK 11+ и Android SDK (`platforms;android-34` + `build-tools;34.0.0`):

```bash
ANDROID_SDK_ROOT=/path/to/android-sdk OUT_APK=/tmp/sable-probe.apk bash build.sh
```
