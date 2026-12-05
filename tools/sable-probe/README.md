# sable-probe

Автономная диагностическая утилита на чистом Python 3 (без внешних зависимостей) для исследования сетевой доступности: IPv4/IPv6, поведение TLS/SNI на целевом IP, порог фриза HTTP-потоков на CDN / Object Storage / Serverless (до 64 КБ чанками по 4 КБ), работа операторского DNS и доступность UDP:443 / QUIC.

## Запуск (Linux / macOS / Android Termux / Windows)

Однострочник с GitHub:

```bash
python3 <(curl -fsSL https://raw.githubusercontent.com/Velio322/sable/main/tools/sable-probe/sable_probe.py)
```

Полный прогон со всеми своими точками (свой зарубежный Exit, свой RU Cloud IP, свой домен для проверки рекурсивного DNS, домашний IP того же провайдера и свой тестовый S3 `.webp`):

```bash
python3 sable_probe.py \
  --exit-host 203.0.113.10:443 \
  --target-ip 198.51.100.20:443 \
  --dns-domain probe.example.com \
  --intra-asn 192.0.2.50:443 \
  --custom-url https://storage.yandexcloud.net/my-bucket/test.webp \
  --json report.json
```

*(На Windows в PowerShell: `irm https://raw.githubusercontent.com/Velio322/sable/main/tools/sable-probe/sable_probe.py | python -`)*

## Что проверяют 5 модулей

1. **Baseline Connectivity (IPv4 / IPv6):** проверяет доступность отечественных и зарубежных узлов (плюс `--exit-host`), разделяя `PASS`, `L3_DROP` (таймаут на SYN), `L7_RST` (сброс на TLS) и `L7_FREEZE`.
2. **RU Cloud / CDN / S3 / Serverless & Freeze Check:** тянет до 64 КБ чанками по 4 КБ с таймаутом на каждый чанк — показывает реальный порог зависания (например, `L7_FREEZE@16.0KB`).
3. **Target IP × Decoy SNI Matrix (`--target-ip`):** прогоняет без SNI и с рядом белых SNI (`ya.ru`, `vk.com`, `gosuslugi.ru`, `ozon.ru`, `sberbank.ru`, `storage.yandexcloud.net`).
4. **DNS Resolvers & Recursive NS:** проверяет, работают ли `8.8.8.8`/`1.1.1.1` напрямую, и доходят ли некэшируемые `TXT`-запросы `<nonce>.<dns-domain>` через системный резолвер оператора.
5. **UDP / QUIC & Intra-ASN:** проверяет ответ на UDP:443 (QUIC Initial) и доступность домашнего IP `--intra-asn` внутри той же сети оператора.
