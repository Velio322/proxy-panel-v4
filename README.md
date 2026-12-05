<div align="center">

<img src="docs/assets/banner.svg" alt="Sable — Multi-Core Proxy Management Panel" width="100%" />

<br />

**Sable** (`mypanel3`) — высокопроизводительная мультиядерная панель управления прокси-инфраструктурой и воркер-агент в одном статическом Rust-бинарнике.

<p>
  <img src="https://img.shields.io/badge/Version-4.0.0-10b981?style=flat-square" alt="Version 4.0.0" />
  <img src="https://img.shields.io/badge/Rust-1.89%2B-0f766e?style=flat-square&logo=rust&logoColor=white" alt="Rust 1.89+" />
  <img src="https://img.shields.io/badge/React%2018-TypeScript-0ea5e9?style=flat-square&logo=react&logoColor=white" alt="React 18 + TS" />
  <img src="https://img.shields.io/badge/PostgreSQL-No%20Redis-0284c7?style=flat-square&logo=postgresql&logoColor=white" alt="PostgreSQL Only" />
  <img src="https://img.shields.io/badge/Protocols-11-14b8a6?style=flat-square" alt="11 Protocols" />
  <img src="https://img.shields.io/badge/Cores-5-06b6d4?style=flat-square" alt="5 Proxy Cores" />
  <img src="https://img.shields.io/badge/Arch-amd64%20%7C%20arm64-334155?style=flat-square" alt="amd64 | arm64" />
  <img src="https://img.shields.io/badge/License-MIT-475569?style=flat-square" alt="License MIT" />
</p>

[Быстрый старт](#-быстрая-установка) ·
[Логотип](docs/assets/logo.svg) ·
[Архитектура](#-архитектура) ·
[Протоколы и ядра](#-протоколы-и-ядра-11-протоколов--5-ядер) ·
[Возможности](#-возможности-панели) ·
[CLI и Docker](#-cli-команды-и-сборка)

</div>

---

## ⚡ Почему Sable

| Компонент | Реализация | Преимущество |
|---|---|---|
| **Единый бинарник** | `mypanel3` (Rust + Tokio + Axum) | Панель (`serve`) и агент ноды (`agent`) в одном исполняемом файле без runtime-зависимостей |
| **Минимум инфры** | Только PostgreSQL (SQLx) | Никакого Redis/брокеров очередей — устойчивые миграции, транзакции и outbox прямо в БД |
| **Встроенный интерфейс** | React 18 + Vite + Tailwind CSS (`rust-embed`) | Современный UI зашит внутрь бинарника — не нужен отдельный Node.js или Nginx для статики |
| **Связь с нодами** | WebSocket + mTLS Pull (`:2222`) | Работает как за NAT (WS-агент сам стучится на панель), так и в защищённом Pull-режиме с mTLS |
| **5 ядер под ключ** | `xray-core`, `sing-box`, `caddy-naive`, `mita`, `telemt` | Единый контроль процессов, автоперезапуск, горячая пересборка конфигов и учёт трафика |
| **Обновление флота** | `Upgrade All Agents` с проверкой SHA-256 | Обновление агентов и прокси-ядер на всех нодах в один клик прямо из веб-интерфейса |

---

## 🏗 Архитектура

```mermaid
flowchart LR
    Admin["Администратор / API / Telegram Bot"] --> Caddy["Caddy + HAProxy SNI Mux (:443)"]
    SubUsers["Клиенты подписок (Happ / Mihomo / sing-box / Podkop / V2Ray)"] --> Caddy
    Caddy --> Panel["Sable Control Plane (mypanel3 serve + Embedded React UI)"]
    Panel <--> DB[("PostgreSQL (State / Outbox / Traffic / Audit)")]

    Panel <-->|"WebSocket или mTLS Pull (:2222)"| Agent["mypanel3 agent (Node Worker)"]
    Agent --> CoreXray["xray-core (VLESS / VMess / Trojan / SS)"]
    Agent --> CoreSB["sing-box (Hysteria2 / TUIC / AnyTLS / ShadowTLS / SS)"]
    Agent --> CoreNaive["caddy-naive (NaiveProxy HTTP/2 & HTTP/3)"]
    Agent --> CoreMita["mita (Mieru TCP / UDP)"]
    Agent --> CoreTelemt["telemt (TGWEB WebProxy)"]
```

---

## 🚀 Протоколы и ядра (11 протоколов / 5 ядер)

| Протокол | Ядро | Ключевые транспорты и возможности |
|---|---|---|
| **VLESS** | `xray-core` | Reality, XHTTP (SplitHTTP + Split-CDN), Vision, gRPC, WS, RAW/TCP, Post-Quantum ML-DSA-65, ECH, FinalMask |
| **VMess** | `xray-core` | TCP/RAW, WebSocket, HTTPUpgrade, gRPC, XHTTP, TLS |
| **Trojan** | `xray-core` | TCP/RAW, WS, gRPC, XHTTP, Reality / TLS, SNI fallbacks |
| **Shadowsocks 2022** | `xray-core` / `sing-box` | Современные шифры `2022-blake3-*` и классические AEAD |
| **Hysteria2** | `sing-box` | Port Hopping (диапазоны портов), обфускация Salamander, настройка профилей BBR |
| **TUIC v5** | `sing-box` | QUIC с `bbr` / `cubic`, 0-RTT и мультиплексированием потоков |
| **AnyTLS** | `sing-box` | Современный TLS-протокол с паддингом и гибким ALPN |
| **ShadowTLS v3** | `sing-box` | Маскировка TLS-рукопожатия под доверенный handshake-сервер |
| **NaiveProxy** | `caddy-naive` | Трафик уровня Chromium по HTTPS (HTTP/2 и QUIC/HTTP3), встроенные заглушки |
| **Mieru** | `mita` | Мультиплексируемый TCP/UDP туннель с поддержкой диапазонов портов |
| **TGWEB** | `telemt` | Telegram WebProxy (`tg://webproxy`), root и path-ссылки с DD-секретом |

---

## 🛠 Возможности панели

### Подписки, ссылки и маршрутизация
- **Мультиформатные подписки:** автодетект User-Agent и отдача конфигов для `Happ` (включая `crypt4`/`crypt5`), `Clash / Mihomo`, `sing-box 1.14+`, `Xray/V2Ray`, `Base64`, `JSON`, а также экспорт для роутеров **OpenWrt (`Podkop` и `OpenClash`)**.
- **Привязка клиентов и кеш:** гранулярный доступ к нодам на клиента (`allNodes` или выборочные ноды `ClientNode`), **ETag / SRR-кэширование** подписок, кастомные шаблоны (`SubscriptionTemplates`) и правила маршрутизации **SRR**.
- **QR-коды и ссылки:** генерация URI и QR-кодов для всех 11 протоколов прямо из карточки клиента (включая `NaiveProxy`, `Mieru` и `tg://webproxy`).
- **Лимиты и безопасность трафика:** квоты трафика, стратегии сброса, сроки действия, ограничение устройств (**HWID**), обнаружение торрентов/нарушений.

### Парк нод и диагностика
- **Xray Config Studio:** встроенный редактор конфигов с валидацией через реальный `xray run -test` перед применением.
- **Пробы и проверки:** проверка доступности портов и инбаундов (`probe`), SNI-сканер, предпроверки конфликтов портов и форматов `FinalMask`.
- **Наблюдаемость в реальном времени:** SSE-стриминг системных и ядерных логов, SSE-телеметрия нод (CPU/RAM/диск/сеть/аптайм), активные сессии клиентов, экспорт метрик для **Prometheus** (`/metrics`).
- **Управление версиями:** отображение версий бинарников `mypanel3`, `xray`, `sing-box`, `caddy-naive`, `mita`, `telemt` и централизованное обновление агентов/ядер.

### Безопасность и доступ
- **Аутентификация:** Argon2/bcrypt хэши, `HttpOnly; SameSite=Lax; Secure` cookies, **2FA (TOTP)**, **Passkeys (WebAuthn)**, **Telegram OAuth**.
- **mTLS и защита периметра:** собственный CA панели для выдачи/ротации клиентских и серверных сертификатов (`ServerAuth`), строгий SSRF-валидатор адресов нод/вебхуков без редиректов, постоянное по времени сравнение `NODE_SECRET`, `ALLOWED_PANEL_IPS` на агентах.
- **RBAC и аудит:** роли (`SUPER_ADMIN`, `ADMIN`, `RESELLER`), API-ключи с гранулярными правами (`{resource}:manage`), полный журнал аудита действий (`AuditLog`).

### Эксплуатация и автоматизация
- **Бэкапы PostgreSQL:** ручные и по cron сжатые дампы `.sql.gz` с выгрузкой **локально**, в **Telegram** или **S3**, плюс потоковое скачивание из UI.
- **Перенос конфигурации (`v1 / v2`):** экспорт/импорт топологии нод, инбаундов, клиентов и маршрутов в JSON/YAML с режимом проверки `Dry-Run`.
- **Вебхуки и биллинг:** подписанные уведомления **HMAC-SHA256** (`X-Webhook-Signature`), тарифные планы (`Plans`), реселлерские квоты и учёт расходов на серверы (`InfraBilling`).

---

## 📦 Быстрая установка

Поддерживаются **Debian 11/12+** и **Ubuntu 20.04–24.04+** на архитектурах **`amd64`** и **`arm64`**.
Установщик сам поставит зависимости, настроит `UFW`, выпустит сертификаты Let's Encrypt и при необходимости соберёт бинарник.

Запуск от `root` (или с `sudo`):

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Velio322/proxy-panel-v4/main/install.sh)
```

> При повторном запуске на уже развёрнутом сервере мастер предложит обновить бинарник с сохранением БД и ключей либо перенастроить параметры.

<details>
<summary><b>1. Панель + локальная нода на одном сервере (<code>--mode both</code>)</b></summary>

Подходит для запуска всей инфраструктуры на одном VPS (потребуются 2 домена: для админки и для подписок):
- ставит PostgreSQL, `mypanel3`, `Caddy` + `HAProxy` SNI-мультиплексор на `:443` (HTTPS панели/подписок и Xray Reality работают на одном порту `:443`);
- на домене подписок открывает только `/sub/*` и `/api/v1/client/*`;
- ставит прокси-ядра, включает TCP BBR и автоматически регистрирует локальную ноду на порту управления `2222`.

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Velio322/proxy-panel-v4/main/install.sh) \
  --mode both \
  --domain panel.example.com \
  --sub-domain sub.example.com \
  --email admin@example.com
```

</details>

<details>
<summary><b>2. Только управляющая панель (<code>--mode panel</code>)</b></summary>

Лёгкий Control Plane без прокси-ядер на мастер-сервере (требуются `--domain` и `--sub-domain`):

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Velio322/proxy-panel-v4/main/install.sh) \
  --mode panel \
  --domain panel.example.com \
  --sub-domain sub.example.com \
  --email admin@example.com
```

</details>

<details>
<summary><b>3. Только внешняя нода (<code>--mode node</code> + 10 Self-Steal заглушек)</b></summary>

Выделенный прокси-сервер под управлением основной панели:
- может развернуть многостраничный **сайт-заглушку для Self-Steal Reality** (выбор из **10 готовых шаблонов** в [`decoys/`](decoys/) или случайный) на `127.0.0.1:9443`, оставляя `:443` свободным для Xray;
- ограничивает доступ к порту агента `2222` через `ALLOWED_PANEL_IPS` и правило `UFW`.

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Velio322/proxy-panel-v4/main/install.sh) \
  --mode node \
  --master-url 'https://panel.example.com' \
  --panel-ip '<PANEL_IP>' \
  --node-domain 'node1.example.com' \
  --self-steal --decoy random \
  --node-name 'EU-1' \
  --node-secret '<NODE_SECRET>' \
  -y
```

</details>

<details>
<summary><b>4. Подключение новой ноды прямо из веб-интерфейса</b></summary>

1. Откройте **Ноды → Добавить ноду**, укажите домен/IP сервера и порт управления `2222`.
2. Скопируйте сгенерированную однострочную команду и выполните её на новом VPS — панель сама отдаст установочный скрипт и бинарник с проверкой `X-Binary-Sha256`.

</details>

---

## 🔄 Обновление и удаление

**Обновление до актуальной версии (`--upgrade`):**

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Velio322/proxy-panel-v4/main/install.sh) --upgrade
```

**Удаление служб и бинарника (добавьте `--purge` для удаления конфигов и БД):**

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Velio322/proxy-panel-v4/main/uninstall.sh)
```

---

## 🧰 CLI-команды и сборка

### CLI бинарника `mypanel3`

```text
mypanel3 [--env-file <PATH>] [--log-format text|json] <COMMAND>

Commands:
  serve         Run the master panel HTTP/WebSocket server (default)
  agent         Run the node worker agent daemon
  migrate       Run database migrations and exit
  admin create  Create an admin user (--username, --password, --email, --if-missing)
  node create   Register a node in DB (--name, --host, --port, --api-port, --secret, --if-missing)
  gen-secrets   Print fresh JWT_SECRET, ENCRYPTION_KEY, and METRICS_TOKEN values
```

### Docker Compose

```bash
cp .env.example .env
docker compose up -d
docker compose exec mypanel3 mypanel3 admin create --username admin --if-missing
```

### Сборка из исходников (Rust `>= 1.89`, Node.js `>= 20`)

```bash
cd client && npm ci && npm run build && cd ..
SQLX_OFFLINE=true cargo build --release --bin mypanel3
```

Подробная документация по всем флагам установщика, портам и режимам TLS: [`docs/install.md`](docs/install.md).
