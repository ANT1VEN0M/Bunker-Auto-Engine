# 🐈‍⬛ BUNKER AUTO-ENGINE | АВТОПИЛОТ ПОДПИСОК

> 🔐 Безопасность ключей и защита публикации подписок: [инструкция](https://github.com/ANT1VEN0M/Bunker-Auto-Engine/blob/main/docs/SECRETS_AND_PUBLISHING.md).
> 📊 Рейтинг проверенных серверов (диагностический, не меняет состав подписок): [методика](https://github.com/ANT1VEN0M/Bunker-Auto-Engine/blob/main/docs/QUALITY_SCORING.md) • [JSON-отчёт](https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/quality_report.json).
> 🩺 Состояние источников парсинга (без URL-токенов): [описание](https://github.com/ANT1VEN0M/Bunker-Auto-Engine/blob/main/docs/SOURCE_HEALTH.md) • [JSON-отчёт](https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/source_health.json).
> 📦 Машиночитаемый манифест фидов (количество нод и время генерации): [JSON](https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/feed_manifest.json).
> 📈 История количества нод по последним запускам: [JSON](https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/feed_history.json).
> ⚡ Telegram-подписки из постов собираются параллельно; одинаковые вложенные URL загружаются один раз.
> 🌐 Публичные статические фиды сначала читаются обычным клиентом; Happ-режим остаётся резервом, а для остальных источников порядок не меняется.
> 🧪 Глубокая проверка Xray: при ошибке пакета повторно проверяются группы серверов, а не каждый узел по отдельности: [методика](https://github.com/ANT1VEN0M/Bunker-Auto-Engine/blob/main/docs/XRAY_BATCH_VALIDATION.md).

> **Автоматический генератор подписок для BunkerVPN, Karing, Streisand, v2rayNG, Happ, NekoBox, Shadowrocket, Hiddify и v2rayN.**  
> Обновляется каждый час на GitHub Actions. **90 источников в конфигурации** (доступность и число полученных узлов меняются от запуска к запуску, включая Pozor Bond LexaVercelbot матрицы), глубокая фильтрация через реальное ядро **Xray Core (HTTP 204 real traffic)**, дедупликация и встроенный **Cloudflare WARP+ (порт 880) & WARP-MASQUE (HTTP/3)**.

---

### 🌐 Подключение в 1 клик для iPhone (iOS), iPad и ПК (Windows / Mac)
Для быстрого подключения без ручного ввода ссылок используйте наш официальный портал:  
👉 **[https://ant1ven0m.github.io/Bunker-Auto-Engine/](https://ant1ven0m.github.io/Bunker-Auto-Engine/)**

* 🍏 **iOS (iPhone/iPad):** автоматическое добавление в приложение **Karing** в 1 клик.
* 💻 **Windows (ПК):** фирменный клиент **[BunkerVPN для Windows v1.0.25](https://github.com/ANT1VEN0M/BunkerVPN-Windows)** (TUN, Game Booster, Full-Cone UDP, Discord Voice, автосортировка по пингу, восстановление системного прокси и защита пользовательских настроек).
* 🎮 **BunkerPing v0.5.2:** [Android и Desktop](https://github.com/ANT1VEN0M/BunkerPing/releases/tag/v0.5.2) — подбор маршрута WARP / AmneziaWG / WireGuard / MASQUE под игровые профили и текущую сеть.
* 🤖 **Android:** фирменный клиент **[BunkerVPN v1.4.16](https://github.com/ANT1VEN0M/BunkerVPN/releases/tag/v1.4.16)** (Мульти-зеркальный In-App загрузчик без зависания на 0%, 1-Click запуск туннеля, фикс Firefox в Root-режиме, стелс bkr0, каталог YouTube 4K).
* 📡 **Мониторинг сети:** утилита **[Bunker URL Test v1.1.11 Universal](https://github.com/ANT1VEN0M/Bunker-Url-Test)** (Live Network Monitor доступности сервисов и цензуры ТСПУ для Android: Edge-to-Edge UI, параллельные проверки 7 встроенных сервисов (включая Cloudflare, Gstatic и Firefox), постоянная цифровая подпись до 2054 г.).
* 💖 **Поддержать Бункер Кота:** [СБП перевод в 1 клик (Озон Банк)](https://finance.ozon.ru/apps/sbp/ozonbankpay/01a1daa7-59df-7009-9fee-796763044ce6) • [Telegram Boost](https://t.me/boost/BUNKER_KOTA)

---

### 📊 Последний опубликованный снимок фидов
- 🕒 **Последнее авто-обновление:** `2026-12-25 04:56:12 МСК` (`2026-12-25 01:56:12 UTC`)
- 🟢 **Активных нод по последнему отчёту:** `189`
- 👑 **Золотая выборка (TOP-пул):** `40`
- ⚡ **WARP-MASQUE (HTTP/3) & WARP+ (880):** Активные профили с client_id и CONNECT-IP в топе фидов
- 🎮 **Discord Voice & Gaming (Full-Cone UDP):** `79`
- 🌍 **Мировой Микс (YouTube / DPI):** `79`
- 🤍 **Белый список (RU / BY):** `5`
- 🏭 **Завод / Проходная (443 & 53 DNS):** `5`
- ⚡ **Турбо-серверы (Минимальный пинг):** `79`
- 📺 **YouTube 4K Ultra (Без буферизации):** `60`
- 💬 **Пожарный канал для Telegram:** `22`

---

### 🖥️ Ручной запуск и веб-панель (Termux / Linux)
Локальная веб-панель на Python stdlib (без Flask/FastAPI): запуск движка в фоне, живой журнал, остановка, статус фидов, тайминги, просмотр и скачивание файлов `sub/`.
```bash
python3 -m engine.web_panel
```
Открой в браузере `http://127.0.0.1:8787`. Кнопка **«Подготовить ядра»** сама скачает Xray-core и sing-box под архитектуру (x86_64 / arm64 / armv7), включая Termux + proot Ubuntu (для Android выбирается отдельная сборка sing-box, уже установленные ядра в `PATH` переиспользуются). Движок проверяет до 100 000 кандидатов, Hysteria 2 проходит глубокую проверку через sing-box, Shadowsocks исключён. Для доступа с другого устройства: `python3 -m engine.web_panel --host 0.0.0.0 --token <секрет>`. Подробная инструкция: [docs/WEB_PANEL.md](https://github.com/ANT1VEN0M/Bunker-Auto-Engine/blob/main/docs/WEB_PANEL.md).

---

## 🔗 Вечные ссылки на подписки (Вставь один раз — обновляется само)

Добавь эти ссылки в своё приложение один раз. При обновлении подписки ты всегда будешь получать самые свежие и быстрые серверы!

### 👑 1. Золотая Выборка (TOP-40 • Германия, Нидерланды, Финляндия, США)
*Подборка узлов с лучшими результатами последней проверки.* Используются **VLESS-Reality**, **Hysteria 2 (QUIC)** и **Trojan TLS**; фактическая скорость, задержка и доступность зависят от сети и могут меняться между запусками.
```text
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/gold_b64.txt
```
*Зеркало для РФ без блокировок (ghfast.top):*
```text
https://ghfast.top/https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/gold_b64.txt
```
*В открытом виде (список ключей):*
```text
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/gold.txt
```
*JSON формат (Sing-box / Hiddify / Amnezia):*
```text
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/gold.json
```
*Зеркало jsDelivr:*
```text
https://cdn.jsdelivr.net/gh/ANT1VEN0M/Bunker-Auto-Engine@latest/sub/gold_b64.txt
```

---

### 2. 🎮 Discord Voice & Gaming (Специальный фикс голосовых каналов и стримов)
*Подборка для Discord, онлайн-игр и стримов.* Приоритет отдан узлам и протоколам с поддержкой UDP. Качество голосовой связи зависит от маршрута, провайдера и текущей нагрузки.
```text
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/discord_b64.txt
```
*Зеркало для РФ без блокировок (ghfast.top):*
```text
https://ghfast.top/https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/discord_b64.txt
```
*Зеркало jsDelivr:*
```text
https://cdn.jsdelivr.net/gh/ANT1VEN0M/Bunker-Auto-Engine@latest/sub/discord_b64.txt
```

---

### 3. 🌍 Мировой Микс (YouTube, Instagram, Обход ТСПУ/DPI)
Рекомендуется для повседневного сёрфинга и тяжёлого видео в 4K.
```text
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/mix_b64.txt
```
*Зеркало для РФ без блокировок (ghfast.top):*
```text
https://ghfast.top/https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/mix_b64.txt
```
*Зеркало jsDelivr:*
```text
https://cdn.jsdelivr.net/gh/ANT1VEN0M/Bunker-Auto-Engine@latest/sub/mix_b64.txt
```

---

### 4. 🤍 Белый список «БС» (Работа в условиях глушения мобильного интернета)
Подборка узлов в России и Беларуси для сценариев с ограниченным мобильным доступом. Доступность зависит от оператора, региона и действующих сетевых ограничений; принадлежность IP к RU/BY сама по себе не гарантирует обход ограничений.
```text
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/bs_b64.txt
```
*Зеркало для РФ без блокировок (ghfast.top):*
```text
https://ghfast.top/https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/bs_b64.txt
```
*Зеркало jsDelivr:*
```text
https://cdn.jsdelivr.net/gh/ANT1VEN0M/Bunker-Auto-Engine@latest/sub/bs_b64.txt
```

---

### 5. 🏭 Завод / Проходная (Бронебойный фильтр 443 и 53 портов)
Строго серверы на портах `443` (стандартный HTTPS) и `53` (DNS), спасающие возле режимных объектов, проходных и заводов, где глушат нестандартные порты.
```text
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/factory_b64.txt
```

---

### 6. ⚡ Турбо (Топ самых низкопинговых серверов)
```text
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/fast_b64.txt
```

---

### 7. 💬 Пожарный канал Telegram SOS (Когда всё остальное лежит)
Дополнительный канал связи для Telegram на случай проблем с основным подключением:
```text
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/tg_b64.txt
```

#### 🚀 Прямые MTProto-прокси (работают внутри самого Telegram без VPN):
- [🔗 Подключить MTProto Прокси #1 (в 1 клик прямо в Telegram)](https://t.me/proxy?server=edgespindle.org&port=443&secret=eebec6acb2a5464709485d7cbeedd8612b686f66662e7275)
- [🔗 Подключить MTProto Прокси #2 (в 1 клик прямо в Telegram)](https://t.me/proxy?server=cdnbarrel.org&port=443&secret=ee7e417407b715ff26d9fafff34e31a33b686f66662e7275)
- [🔗 Подключить MTProto Прокси #3 (в 1 клик прямо в Telegram)](https://t.me/proxy?server=objectpeak.org&port=443&secret=ee15d9244d7aa802e81b1736133fe059c5686f66662e7275)


---

### 8. 📺 YouTube 4K Ultra (Специальный пул без буферизации под ТСПУ)
Серверы, прошедшие сквозную проверку пробития ТСПУ на видеопотоках YouTube (4K 60fps без зависаний):
```text
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/youtube_b64.txt
```
*Зеркало для РФ без блокировок (ghfast.top):*
```text
https://ghfast.top/https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/youtube_b64.txt
```
*В открытом виде (список ключей):*
```text
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/youtube.txt
```
*Зеркало jsDelivr:*
```text
https://cdn.jsdelivr.net/gh/ANT1VEN0M/Bunker-Auto-Engine@latest/sub/youtube_b64.txt
```

---

## ⚡ Cloudflare WARP-MASQUE (HTTP/3 & HTTP/2 CONNECT-IP)
> **Бронебойный протокол RFC 9484 (CONNECT-IP over QUIC / HTTP/3 & HTTP/2) через Anycast Cloudflare (`162.159.198.1:443`).**  
> Трафик инкапсулируется внутри легитимных HTTPS/QUIC-потоков на домены `zt-masque.cloudflareclient.com` (Zero Trust) и `consumer-masque`. Такой транспорт может работать в сетях, где обычный WireGuard или нестандартные UDP-порты ограничены. Фактическая доступность зависит от фильтрации и поддержки HTTP/3 или HTTP/2 на конкретной сети. Встроен автотест через `https://www.gstatic.com/generate_204` с автоматическим переключением на H2 (TCP) при глушении UDP.

- **Sing-box (v1.10+) Нативный JSON:**  
  `https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/warp_masque.json`  
  *(Зеркало РФ:* `https://ghfast.top/https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/warp_masque.json`*)*
- **Mihomo / Clash.Meta / Clash Verge Rev YAML:**  
  `https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/warp_masque.yaml`  
  *(Зеркало РФ:* `https://ghfast.top/https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/warp_masque.yaml`*)*
- **Универсальная подписка (AntiNET / NekoBox / v2rayNG / Karing / Streisand / Happ):**  
  `https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/warp_masque_b64.txt`  
  *(Зеркало РФ:* `https://ghfast.top/https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/warp_masque_b64.txt`*)*  
  *(Вариант с портами 880/2408/443, Amnezia noise и client_id reserved. Совместимость зависит от версии клиента и поддержки соответствующих параметров.)*
- **Hiddify URI (экспериментальный warp:// формат):**  
  `https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/warp_masque_hiddify_b64.txt`  
  *(Зеркало РФ:* `https://ghfast.top/https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/warp_masque_hiddify_b64.txt`*)*

---

## 🔌 Плагины для Telegram (AyuGram / ExteraGram / NimarkoGram)

Фирменные плагины для Telegram-клиентов на движке exteraGram:
- 💫 **[Bunker Neon Loader v1.3.1](https://github.com/ANT1VEN0M/Bunker-Auto-Engine/raw/main/plugins/bunker_neon_loader.plugin)** — Ультра-стабильный неоновый RGB-спиннер/лоадер загрузки медиа (фото, видео, кружочки, файлы) для AyuGram/ExteraGram.
- 🌐 **[Bunker Chat Translator v1.2.7](https://github.com/ANT1VEN0M/Bunker-Auto-Engine/raw/main/plugins/bunker_chat_translator.plugin)** — Инлайн-переводчик чатов в реальном времени (Anti-Crash Edition, плавный запуск без сбоев жизненного цикла).
- 📋 **Репозиторий плагинов (URL для добавления в клиент):**  
  `https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/plugins/extera-plugins.json`

---

## 📦 Разделение по протоколам
Для специфических клиентов или роутеров:
- **VLESS:** `https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/protocols/vless_b64.txt`
- **VMess:** `https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/protocols/vmess_b64.txt`
- **Trojan:** `https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/protocols/trojan_b64.txt`
- **Hysteria 2:** `https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/protocols/hy2_b64.txt`

---

## 📲 Как подключить подписку?

### В приложении Karing (iOS / Windows / Mac / Android):
1. Скопируй ссылку на подписку.
2. В приложении перейди в **Settings** ➔ **My Subscriptions** ➔ `+ Add`.
3. Вставь ссылку, нажми **Save** и включи VPN.

### В приложении v2rayNG / BunkerVPN (Android):
1. Скопируй ссылку выше.
2. Открой **BunkerVPN** / **v2rayNG** ➔ меню `☰` ➔ **Группы подписок**.
3. Нажми `+`, вставь ссылку и сохрани.
4. В меню выбери **«Обновить подписку»**.

---

## 👑 Сообщество Бункера Кота
- 💬 **Чат сообщества:** [@BUNKER_K0TA](https://t.me/BUNKER_K0TA)
- 👑 **Создатель:** [@k0tlux](https://t.me/k0tlux)

---

## 💖 Поддержка проекта Бункер Кота (Донаты)
Бункер развивается полностью независимо на чистом энтузиазме! Если наши конфиги, приложения и плагины помогают тебе оставаться на связи на максимальной скорости — поддержи проект:
- 💳 **Перевести по СБП (Озон Банк в 1 клик):** [https://finance.ozon.ru/apps/sbp/ozonbankpay/01a1daa7-59df-7009-9fee-796763044ce6](https://finance.ozon.ru/apps/sbp/ozonbankpay/01a1daa7-59df-7009-9fee-796763044ce6)
- 🚀 **Прокачать канал (Telegram Boost):** [https://t.me/boost/BUNKER_KOTA](https://t.me/boost/BUNKER_KOTA)
- 💎 **Криптовалюта (USDT / TON) и прямая связь:** [@k0tlux](https://t.me/k0tlux)

---

## ⚡ Взаимопиар и Реклама | Открыт к сотрудничеству
- 🤝 **Взаимопиар:** условия обсуждаются индивидуально
- 💰 **Прайс на рекламу в «Бункере Кота»:**
  - ▫️ 1 рекламный пост — **50 ₽**
  - ▫️ 2 рекламных поста — **80 ₽**
  - ▫️ 3 рекламных поста — **120 ₽**
  - ▫️ Закреп на 24 часа — **+30 ₽**
- 📩 **По вопросам рекламы и сотрудничества:** [@k0tlux](https://t.me/k0tlux)

---

## 🤝 Благодарности & Источники вдохновения (Credits)
- 📡 **Никитка ([RKPchannel / URLSources](https://t.me/urlsources))** — за наработки по чистке конфигов Xray 26, двухпроходному Happ-спуфингу и базу 253 RU-хостингов.
- 🐈‍⬛ **Сообщество Бункера Кота ([@BUNKER_KOTA](https://t.me/BUNKER_KOTA))**
