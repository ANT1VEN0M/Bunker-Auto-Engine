# 🐈‍⬛ BUNKER AUTO-ENGINE | АВТОПИЛОТ ПОДПИСОК

> 🔐 Безопасность ключей и защита публикации подписок: [инструкция](https://github.com/ANT1VEN0M/Bunker-Auto-Engine/blob/main/docs/SECRETS_AND_PUBLISHING.md).
> 📊 Рейтинг проверенных серверов (диагностический, не меняет состав подписок): [методика](https://github.com/ANT1VEN0M/Bunker-Auto-Engine/blob/main/docs/QUALITY_SCORING.md) • [JSON-отчёт](https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/quality_report.json).
> 🩺 Состояние источников парсинга (без URL-токенов): [описание](https://github.com/ANT1VEN0M/Bunker-Auto-Engine/blob/main/docs/SOURCE_HEALTH.md) • [JSON-отчёт](https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/source_health.json).
> 📦 Машиночитаемый манифест фидов (количество нод и время генерации): [JSON](https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/feed_manifest.json).
> 📈 История количества нод по последним запускам: [JSON](https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/feed_history.json).
> 🟢 Публичный дашборд статуса (API Titan, фиды, здоровье источников, история): [status.html](https://ant1ven0m.github.io/Bunker-Auto-Engine/status.html).
> ⚡ Telegram-подписки из постов собираются параллельно; одинаковые вложенные URL загружаются один раз.
> 🌐 Публичные статические фиды сначала читаются обычным клиентом; Happ-режим остаётся резервом, а для остальных источников порядок не меняется.
> 🧪 Глубокая проверка Xray: при ошибке пакета повторно проверяются группы серверов, а не каждый узел по отдельности: [методика](https://github.com/ANT1VEN0M/Bunker-Auto-Engine/blob/main/docs/XRAY_BATCH_VALIDATION.md).

> **Автоматический генератор подписок для BunkerVPN, Karing, Streisand, v2rayNG, Happ, NekoBox, Shadowrocket, Hiddify и v2rayN.**  
> Обновляется дважды в час (каждые 30 минут) через GitHub Actions. **89 проверенных источников** (включая Pozor Bond LexaVercelbot матрицы), глубокая фильтрация через реальное ядро **Xray Core (HTTP 204 real traffic)**, дедупликация и встроенный **Cloudflare WARP+ (порт 880) & WARP-MASQUE (HTTP/3)**.

---

### 🌐 Подключение в 1 клик для iPhone (iOS), iPad и ПК (Windows / Mac)
Для быстрого подключения без ручного ввода ссылок используйте наш официальный портал:  
👉 **[https://ant1ven0m.github.io/Bunker-Auto-Engine/](https://ant1ven0m.github.io/Bunker-Auto-Engine/)**

* 🍏 **iOS (iPhone/iPad):** автоматическое добавление в приложение **Karing** в 1 клик. Встроенный **Инспектор & Конвертер** разбирает VLESS, VMess, Trojan, Shadowsocks, Hysteria 2, Happ, NapsternetV, Dark Tunnel, OpenVPN и qWDTT/WDTT, а для основных протоколов умеет экспортировать готовый профиль **Mihomo / Clash YAML**.
* 🎮 **Бункерные коты:** мини-игра прямо на портале — [`cats.html`](https://ant1ven0m.github.io/Bunker-Auto-Engine/cats.html). Лови пакеты, золотые ноды, подарки и рыбок, уклоняйся от блокировок (с каждой волной их всё больше, а темп растёт); есть события ⚡ разгон ×2, 🐌 замедление, 🧱 стена-фаервол с проёмом, бонусы 🚀 ускорение кота, 🧲 магнит и ❄️ заморозка блокировок. Игрок вводит имя перед стартом; 🏆 общая таблица рекордов для всех котят хранит имя, лучший счёт и волну в API Bunker (`/api/cats/`) без IP и телеметрии. Режимы: 🎯 челлендж дня с детерминированным модификатором (шторм/турбо/плотный трафик/тонкий канал), 🏆 турнир выходного дня по сб–вс МСК и 💀 хардкор с одной жизнью; у каждого режима своя таблица. Каждая 3-я волна — босс-атака DDoS/ТСПУ, в профиле — 8 достижений и 4 скина кота. На устройстве остаются личная статистика и локальная таблица как офлайн-фолбэк; 🎄 новогодняя тема добавляет снег, гирлянду, колпак и мелодию (Jingle Bells на WebAudio). Работает в браузере и Telegram.
* 💻 **Windows (ПК):** фирменный клиент **[BunkerVPN для Windows v1.0.25](https://github.com/ANT1VEN0M/BunkerVPN-Windows)** (Game Booster, Full-Cone UDP, Discord Voice & Brawl Stars Fix, TUN, Виджет сервисов ТСПУ, URL Test, Автосортировка по пингу, 1-Click Автообновление).
* 🤖 **Android:** фирменный клиент **[BunkerVPN v1.4.17](https://github.com/ANT1VEN0M/BunkerVPN/releases/tag/v1.4.17)** (Мульти-зеркальный In-App загрузчик без зависания на 0%, 1-Click запуск туннеля, фикс Firefox в Root-режиме, стелс bkr0, каталог YouTube 4K; чёрная AMOLED-тема по умолчанию, без фиолетовой палитры).
* 📡 **Мониторинг сети:** утилита **[Bunker URL Test v1.1.11 Universal](https://github.com/ANT1VEN0M/Bunker-Url-Test/releases/tag/v1.1.11)** (Live Network Monitor доступности сервисов и цензуры ТСПУ для Android: проверки на OkHttp, синхронизация виджета и плитки QS, чёрно-красная палитра; новая подпись — при переходе со старой версии нужна переустановка).
* 🎮 **BunkerPing v0.5.2:** [Android и Desktop](https://github.com/ANT1VEN0M/BunkerPing/releases/tag/v0.5.2) — оптимизация WARP / WireGuard / MASQUE под игровые профили.
* 💖 **Поддержать Бункер Кота:** [СБП перевод в 1 клик (Озон Банк)](https://finance.ozon.ru/apps/sbp/ozonbankpay/01a1daa7-59df-7009-9fee-796763044ce6) • [Telegram Boost](https://t.me/boost/BUNKER_KOTA)

---

### 📊 Статус системы (Real-Time)
- 🕒 **Последнее авто-обновление:** `2027-01-01 14:29:40 МСК` (`2027-01-01 11:29:40 UTC`)
- 🟢 **Всего активных проверенных нод:** `392`
- 👑 **Золотая выборка (TOP-25 VIP):** `40`
- ⚡ **WARP-MASQUE (HTTP/3) & WARP+ (880):** Активные профили с client_id и CONNECT-IP в топе фидов
- 🎮 **Discord Voice & Gaming (Full-Cone UDP):** `100`
- 🌍 **Мировой Микс (YouTube / DPI):** `129`
- 🤍 **Белый список (RU / BY):** `19`
- 🏭 **Завод / Проходная (443 & 53 DNS):** `19`
- ⚡ **Турбо-серверы (Минимальный пинг):** `129`
- 📺 **YouTube 4K Ultra (Без буферизации):** `60`
- 💬 **Пожарный канал для Telegram:** `46`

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

### 👑 1. Золотая Выборка (TOP-25 VIP • Германия, Нидерланды, Финляндия, США)
*Элитный пул из ТОП-25 самых быстрых и стабильных серверов.* Только протоколы **VLESS-Reality**, **Hysteria 2 (QUIC)** и **Trojan TLS** на портах `443` и `8443` с ультранизким пингом и 100% устойчивостью к блокировкам ТСПУ.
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
*Идеально для Discord, онлайн-игр и стримов.* Серверы с обязательной поддержкой **Full-Cone UDP**, протоколы **Hysteria 2 (QUIC)** и **Cloudflare WARP+ (WireGuard)**. Голосовой канал подключается мгновенно без зависания на «Подключение к RTC».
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
Серверы в России и Беларуси. Трафик идёт как внутрироссийский, вышки сотовой связи его не трогают.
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
Специальный канал связи для гарантированной работы Telegram:
```text
https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/tg_b64.txt
```

#### 🚀 Прямые MTProto-прокси (работают внутри самого Telegram без VPN):
- [🔗 Подключить MTProto Прокси #1 (в 1 клик прямо в Telegram)](https://t.me/proxy?server=185.19.33.63&port=443&secret=eed685c28dc6aa2cd989f8c90344159be47777772e6d6963726f736f66742e636f6d)
- [🔗 Подключить MTProto Прокси #2 (в 1 клик прямо в Telegram)](https://t.me/proxy?server=xxxxxxxxxxxxxx.top&port=443&secret=ee7878787878787878b66e57cc03438ef678787878787878787878787878782e746f70)
- [🔗 Подключить MTProto Прокси #3 (в 1 клик прямо в Telegram)](https://t.me/proxy?server=zzzzzzzzzzzzzzzz.top&port=443&secret=ee7a7a7a7a7a7a7a7a32dee75c442b80cb7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a2e746f70)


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
> Трафик инкапсулируется внутри легитимных HTTPS/QUIC-потоков на домены `zt-masque.cloudflareclient.com` (Zero Trust) и `consumer-masque`. Для ТСПУ и DPI это неотличимо от обычного защищенного веб-сёрфинга, что позволяет обходить блокировки WireGuard и нестандартных UDP-портов. Встроен автотест через `https://www.gstatic.com/generate_204` с автоматическим переключением на H2 (TCP) при глушении UDP.

- **Sing-box (v1.10+) Нативный JSON:**  
  `https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/warp_masque.json`  
  *(Зеркало РФ:* `https://ghfast.top/https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/warp_masque.json`*)*
- **Mihomo / Clash.Meta / Clash Verge Rev YAML:**  
  `https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/warp_masque.yaml`  
  *(Зеркало РФ:* `https://ghfast.top/https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/warp_masque.yaml`*)*
- **Универсальная подписка (AntiNET / NekoBox / v2rayNG / Karing / Streisand / Happ):**  
  `https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/warp_masque_b64.txt`  
  *(Зеркало РФ:* `https://ghfast.top/https://raw.githubusercontent.com/ANT1VEN0M/Bunker-Auto-Engine/main/sub/warp_masque_b64.txt`*)*  
  *(100% совместимо, порты 880/2408/443, Amnezia noise и client_id reserved — без ошибок `[нет модуля]`)*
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
- 🌑 **[@titandarkness](https://t.me/titandarkness) (Titan Darkness)** — главный спонсор Бункера Кота по ресурсам, благодаря которому создано большинство проектов.
- 📡 **Никитка ([RKPchannel / URLSources](https://t.me/urlsources))** — за наработки по чистке конфигов Xray 26, двухпроходному Happ-спуфингу и базу 253 RU-хостингов.
- 🐈‍⬛ **Сообщество Бункера Кота ([@BUNKER_KOTA](https://t.me/BUNKER_KOTA))**
