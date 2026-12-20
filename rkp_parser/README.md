# Bunker RKP Parser

Интерактивный консольный парсер для Termux с live-прогрессом.

## Установка

```bash
cd ~/Bunker-Auto-Engine
git pull
python rkp_parser/menu.py
```

Первичная установка зависимостей и ядер:

```bash
bash rkp_parser/install_termux.sh
```

## Меню

- Запуск проверки: Xray / Mihomo / оба независимыми проходами.
- Настройка параллельности и лимита узлов.
- Живой прогресс TCP и движков: проверено из общего числа, процент, найдено рабочих, скорость и примерное оставшееся время.
- Управление списками источников, Telegram-каналов, blacklist и whitelist.
- Просмотр числа результатов и установка/обновление ядер.

## Поддержка

Поддерживаются VLESS, VMess, Trojan и Hysteria2 в зависимости от движка. Shadowsocks исключается. Telegram-каналы читаются через публичные web previews без авторизации. Вывод — в `output/`.

Xray и Mihomo запускаются отдельными проходами, не в смешанном процессе. Проверка TCP — предварительный фильтр; Hysteria2 сохраняется для проверки Mihomo, поскольку использует UDP.


## Live-панель

При запуске из меню экран обновляется на месте раз в секунду: этап, прогресс, скорость, ETA и количество рабочих узлов. Подробные сообщения источников и ошибки записываются в `output/debug.log`, а не прокручиваются на экране. TCP-предфильтр использует отдельный пул до 128 потоков и таймаут 1.5 секунды по умолчанию; число потоков движков Xray/Mihomo настраивается отдельно.


## Пакетная проверка движками

Xray и Mihomo больше не запускаются отдельным процессом для каждого узла. Каждый движок запускается один раз на пачку (по умолчанию 64 узла, настраивается через `batch_size` в `config.json`). Xray получает отдельный локальный SOCKS-вход и outbound на каждый узел; Mihomo загружает пачку прокси в один процесс и проверяет их через External Controller API. После каждой пачки рабочие URI сохраняются в `output/xray.partial.txt` или `output/mihomo.partial.txt`, чтобы частичный результат переживал остановку процесса.

Это архитектурное ускорение, а не обещание конкретной скорости: фактическое время зависит от запуска ядра, DNS, удалённых серверов и сети. Первый запуск после обновления нужно проверить на телефоне.


### Android / Termux: low-memory preset

The default engine batch is now 8 nodes (configurable from 4 to 16). Xray waits for each local SOCKS inbound to become ready and launches only one curl probe per node, with at most four simultaneous curl processes. Mihomo delay checks are also limited to four concurrent requests. This preset is intentionally conservative after Android terminated the previous 64-node run with signal 9. Increase `batch_size` only after a stable device test.


### Xray speed tuning (Termux)

The Android preset uses 16 nodes per Xray process (hard cap 24), up to 8 simultaneous probes, and a 3-second HTTP probe timeout. This reduces repeated core startup and avoids long waits on unresponsive proxies while keeping batch memory bounded. A short timeout can miss slow/high-latency nodes; increase it in `run_xray_batch` if completeness matters more than speed.
