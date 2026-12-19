# 🖥️ Веб-панель Bunker Auto-Engine

Локальная веб-панель для ручного запуска и управления движком. Написана только на стандартной библиотеке Python (`http.server`, `subprocess`, `threading`) — Flask/FastAPI устанавливать не нужно.

## Возможности

- ▶ **Запуск движка** (`python3 -m engine.main`) в фоне с живым журналом.
- ■ **Остановка** текущего прогона вместе с дочерними процессами Xray/sing-box.
- ⬇ **Подготовка ядер**: автоматическая загрузка Xray-core и sing-box под текущую архитектуру (`x86_64`, `arm64`, `armv7` и др.) в системный временный каталог (в Termux — `$TMPDIR`, в Linux/proot — `/tmp`): `xray` и `sing-box`. В Termux/Android для sing-box выбирается Android-сборка, а уже установленные в `PATH` бинарники переиспользуются.
- 🎯 **Проверка и отбор**: наглядная панель этапов (сбор → парсинг → дедупликация → отбор → быстрая проверка → глубокая проверка → генерация), прогресс-бар, разбивка кандидатов по протоколам и счётчики TCP/UDP/WL/рабочих узлов.
- 📊 **Статус**: последний прогон, тайминги стадий, манифест фидов, качество нод, здоровье источников.
- 📁 **Файлы `sub/`**: просмотр, скачивание и копирование локальных ссылок вида `http://127.0.0.1:8787/files/gold_b64.txt`.
- 🔐 **Безопасность**: по умолчанию слушает только `127.0.0.1`; для не-loopback адреса обязателен токен; POST-запросы защищены заголовком `X-Bunker-Panel`; файлы отдаются только из `sub/`.

## Быстрый старт (Linux / сервер)

```bash
cd ~/Bunker-Auto-Engine
pip3 install -r requirements.txt
python3 -m engine.web_panel
```

Открой в браузере: **http://127.0.0.1:8787/**

Полезные параметры:

```bash
python3 -m engine.web_panel --port 8790
python3 -m engine.web_panel --host 0.0.0.0 --token <секрет>
BUNKER_PANEL_TOKEN=<секрет> python3 -m engine.web_panel --host 0.0.0.0
```

> Если панель слушает не `127.0.0.1`, без `--token` / `BUNKER_PANEL_TOKEN` она не запустится.

## Termux (Android) через proot Ubuntu

Панель и сам движок удобно запускать внутри Ubuntu. В Termux:

```bash
pkg update -y && pkg upgrade -y
pkg install -y proot-distro
proot-distro install ubuntu
termux-wake-lock
proot-distro login ubuntu
```

Внутри Ubuntu:

```bash
apt update && apt upgrade -y
apt install -y python3 python3-pip git ca-certificates
git clone https://github.com/ANT1VEN0M/Bunker-Auto-Engine.git ~/Bunker-Auto-Engine
cd ~/Bunker-Auto-Engine
pip3 install --break-system-packages -r requirements.txt
python3 -m engine.web_panel --host 127.0.0.1 --port 8787
```

Если GitHub не открывается напрямую, клонируй через зеркало:

```bash
git clone https://ghfast.top/https://github.com/ANT1VEN0M/Bunker-Auto-Engine.git ~/Bunker-Auto-Engine
```

Дальше открой в браузере телефона **http://127.0.0.1:8787/**.

1. Нажми **«⬇ Подготовить ядра»** — панель сама скачает arm64-сборки Xray-core и Android-сборку sing-box (внешние `curl`/`unzip`/`tar` не нужны).
2. Нажми **«▶ Запустить движок»** и следи за журналом.
3. Готовые файлы появятся в разделе **«Файлы sub/»**.

Ядра можно подготовить и без панели:

```bash
python3 -m engine.cores
```

На телефоне полный прогон (до 100 000 кандидатов, 160 потоков, глубокая проверка) может занять очень долго и сильно расходовать батарею; лимит можно уменьшить через `BUNKER_MAX_CANDIDATES`. Для постоянного обновления подписок лучше оставить GitHub Actions, а панель использовать для ручных запусков и проверок.

## Доступ с другого устройства / через SSH

Не открывай панель напрямую в интернет без токена. Предпочтительный вариант — SSH-туннель:

```bash
ssh -L 8787:127.0.0.1:8787 user@server
```

После этого панель с сервера доступна на `http://127.0.0.1:8787/` локально. Если нужен прямой доступ по сети:

```bash
BUNKER_PANEL_TOKEN='длинный-секрет' python3 -m engine.web_panel --host 0.0.0.0 --port 8787
```

При включённом токене открой `http://<адрес>:8787/?token=<токен>` или введи токен в появившемся поле. Токен не выводится в журналы и хранится в браузере только в `sessionStorage`.

## Что именно делает кнопка «Запустить движок»

Она выполняет `python3 -m engine.main` в каталоге репозитория:

- обновляет локальные файлы в `sub/` и `README.md`;
- **не** коммитит и не отправляет изменения в GitHub;
- при ошибке на этапе глубокой проверки не публикует непроверенные ноды (поведение движка сохранено).

Если нужно опубликовать результат — проверь изменения и сделай commit/push вручную или запусти workflow `Bunker Auto-Engine Subscriptions` в GitHub Actions.

## Переменные окружения

| Переменная | Назначение |
|---|---|
| `BUNKER_PANEL_TOKEN` | Токен доступа к панели (обязателен для не-loopback `--host`) |
| `BUNKER_MAX_CANDIDATES` | Максимум кандидатов на проверку (по умолчанию `100000`) |
| `BUNKER_MAX_HY2_VERIFIED` | Остановить глубокую проверку Hysteria 2 после N активных узлов (по умолчанию `0` — проверять все кандидаты) |
| `BUNKER_CORE_DIR` | Каталог для скачанных ядер (по умолчанию системный temp, в Termux `$TMPDIR`) |
| `BUNKER_XRAY_BIN` | Путь к бинарнику Xray-core (по умолчанию `<BUNKER_CORE_DIR>/xray`) |
| `BUNKER_SINGBOX_BIN` | Путь к бинарнику sing-box (по умолчанию `<BUNKER_CORE_DIR>/sing-box`) |
| `BUNKER_XRAY_URL` | Свой URL архива Xray-core (например, зеркало) |
| `BUNKER_SINGBOX_URL` | Свой URL архива sing-box |
| `GOOGLE_DRIVE_API_KEY` | Необязательный ключ для источников Google Drive (не отображается в панели) |

## API панели (кратко)

Все ответы — JSON. Для POST нужен заголовок `X-Bunker-Panel: 1`; если задан токен — также `X-Panel-Token` или `?token=`.

- `GET /api/overview` — окружение, ядра, фиды, качество, источники, файлы `sub/`, тайминги.
- `GET /api/job?since=<seq>` — состояние задачи и новые строки журнала.
- `POST /api/run` — запустить движок.
- `POST /api/stop` — остановить задачу.
- `POST /api/prepare-cores` — скачать Xray-core и sing-box.
- `GET /api/file?path=<путь>` — текстовый предпросмотр файла из `sub/`.
- `GET /files/<путь>` — отдать файл из `sub/` (например, для локальной подписки).

## Диагностика

- **«Не хватает Python-зависимостей»** — выполни `pip3 install -r requirements.txt` (в Termux/proot Ubuntu может понадобиться `--break-system-packages`).
- **Ядра не готовы** — нажми «Подготовить ядра» или проверь доступ к GitHub / задай зеркала через `BUNKER_XRAY_URL` и `BUNKER_SINGBOX_URL`.
- **Порт занят** — укажи другой: `--port 8790`.
- **Браузер не открывает `127.0.0.1` из proot** — проверь, что процесс панели не завершился, и попробуй `--host 0.0.0.0 --token <секрет>`, открыв адрес телефона в локальной сети.
- **Нужно откатить локальный ручной прогон** — `git checkout -- sub README.md` (если изменения ещё не закоммичены).
