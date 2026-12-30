# PAM Telegram Approval (PIM-PAM_telegram)

Репозиторий: [github.com/apotheosium/PIM-PAM_telegram](https://github.com/apotheosium/PIM-PAM_telegram)

PAM-модуль для SSH: при входе на сервер отправляет запрос в Telegram-бота с
кнопками «Разрешить» / «Отклонить» и пускает пользователя только после
подтверждения. В запросе есть IP входящего подключения с портом, имя и
отпечаток SSH-ключа, способ входа и максимум информации об IP (геолокация,
ASN/провайдер, PTR). Первый запуск использует одноразовый ключ привязки: вы
отправляете его боту, и приложение запоминает ваш Telegram-аккаунт навсегда
(переживает перезапуск сервиса и ребут). По умолчанию модель **fail-closed**:
нет ответа (таймаут, бот недоступен, демон не запущен, привязка не выполнена) —
вход запрещён.

## Архитектура

```
sshd (PAM, фаза session/auth)
   │  unix socket /run/pam-telegram/daemon.sock (0600, root)
   ▼
pam-telegram-daemon (Go, stdlib only, systemd unit, автостарт при загрузке)
   │  HTTPS Telegram Bot API (long polling getUpdates)
   │  state: /var/lib/pam-telegram/state.json (привязанный TG-пользователь и чат)
   │  audit: /var/log/pam-telegram/audit.log (JSONL)
   ▼
Telegram: сообщение с inline-кнопками → callback → решение
```

- `pam/pam_telegram.c` — PAM-модуль (`pam_telegram.so`). Работает в фазах
  `auth` и `session`, передаёт демону `PAM_USER`, `PAM_RHOST`, `PAM_RUSER`,
  `PAM_TTY`, `PAM_SERVICE`, PID и `SSH_CONNECTION` (если PAM его видит).
- `daemon/` — демон на Go (без внешних зависимостей): привязка пользователя
  по ключу, запросы в чат, кнопки, белый список, таймаут, аудит, обогащение
  запроса данными об SSH-ключе и IP.
- `daemon/state.go` — генерация ключа привязки и персистентное состояние.
- `daemon/enrich.go` — имя SSH-ключа (лог sshd + комментарий из
  `authorized_keys`) и геолокация IP.
- `config/config.example.json` — пример конфигурации.
- `systemd/pam-telegram-daemon.service` — hardened unit с `StateDirectory`,
  `RuntimeDirectory`, `LogsDirectory`.
- `pam.d/sshd.pam-telegram.example` — пример строки для `/etc/pam.d/sshd`.

## Установка

### Автоматическая установка скриптом

Скрипт `scripts/install.sh` собирает проект, устанавливает файлы, создаёт
конфиг, добавляет systemd-сервис в автозагрузку и запускает его:

```sh
git clone https://github.com/apotheosium/PIM-PAM_telegram.git /opt/PIM-PAM_telegram
cd /opt/PIM-PAM_telegram
make test                              # проверка сборки и тестов (по желанию)
sudo ./scripts/install.sh              # токен спросит интерактивно
# или сразу с токеном:
sudo BOT_TOKEN='123456789:AA...' ./scripts/install.sh
```

Если `BOT_TOKEN` не передан и конфиг ещё не заполнен, скрипт спросит токен
бота от @BotFather. Если оставить ввод пустым, файлы будут установлены,
сервис включён в автозагрузку, но не запущен — нужно будет вписать
`bot_token` в `/etc/pam-telegram/config.json` и выполнить
`sudo systemctl start pam-telegram-daemon`.

Что делает скрипт по шагам:

1. `make all` — собирает `pam/pam_telegram.so` и `daemon/pam-telegram-daemon`.
2. `make install` — устанавливает:
   - `/usr/local/sbin/pam-telegram-daemon`;
   - `/usr/local/sbin/pam-telegram-ctl` (управление, bypass, перепривязка);
   - `pam_telegram.so` в системный каталог PAM
     (`/lib/<архитектура>/security/`, например
     `/lib/x86_64-linux-gnu/security/pam_telegram.so`);
   - `/etc/systemd/system/pam-telegram-daemon.service`;
   - `/etc/pam-telegram/config.example.json`.
3. Создаёт `/etc/pam-telegram/config.json` (права `0600`) из примера, если его
   ещё нет, и подставляет `bot_token` (из переменной `BOT_TOKEN` или из
   интерактивного ввода).
4. `systemctl daemon-reload`, `systemctl enable pam-telegram-daemon`,
   `systemctl restart pam-telegram-daemon` (когда токен задан).
5. Печатает сгенерированный ключ привязки из
   `/var/lib/pam-telegram/pairing.key` (или сообщает, что привязка уже
   выполнена) и дальнейшие шаги.

Скрипт **не редактирует** `/etc/pam.d/sshd` автоматически — строку нужно
добавить вручную (см. ниже), чтобы случайно не заблокировать SSH.

### Установка вручную

```sh
# 1. Сборка и проверка
make test
make all

# 2. Установка файлов (можно переопределить PREFIX и PAM_MODULE_DIR)
sudo make install
#   PAM_MODULE_DIR=/lib/x86_64-linux-gnu/security по умолчанию определяется
#   автоматически через gcc -dumpmachine

# 3. Конфигурация
sudo install -d -m 0750 /etc/pam-telegram
sudo install -m 0600 config/config.example.json /etc/pam-telegram/config.json
sudo nano /etc/pam-telegram/config.json     # указать bot_token

# 4. Systemd: автозапуск при загрузке и после перезапуска
sudo systemctl daemon-reload
sudo systemctl enable --now pam-telegram-daemon
sudo systemctl status pam-telegram-daemon --no-pager

# 5. Ключ привязки (выводится в лог и в файл)
sudo journalctl -u pam-telegram-daemon -n 50 --no-pager
sudo cat /var/lib/pam-telegram/pairing.key
```

После этого выполните привязку в Telegram и добавьте строку в
`/etc/pam.d/sshd` (разделы ниже). Каталоги `/run/pam-telegram`,
`/var/lib/pam-telegram` и `/var/log/pam-telegram` создаются systemd
автоматически (`RuntimeDirectory`, `StateDirectory`, `LogsDirectory`).

### Проверка после установки

```sh
systemctl is-enabled pam-telegram-daemon     # должно быть enabled
systemctl is-active pam-telegram-daemon      # должно быть active
ls -l /run/pam-telegram/daemon.sock          # сокет 0600 root:root
cat /var/lib/pam-telegram/state.json         # привязанный пользователь и чат
```

Затем откройте новый SSH-терминал (не закрывая текущую root-сессию) и
войдите под обычным пользователем: в Telegram должен прийти запрос с IP,
именем ключа и геолокацией.

### Обновление и удаление

Обновление:
```sh
cd /opt/PIM-PAM_telegram && git pull
sudo ./scripts/install.sh
```

При обновлении `state.json` с привязанным пользователем и `config.json`
сохраняются, повторная привязка не требуется.

Удаление (сначала уберите строку `pam_telegram.so` из `/etc/pam.d/sshd`):

```sh
sudo systemctl disable --now pam-telegram-daemon
sudo rm -f /etc/systemd/system/pam-telegram-daemon.service
sudo systemctl daemon-reload
sudo rm -f /lib/$(gcc -dumpmachine)/security/pam_telegram.so
sudo rm -f /usr/local/sbin/pam-telegram-daemon
sudo rm -rf /etc/pam-telegram /var/lib/pam-telegram /var/log/pam-telegram
```

## Настройка после установки

### Бот и первичная привязка (первый запуск)

1. Создайте бота у [@BotFather](https://t.me/BotFather) и впишите `bot_token`
   в `/etc/pam-telegram/config.json`. Поля `chat_id` и `allowed_approvers`
   можно оставить `0`/`[]` — они будут получены при привязке.
2. Запустите/перезапустите сервис: `sudo systemctl restart pam-telegram-daemon`.
   При первом запуске без привязанного пользователя демон генерирует
   одноразовый ключ вида `ABCD-EFGH-IJKL-MNOP` (80 бит энтропии) и пишет его:
   - в журнал: `sudo journalctl -u pam-telegram-daemon -n 50 --no-pager`;
   - в файл `/var/lib/pam-telegram/pairing.key` (`0600`).
3. Отправьте этот ключ боту **в личном чате** (или командой
   `/pair ABCD-EFGH-IJKL-MNOP` в группе, куда добавлен бот; регистр и дефисы
   не важны). Демон проверит ключ, запишет ваш Telegram user id и chat id в
   `/var/lib/pam-telegram/state.json`, удалит `pairing.key` и ответит
   «✅ Привязка выполнена».
4. С этого момента сервис в systemd (`enabled`, автостарт при загрузке)
   поднимается уже с сохранённым пользователем из `state.json` — повторная
   привязка после перезапуска/ребута не требуется. Кнопки подтверждения
   приходят в чат, из которого была выполнена привязка (если `chat_id` не
   задан в конфиге явно; явный `chat_id` в конфиге имеет приоритет).

После привязки бот также понимает команды `/start` (справка), `/chatid`,
`/bypass` (статус временного bypass), `/bypass 30` (включить на 30 минут),
`/bypass 1h`, `/bypass off` — подробности в разделе
«Bypass из Telegram».

Дополнительные approver'ы добавляются в `allowed_approvers` конфига (они
объединяются с пользователями из `state.json`). Чтобы перепривязать основной
аккаунт, остановите сервис, удалите `/var/lib/pam-telegram/state.json` (или
только `approvers`/`chat_id` в нём) и запустите снова — будет сгенерирован
новый ключ.

### Подключение к SSH (PAM)

Отредактируйте `/etc/pam.d/sshd` (Debian/Ubuntu — добавьте строку **перед**
`@include common-session`; в RHEL/CentOS аналогично добавьте в секцию
`session`):

```
session    required     pam_telegram.so service=sshd socket=/run/pam-telegram/daemon.sock timeout=130
```

Почему `session`, а не `auth`: sshd с `UsePAM yes` вызывает фазу `session`
(`pam_open_session`) для **любого** способа входа, включая вход по ключу,
тогда как `pam_sm_authenticate` для publickey обычно не вызывается. Кроме
того, запись `Accepted publickey ...` в логе sshd появляется до открытия
сессии, поэтому именно в `session` демон может определить имя ключа. При
отказе сессия не открывается, соединение закрывается. Опция `service=sshd`
отсекает локальные входы (консоль, `su`, `sudo`, `login`), а SSH без
`PAM_RHOST` модуль пропускает.

Если нужен опрос **до** проверки пароля (только для
password/keyboard-interactive входов), можно дополнительно добавить строку в
`auth`:

```
auth       required     pam_telegram.so service=sshd timeout=130
```

Проверяйте, **не закрывая существующую root-сессию**: откройте новый
терминал и залогиньтесь по SSH — в Telegram придёт запрос.

## Что приходит в Telegram

Пример сообщения (шаблон `message_template`, Go `text/template`):

```
🔐 Запрос на вход по SSH

Пользователь: alice
IP: 203.0.113.5:4242
Имя ключа: user@laptop
Тип ключа: ED25519
Отпечаток: SHA256:...
Способ входа: publickey
Сервис: sshd
TTY: ssh
RUser: bob
PID: 1234
Время: 2026-12-29 12:00:00 MSK

🌍 Информация об IP
Страна: Россия (RU)
Регион: Москва
Город: Москва
Индекс: 101000
Континент: Европа
Координаты: 55.7558, 37.6173
Карта: https://www.openstreetmap.org/?mlat=55.7558&mlon=37.6173
Часовой пояс: Europe/Moscow (UTC+03:00)
Провайдер: ...
Организация: ...
ASN: AS12345
Домен: ...
PTR: ...
```

Доступные в шаблоне поля: `User`, `RHost`, `RUser`, `TTY`, `Service`,
`PID`, `Time`, `Port`, `KeyName`, `KeyType`, `KeyFingerprint`, `AuthMethod`,
`GeoCountry`, `GeoCountryCode`, `GeoRegion`, `GeoCity`, `GeoPostal`,
`GeoContinent`, `GeoCoords`, `GeoMapURL`, `GeoTimezone`, `GeoISP`, `GeoOrg`,
`GeoASN`, `GeoDomain`, `GeoPTR`.

### Как определяется имя ключа

1. Демон ищет последнюю строку `Accepted publickey for <user> from <ip> port
   <port> ...` в `/var/log/auth.log` / `/var/log/secure` (хвост 512 КБ,
   список файлов настраивается `auth_log_paths`), а если там нет —
   в `journalctl -u ssh -u sshd -n 300 -o cat` (`journalctl_fallback`,
   можно отключить). Из строки берутся способ входа, тип ключа, SHA256/MD5
   отпечаток и порт.
2. По отпечатку ищется соответствующая строка в `authorized_keys`
   пользователя (`authorized_keys_files`, поддержка `~`, `%u`, `%h`,
   по умолчанию `~/.ssh/authorized_keys`, `~/.ssh/authorized_keys2`,
   `/etc/ssh/authorized_keys/%u`). Комментарий из этой строки становится
   «Именем ключа» (например, `user@laptop`). Если комментария нет или файл
   недоступен, показывается тип ключа + отпечаток.
3. Если вход был по паролю/другому методу, в «Имени ключа» будет
   «вход по паролю» / метод. Если записи в логе нет — «неизвестно».

Примечание: порт берётся из `SSH_CONNECTION`, если sshd передал его в PAM
окружение, иначе из строки лога sshd. Для input-фазы `auth` строка
`Accepted ...` ещё не написана, поэтому имя ключа надёжно определяется
именно в `session`.

### Геолокация IP

- Приватные, loopback, link-local и CGNAT-адреса не отправляются во внешний
  сервис: показывается «локальный/приватный IP — координаты недоступны».
- Публичные IP запрашиваются через `geoip_url_template` (по умолчанию
  `https://ipwho.is/{ip}?lang=ru`, подстановка `{ip}`) с таймаутом
  `geoip_timeout_sec` (4 с): страна, регион, город, индекс, континент,
  координаты, ссылка на OpenStreetMap, часовой пояс, ISP/организация/ASN/домен.
  Результаты кэшируются на 10 минут. При недоступности сервиса запрос всё
  равно отправляется (поля геолокации — «—»).
- PTR-запись делается через системный DNS (`geoip_ptr`, таймаут 1.5 с).
- Отключить геоинформацию полностью: `"geoip_enabled": false`.

## Bypass из Telegram (только для уже одобренных IP)

В боте можно включить временный bypass с произвольной длительностью. В
отличие от аварийного файла `/etc/pam-telegram/bypass` (который пускает все
IP), этот режим **не пускает новые IP без подтверждения**: во время окна
bypass запоминаются только те IP, с которых вход уже был одобрен нажатием
«✅ Разрешить».

Команды (работают в настроенном чате и только от привязанного пользователя
или `allowed_approvers`):

```
/bypass              — статус: до какого времени активен, какие IP одобрены
/bypass 30           — включить bypass на 30 минут (число без суффикса = минуты)
/bypass 30m          — то же, 30 минут
/bypass 1h           — на 1 час
/bypass 30s          — на 30 секунд (от 1 секунды до 24 часов)
/bypass off          — выключить досрочно и очистить список IP
```

Логика работы:

1. `/bypass 30` включает окно bypass на 30 минут. Список разрешённых IP
   изначально пуст, состояние сохраняется в `state.json` (поле `bypass`) и
   переживает перезапуск демона.
2. Первый вход с нового IP во время окна по-прежнему приходит в Telegram с
   кнопками. После нажатия «✅ Разрешить» этот IP запоминается
   (`bypass_ip_added`) до конца окна.
3. Повторные SSH-входы с этого IP в пределах окна пускаются автоматически,
   без сообщения в Telegram: в ответе PAM `reason: "bypass_ip"`, в логе
   демона `bot bypass: auto-approved ...`, в аудите `decision` с
   `"reason":"bypass_ip"`. Аутентификация sshd (ключ/пароль) при этом
   выполняется как обычно.
4. IP, с которого вход был отклонён, не запоминается; новые IP всегда
   требуют подтверждения.
5. Когда время выходит, демон очищает список IP, сохраняет состояние,
   пишет аудит `bypass_expired` и присылает в чат «⏰ Bypass истёк». После
   этого тот же IP снова требует подтверждения. При `/bypass off` это
   происходит сразу (`bypass_disabled`).

Этот механизм — дополнение к break-glass bypass из `pam-telegram-ctl`
(файл `/etc/pam-telegram/bypass`), который по-прежнему разрешает вход с
любых IP и управляется только с сервера. Неавторизованные команды `/bypass`
отклоняются и логируются (`unauthorized_bypass_command`).

## Параметры PAM-модуля

| Опция | Описание |
|---|---|
| `socket=PATH` | путь к unix-сокету демона (по умолчанию `/run/pam-telegram/daemon.sock`) |
| `timeout=SECONDS` | максимальное ожидание решения, должно быть больше `timeout_sec` демона (по умолчанию 130) |
| `service=NAME` | применять только к указанному PAM-сервису (например, `sshd`) |
| `fail_open` | пропустить вход, если демон недоступен/таймаут/ответ не получен. Явный отказ из Telegram и `not_paired` всё равно запрещают вход |
| `allow_no_rhost` | спрашивать подтверждение и при пустом `PAM_RHOST` (локальные входы) |
| `bypass_file=PATH` | файл аварийного обхода подтверждения (по умолчанию `/etc/pam-telegram/bypass`) |
| `no_bypass` | полностью игнорировать файл bypass (аварийный обход запрещён) |
| `debug` | подробный лог в syslog |

## Конфигурация демона (`/etc/pam-telegram/config.json`)

| Поле | По умолчанию | Описание |
|---|---|---|
| `bot_token` | — | токен бота от BotFather (обязателен) |
| `chat_id` | `0` | ID чата/группы для запросов; `0` — взять из привязки (`state.json`) |
| `allowed_approvers` | `[]` | дополнительные Telegram user id (объединяются с привязанными из `state.json`) |
| `allow_any_in_chat` | `false` | разрешить подтверждать любому участнику чата (не рекомендуется) |
| `exempt_users` | `[]` | локальные Unix-пользователи, входящие без подтверждения (например, сервисные учётки) |
| `socket_path` | `/run/pam-telegram/daemon.sock` | unix-сокет (создаётся с правами `0600`) |
| `state_path` | `/var/lib/pam-telegram/state.json` | персистентное состояние (привязанный пользователь, чат, ключ привязки), `0600` |
| `timeout_sec` | `120` | время ожидания решения, 1..600 |
| `audit_log` | `/var/log/pam-telegram/audit.log` | JSONL-аудит (каждая заявка и решение), `0600` |
| `geoip_enabled` | `true` | запрашивать геолокацию публичных IP |
| `geoip_ptr` | `true` | делать reverse DNS (PTR) |
| `geoip_url_template` | `https://ipwho.is/{ip}?lang=ru` | URL геосервиса с `{ip}`; ожидается JSON в формате ipwho.is |
| `geoip_timeout_sec` | `4` | таймаут геосервиса, 1..30 |
| `auth_log_paths` | `["/var/log/auth.log", "/var/log/secure"]` | где искать строки `Accepted ...` |
| `journalctl_fallback` | `true` | fallback на `journalctl -u ssh -u sshd`, если в файлах не нашлось |
| `authorized_keys_files` | `["~/.ssh/authorized_keys", "~/.ssh/authorized_keys2", "/etc/ssh/authorized_keys/%u"]` | файлы для поиска комментария ключа |
| `message_template` | встроенный русский шаблон | `text/template` (см. поля выше) |
| `api_base` | `https://api.telegram.org` | только для тестов/прокси |

Неизвестные поля в JSON считаются ошибкой конфигурации.

## Как это работает

1. При первом запуске без привязанного пользователя/чата демон генерирует
   ключ привязки (`ABCD-EFGH-IJKL-MNOP`), сохраняет его в `state.json` и
   `pairing.key`, печатает в лог. Ключ действует до первого успешного
   использования; неверные попытки логируются (`pairing_failed`).
2. Пользователь отправляет ключ боту (личка или `/pair KEY` в группе). Демон
   проверяет его (constant-time), сохраняет `id` пользователя, `chat_id` и
   метаданные в `state.json` атомарной записью (`tmp` + `fsync` + `rename`),
   удаляет `pairing.key`. Эти данные переживают перезапуск и ребут.
3. PAM-модуль получает данные сессии и отправляет в демон JSON-строку через
   unix-сокет. Если привязки ещё нет (и нет `chat_id`/approver'ов в конфиге),
   демон сразу отвечает `not_paired` — вход запрещён без ожидания таймаута.
4. Демон обогащает запрос: имя/тип/отпечаток SSH-ключа из лога sshd +
   `authorized_keys`, геолокация IP, PTR. Затем шлёт сообщение в чат с
   кнопками `✅ Разрешить` (`a:<id>`) и `❌ Отклонить` (`d:<id>`).
5. Нажатие принимается только из настроенного чата и только от привязанного
   пользователя или `allowed_approvers` (иначе всплывает «нет прав»).
6. Решение возвращается PAM-модулю, сообщение редактируется (кто разрешил/
   отклонил), запись с обогащёнными полями пишется в аудит.
7. Таймаут, отказ, остановка демона или недоступность Telegram — отказ во
   входе (если не включён `fail_open` и это не явный отказ).
8. Если через бота включён `/bypass`, то вход с IP, который уже был одобрен
   в текущем окне bypass, получает немедленный ответ `approved` с причиной
   `bypass_ip` (без сообщения в Telegram). Одобрение нового IP во время
   окна добавляет его в `state.json` → `bypass.allowed_ips`; по истечении
   окна список очищается.

Демон обрабатывает несколько одновременных входов, при перезапуске
отбрасывает старые накопленные Telegram-апдейты, чтобы нажатия кнопок от
прошлых запросов не «подтвердили» новые.

## Безопасность

- Сокет демона `0600` (root:root); PAM-модуль выполняется в процессе sshd до
  понижения привилегий, поэтому доступ есть только у root.
- Токен бота и состояние — в файлах `0600`; ошибки HTTP-клиента экранируют
  токен перед записью в лог.
- Ключ привязки — 80 бит случайности, сравнение constant-time, хранится
  только `0600`, удаляется после использования; неверные попытки пишутся в
  аудит.
- Тексты сообщений отправляются без `parse_mode`, поэтому имена
  пользователей/хостов не интерпретируются как разметка.
- Поля запроса ограничиваются по длине и очищаются от управляющих символов.
- Аудит: `/var/log/pam-telegram/audit.log` (JSONL, `0600`) — события
  `request`, `decision`, `pairing_success`, `pairing_failed`,
  `unauthorized_callback`, `bypass_enabled`, `bypass_disabled`,
  `bypass_ip_added`, `bypass_expired`, `unauthorized_bypass_command` с
  временем, пользователем, хостом, портом, именем и отпечатком ключа,
  страной/городом/ASN, id запроса, решением, approver'ом и задержкой.
- Аварийный bypass возможен только через файл `0600 root:root` (или
  `pam-telegram-ctl` под root) и сопровождается предупреждением в syslog;
  опция `no_bypass` в PAM-конфиге полностью запрещает этот механизм.
- Systemd-unit запускает демон с `ProtectSystem=strict`, `NoNewPrivileges`,
  ограничением address families, `StateDirectory=pam-telegram` и т.п.

## Восстановление доступа при потере Telegram (break-glass)

Демон в systemd работает постоянно, но подтверждение идёт через Telegram.
Если доступ к Telegram-аккаунту/боту потерян, предусмотрены несколько
независимых путей восстановления.

### 1. Локальная консоль / rescue-режим провайдера

PAM-модуль стоит только в `/etc/pam.d/sshd` с опцией `service=sshd` и
пропускает входы без `PAM_RHOST`. Поэтому вход через консоль/VNC/KVM
провайдера, `su`/`sudo` из уже открытой сессии и режим rescue **не требуют
Telegram**. Через них можно выполнить команды ниже.

### 2. Аварийный bypass (файл `/etc/pam-telegram/bypass`)

Пока существует файл `/etc/pam-telegram/bypass` (обычный файл, владелец
root, права `0600`), PAM-модуль разрешает SSH-вход **без подтверждения** и
пишет предупреждение `EMERGENCY BYPASS active` в syslog на каждую попытку.
Файл проверяется на каждом входе, перезапуск сервиса не нужен.

Утилита `pam-telegram-ctl` (устанавливается в `/usr/local/sbin`):

```sh
sudo pam-telegram-ctl status          # сервис, привязка, bypass
sudo pam-telegram-ctl bypass on       # включить bypass (SSH пускает без бота)
sudo pam-telegram-ctl bypass on 15    # включить и автоматически выключить через 15 минут
sudo pam-telegram-ctl bypass off      # выключить bypass
sudo pam-telegram-ctl pairing-key     # показать текущий ключ привязки, если он есть
sudo pam-telegram-ctl unpair          # забыть привязанный аккаунт и выдать новый ключ
```

Важно: `bypass on` и `unpair` требуют root-доступа к серверу, то есть
консоли, rescue-режима или уже открытой root-сессии — злоумышленнику без
доступа к серверу bypass не поможет. Не оставляйте bypass включённым:
используйте `bypass on 15` или сразу `bypass off` после восстановления.
Проверка файла в PAM-модуле игнорирует файлы, которые не принадлежат root
или доступны на запись группе/остальным.

### 3. Потеряли Telegram-аккаунт или бота

1. Зайдите через консоль/rescue или включите bypass из уже открытой сессии:
   `sudo pam-telegram-ctl bypass on 15`.
2. Замените бота/токен: создайте нового бота у @BotFather (или перевыпустите
   токен `/revoke` у старого) и обновите `bot_token` в
   `/etc/pam-telegram/config.json`.
3. Сбросьте привязку: `sudo pam-telegram-ctl unpair` — сервис остановится,
   старый `state.json` сохранится в `state.json.bak.<дата>`, после запуска
   появится новый ключ привязки (`/var/lib/pam-telegram/pairing.key` и
   `journalctl -u pam-telegram-daemon`).
   Если в конфиге явно заданы `chat_id` или `allowed_approvers`, очистите их —
   иначе они имеют приоритет и новая привязка не запросится.
4. Отправьте новый ключ новому боту с нового Telegram-аккаунта (в личку или
   `/pair КЛЮЧ` в группе) — дождитесь «✅ Привязка выполнена».
5. Выключите bypass: `sudo pam-telegram-ctl bypass off`, проверьте новый вход
   по SSH с подтверждением.

### 4. Временная недоступность Telegram (сбой сети/API)

Если бот недоступен, демон не может отправить запрос, и вход по умолчанию
запрещается (fail-closed). На такой случай есть:
- аварийный bypass (п. 2) — осознанное временное разрешение всех SSH-входов;
- опция PAM `fail_open` — пропускает вход, если **демон недоступен или не
  ответил**, но явный отказ или таймаут ожидания подтверждения всё равно
  запрещают вход. Это компромисс по безопасности, включайте только осознанно.

Уже открытые SSH-сессии при включении/выключении подтверждения не рвутся —
не закрывайте текущую root-сессию, пока проверяете новый вход.

## Диагностика

```sh
systemctl status pam-telegram-daemon
journalctl -u pam-telegram-daemon -f          # лог демона: ключ привязки, решения, ошибки Telegram
cat /var/lib/pam-telegram/pairing.key         # ключ привязки, пока не использован
cat /var/lib/pam-telegram/state.json          # привязанный пользователь/чат, активный bypass и allowed_ips
journalctl -u pam-telegram-daemon -f | grep -E 'bot bypass|decision'  # решения и авто-одобрения по IP
journalctl -t sshd -f | grep pam_telegram     # лог PAM-модуля (syslog authpriv)
sudo tail -f /var/log/pam-telegram/audit.log  # аудит JSONL
```

Частые проблемы:

- **В логе `PAIRING REQUIRED`, вход по SSH отклоняется (`not_paired`)** —
  отправьте ключ из лога/файла боту; проверьте, что сервис запущен и ключ
  отправлен в том боте, чей токен в конфиге.
- **Вход зависает и через 130 с отказ** — `journalctl -u
  pam-telegram-daemon`: запущен ли демон, верны ли токен и `chat_id`.
- **В сообщении имя ключа «неизвестно»** — проверьте `auth_log_paths` или
  `journalctl_fallback`, а также права чтения `authorized_keys`; убедитесь,
  что модуль стоит в `session`.
- **Геолокация «—»** — сервис ipwho.is недоступен/заблокирован или IP
  приватный; можно указать другой `geoip_url_template` или отключить
  `geoip_enabled`.
- **Кнопки не работают** — ваш user id не привязан и не в `allowed_approvers`
  (в аудите `unauthorized_callback`).
- **Bypass не пропускает IP** — проверьте `/bypass` в боте: активен ли таймер
  и есть ли нужный IP в списке одобренных (IP берётся из `PAM_RHOST`, для
  IPv4/IPv6 это должен быть тот же адрес). Новый IP сначала должен получить
  «✅ Разрешить» в Telegram, после чего он запоминается до конца окна.
  Команды bypass доступны только в настроенном чате и от approver'ов.
- **Заблокировали себе SSH** — зайдите через консоль/другую сессию,
  уберите строку из `/etc/pam.d/sshd` или временно включите `fail_open`.

## Разработка и тесты

```sh
make test   # go test -race ./... + проверка сборки PAM-модуля
make all    # собрать pam/pam_telegram.so и daemon/pam-telegram-daemon
make clean
```

Тесты демона (`daemon/daemon_test.go`) поднимают фейковый Telegram Bot API
и проверяют: подтверждение, отказ, игнорирование неавторизованного
пользователя, таймаут, exempt-пользователей, некорректные запросы,
валидацию конфига, первичную привязку по ключу (в т.ч. неверный ключ),
сохранение привязанного пользователя после перезапуска демона, отказ
`not_paired`, обогащение запроса (имя/отпечаток ключа из лога sshd и
`authorized_keys`, геолокация, порт), а также Telegram-bypass: включение и
выключение командой, автопуск только уже одобренных в этом окне IP, отказ
новым IP без подтверждения, истечение окна, сохранение bypass после
перезапуска демона, проверка прав и валидация длительности.
