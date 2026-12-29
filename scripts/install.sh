#!/bin/sh
# Installs pam_telegram.so + pam-telegram-daemon, prepares config and
# enables/starts the systemd service. Does NOT modify /etc/pam.d/sshd
# automatically (to avoid locking you out).
#
# Usage:
#   sudo ./scripts/install.sh
#   sudo BOT_TOKEN='123456:ABC...' ./scripts/install.sh
set -eu

PROJECT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
CONFIG_DIR=/etc/pam-telegram
CONFIG_FILE=$CONFIG_DIR/config.json
PLACEHOLDER=REPLACE_WITH_TOKEN_FROM_BOTFATHER

if [ "$(id -u)" -ne 0 ]; then
    echo "Run as root (sudo $0)" >&2
    exit 1
fi

echo "==> Building pam_telegram.so and pam-telegram-daemon..."
make -C "$PROJECT_DIR" all

echo "==> Installing files..."
make -C "$PROJECT_DIR" install

mkdir -p "$CONFIG_DIR"
if [ ! -f "$CONFIG_FILE" ]; then
    cp "$PROJECT_DIR/config/config.example.json" "$CONFIG_FILE"
    chmod 600 "$CONFIG_FILE"
    echo "==> Created $CONFIG_FILE"
fi

if [ -n "${BOT_TOKEN:-}" ] && grep -q "$PLACEHOLDER" "$CONFIG_FILE"; then
    sed -i "s|$PLACEHOLDER|$BOT_TOKEN|" "$CONFIG_FILE"
    echo "==> bot_token from BOT_TOKEN written to $CONFIG_FILE"
fi

need_token=0
if grep -q "$PLACEHOLDER" "$CONFIG_FILE"; then
    need_token=1
fi

if [ "$need_token" -eq 1 ] && [ -t 0 ]; then
    printf "Введите токен бота от @BotFather (Enter — настроить вручную позже): "
    IFS= read -r token || token=""
    if [ -n "$token" ]; then
        sed -i "s|$PLACEHOLDER|$token|" "$CONFIG_FILE"
        need_token=0
        echo "==> bot_token written to $CONFIG_FILE"
    fi
fi

if ! command -v systemctl >/dev/null 2>&1; then
    echo "systemctl not found: configure $CONFIG_FILE and start pam-telegram-daemon manually." >&2
    exit 0
fi

systemctl daemon-reload

if [ "$need_token" -eq 1 ]; then
    systemctl enable pam-telegram-daemon
    cat <<EOF

Файлы установлены, сервис добавлен в автозагрузку, но пока не запущен:
впишите bot_token в $CONFIG_FILE, затем выполните:

    sudo systemctl start pam-telegram-daemon
    sudo journalctl -u pam-telegram-daemon -n 50 --no-pager   # здесь будет ключ привязки
EOF
    exit 0
fi

systemctl enable pam-telegram-daemon
systemctl restart pam-telegram-daemon
sleep 1

echo
if systemctl is-active --quiet pam-telegram-daemon; then
    echo "==> Сервис pam-telegram-daemon запущен и добавлен в автозагрузку."
    if [ -f /var/lib/pam-telegram/pairing.key ]; then
        echo
        echo "    КЛЮЧ ПРИВЯЗКИ: $(cat /var/lib/pam-telegram/pairing.key)"
        echo "    Отправьте его боту в личном чате (или /pair <ключ> в группе)."
    else
        echo "==> Привязка уже выполнена ранее (state.json сохранён), ключ не требуется."
    fi
else
    echo "==> Сервис не запустился. Проверьте: journalctl -u pam-telegram-daemon -n 50 --no-pager" >&2
fi

cat <<'EOF'

Дальнейшие шаги:
  1. Привязка (если ещё не сделана): отправьте ключ привязки боту в личном чате
     или командой "/pair <ключ>" в группе. Ключ также доступен так:
       journalctl -u pam-telegram-daemon -n 50 --no-pager | grep -A4 PAIRING
       cat /var/lib/pam-telegram/pairing.key
  2. Подключите модуль к SSH: добавьте в /etc/pam.d/sshd ПЕРЕД @include common-session:
       session    required     pam_telegram.so service=sshd
     Пример: pam.d/sshd.pam-telegram.example в каталоге проекта.
  3. НЕ закрывайте текущую root-сессию, проверьте вход по SSH из нового терминала.
  4. Логи и аудит:
       journalctl -u pam-telegram-daemon -f
       tail -f /var/log/pam-telegram/audit.log
  5. Аварийный доступ без Telegram (нужна консоль/root-сессия):
       sudo pam-telegram-ctl bypass on 15     # разрешить SSH без бота на 15 минут
       sudo pam-telegram-ctl bypass off       # выключить
       sudo pam-telegram-ctl status
       sudo pam-telegram-ctl unpair           # перепривязать новый Telegram-аккаунт
EOF
