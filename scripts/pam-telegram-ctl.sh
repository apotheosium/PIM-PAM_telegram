#!/bin/sh
# Administration / break-glass helper for pam-telegram-daemon.
# Installed as /usr/local/sbin/pam-telegram-ctl.
set -eu

SERVICE=pam-telegram-daemon
CONFIG=/etc/pam-telegram/config.json
STATE=/var/lib/pam-telegram/state.json
PAIRING=/var/lib/pam-telegram/pairing.key
BYPASS=/etc/pam-telegram/bypass

usage() {
    cat <<EOF
Usage: pam-telegram-ctl <command> [args]

Commands:
  status                 Show service, pairing and bypass state
  pairing-key            Print the current pairing key (if pairing is pending)
  bypass on [MINUTES]    Enable emergency bypass (no Telegram approval for SSH).
                         Optionally auto-disable after MINUTES.
  bypass off             Disable emergency bypass
  bypass status          Show whether bypass is active
  unpair                 Forget the paired Telegram user/chat and generate a new
                         pairing key (for a new Telegram account or bot)

Emergency bypass is the file $BYPASS (0600 root:root). While it exists, the
PAM module allows SSH logins without Telegram approval and logs a warning.
Use only while you have a recovery/console session, then turn it off.
EOF
}

need_root() {
    if [ "$(id -u)" -ne 0 ]; then
        echo "Run as root (sudo $0 $*)" >&2
        exit 1
    fi
}

cmd_status() {
    echo "service:      $(systemctl is-active "$SERVICE" 2>/dev/null || true) / $(systemctl is-enabled "$SERVICE" 2>/dev/null || true)"
    if [ -f "$BYPASS" ]; then
        echo "bypass:       ACTIVE ($BYPASS) — SSH approval is currently skipped!"
    else
        echo "bypass:       off"
    fi
    if [ -f "$STATE" ]; then
        if grep -q '"approvers"' "$STATE" && grep -q '"chat_id"' "$STATE" && ! grep -q '"pairing_key"' "$STATE"; then
            echo "pairing:      paired (state: $STATE)"
        else
            echo "pairing:      pending (state: $STATE)"
        fi
    else
        echo "pairing:      no state file"
    fi
    if [ -f "$PAIRING" ]; then
        echo "pairing key:  $(cat "$PAIRING")"
    fi
}

cmd_bypass() {
    sub=${1:-status}
    case "$sub" in
        on)
            need_root "bypass on"
            minutes=${2:-}
            # Cancel a previously scheduled auto-off so it cannot remove a new bypass.
            systemctl stop pam-telegram-bypass-cleanup.timer 2>/dev/null || true
            mkdir -p /etc/pam-telegram
            : > "$BYPASS"
            chmod 600 "$BYPASS"
            echo "Emergency bypass ENABLED: $BYPASS"
            if [ -n "$minutes" ]; then
                case "$minutes" in
                    *[!0-9]*|'')
                        echo "Invalid minutes value: $minutes (expected positive integer)" >&2
                        rm -f "$BYPASS"
                        exit 1
                        ;;
                esac
                if command -v systemd-run >/dev/null 2>&1; then
                    if systemd-run --quiet --unit=pam-telegram-bypass-cleanup \
                        --on-active="${minutes}m" /bin/rm -f "$BYPASS"; then
                        echo "Bypass will be disabled automatically in ${minutes} min."
                    else
                        echo "WARNING: could not schedule auto-disable; run '$0 bypass off' manually." >&2
                    fi
                else
                    echo "WARNING: systemd-run not found; run '$0 bypass off' manually." >&2
                fi
            fi
            echo "Remember to run: $0 bypass off"
            ;;
        off)
            need_root "bypass off"
            systemctl stop pam-telegram-bypass-cleanup.timer 2>/dev/null || true
            rm -f "$BYPASS"
            echo "Emergency bypass disabled."
            ;;
        status)
            if [ -f "$BYPASS" ]; then
                echo "bypass: ACTIVE ($BYPASS)"
            else
                echo "bypass: off"
            fi
            ;;
        *)
            usage
            exit 2
            ;;
    esac
}

cmd_pairing_key() {
    if [ -f "$PAIRING" ]; then
        cat "$PAIRING"
    else
        journalctl -u "$SERVICE" -n 100 --no-pager 2>/dev/null | grep -A4 'PAIRING REQUIRED' | tail -n 6 || true
        if [ ! -f "$STATE" ] || ! grep -q 'pairing_key' "$STATE" 2>/dev/null; then
            echo "Pairing is already completed (no pairing key). Use 'unpair' to pair a new account." >&2
        fi
    fi
}

cmd_unpair() {
    need_root "unpair"
    systemctl stop "$SERVICE"
    if [ -f "$STATE" ]; then
        backup="$STATE.bak.$(date +%Y%m%d-%H%M%S)"
        mv "$STATE" "$backup"
        echo "Old state moved to $backup"
    fi
    rm -f "$PAIRING"
    systemctl start "$SERVICE"
    sleep 1
    echo "Service restarted in pairing mode."
    if [ -f "$PAIRING" ]; then
        echo "New pairing key: $(cat "$PAIRING")"
        echo "Send it to the bot in a private chat (or /pair <key> in a group)."
    else
        echo "No pairing key generated. Note: chat_id/allowed_approvers in $CONFIG"
        echo "override pairing; clear them there if you want fresh pairing."
        journalctl -u "$SERVICE" -n 20 --no-pager 2>/dev/null || true
    fi
}

command=${1:-status}
shift || true
case "$command" in
    status)       cmd_status ;;
    pairing-key)  cmd_pairing_key ;;
    bypass)       cmd_bypass "$@" ;;
    unpair)       cmd_unpair ;;
    -h|--help|help) usage ;;
    *)            usage; exit 2 ;;
esac
