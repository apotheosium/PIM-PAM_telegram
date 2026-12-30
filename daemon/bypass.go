package main

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

const maxBypassDuration = 24 * time.Hour

// BypassState is the persisted Telegram-enabled bypass window.
// Only IPs approved during the window are auto-approved; the list is cleared
// when the window ends or is disabled.
type BypassState struct {
	StartedAt  string   `json:"started_at,omitempty"`
	ExpiresAt  string   `json:"expires_at,omitempty"`
	StartedBy  string   `json:"started_by,omitempty"`
	AllowedIPs []string `json:"allowed_ips,omitempty"`
}

func (d *Daemon) loadBypassStateLocked() {
	if d.state.Bypass == nil {
		return
	}
	exp, err := time.Parse(time.RFC3339, d.state.Bypass.ExpiresAt)
	now := time.Now()
	if err != nil || !now.Before(exp) {
		d.state.Bypass = nil
		if err := d.persistStateLocked(); err != nil {
			d.logger.Printf("persist expired bypass cleanup: %v", err)
		}
		return
	}
	d.bypassExpires = exp
	d.bypassIPs = make(map[string]bool)
	for _, ip := range d.state.Bypass.AllowedIPs {
		if ip != "" {
			d.bypassIPs[ip] = true
		}
	}
	d.bypassTimer = time.AfterFunc(time.Until(exp), func() { d.expireBypass(exp) })
	d.logger.Printf("bot bypass restored until %s (%d allowed IPs)",
		exp.UTC().Format(time.RFC3339), len(d.bypassIPs))
}

func (d *Daemon) bypassActiveLocked(now time.Time) bool {
	return !d.bypassExpires.IsZero() && now.Before(d.bypassExpires)
}

func (d *Daemon) stopBypassLocked() {
	if d.bypassTimer != nil {
		d.bypassTimer.Stop()
		d.bypassTimer = nil
	}
	d.bypassExpires = time.Time{}
	d.bypassIPs = make(map[string]bool)
	d.state.Bypass = nil
}

func (d *Daemon) enableBypass(dur time.Duration, by string) (time.Time, error) {
	now := time.Now()
	exp := now.Add(dur)
	d.mu.Lock()
	if d.bypassTimer != nil {
		d.bypassTimer.Stop()
	}
	d.bypassExpires = exp
	d.bypassIPs = make(map[string]bool)
	d.state.Bypass = &BypassState{
		StartedAt: now.UTC().Format(time.RFC3339),
		ExpiresAt: exp.UTC().Format(time.RFC3339),
		StartedBy: by,
	}
	err := d.persistStateLocked()
	d.bypassTimer = time.AfterFunc(time.Until(exp), func() { d.expireBypass(exp) })
	d.mu.Unlock()
	return exp, err
}

func (d *Daemon) disableBypass(by string) (bool, error) {
	d.mu.Lock()
	was := d.bypassActiveLocked(time.Now())
	d.stopBypassLocked()
	err := d.persistStateLocked()
	d.mu.Unlock()
	return was, err
}

func (d *Daemon) expireBypass(exp time.Time) {
	d.mu.Lock()
	if d.bypassExpires.IsZero() || !d.bypassExpires.Equal(exp) {
		d.mu.Unlock()
		return
	}
	ips := len(d.bypassIPs)
	chatID := d.chatID
	d.stopBypassLocked()
	err := d.persistStateLocked()
	d.mu.Unlock()

	if err != nil {
		d.logger.Printf("persist bypass expiry: %v", err)
	}
	d.logger.Printf("bot bypass expired (%d allowed IPs cleared)", ips)
	d.audit(auditEntry{
		Event: "bypass_expired", User: "system",
		Reason: fmt.Sprintf("cleared %d allowed IPs", ips),
	})
	if chatID != 0 {
		d.reply(context.Background(), chatID, "⏰ Bypass истёк — новые SSH-входы снова требуют подтверждения в Telegram.")
	}
}

func (d *Daemon) bypassIPAllowed(ip string) (bool, time.Time) {
	ip = strings.TrimSpace(ip)
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.bypassActiveLocked(time.Now()) {
		return false, time.Time{}
	}
	return d.bypassIPs[ip], d.bypassExpires
}

func (d *Daemon) addBypassIP(ip, user, requestID string) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return
	}
	d.mu.Lock()
	if !d.bypassActiveLocked(time.Now()) {
		d.mu.Unlock()
		return
	}
	if d.bypassIPs[ip] {
		d.mu.Unlock()
		return
	}
	d.bypassIPs[ip] = true
	if d.state.Bypass != nil {
		ips := make([]string, 0, len(d.bypassIPs))
		for k := range d.bypassIPs {
			ips = append(ips, k)
		}
		sort.Strings(ips)
		d.state.Bypass.AllowedIPs = ips
	}
	err := d.persistStateLocked()
	until := d.bypassExpires
	d.mu.Unlock()

	if err != nil {
		d.logger.Printf("persist bypass IP %s: %v", ip, err)
	}
	d.logger.Printf("bot bypass: IP %s allowed until %s (approved user=%s)",
		ip, until.UTC().Format(time.RFC3339), user)
	d.audit(auditEntry{
		Event: "bypass_ip_added", RequestID: requestID, User: user, RHost: ip,
		Reason: "approved during bypass",
	})
}

func (d *Daemon) bypassStatus() (active bool, until time.Time, ips []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.bypassActiveLocked(time.Now()) {
		return false, time.Time{}, nil
	}
	for ip := range d.bypassIPs {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	return true, d.bypassExpires, ips
}

func parseBypassDuration(s string) (time.Duration, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return 0, errors.New("пустая длительность")
	}
	unit := time.Minute // bare number means minutes: /bypass 30
	numStr := s
	switch {
	case strings.HasSuffix(s, "h"):
		unit = time.Hour
		numStr = strings.TrimSuffix(s, "h")
	case strings.HasSuffix(s, "m"):
		unit = time.Minute
		numStr = strings.TrimSuffix(s, "m")
	case strings.HasSuffix(s, "s"):
		unit = time.Second
		numStr = strings.TrimSuffix(s, "s")
	}
	n, err := strconv.Atoi(numStr)
	if err != nil || n <= 0 {
		return 0, errors.New("ожидается положительное число: минуты (30), 30m, 1h или 30s")
	}
	dur := time.Duration(n) * unit
	if dur < time.Second || dur > maxBypassDuration {
		return 0, errors.New("длительность должна быть от 1s до 24h")
	}
	return dur, nil
}

func formatBypassDuration(d time.Duration) string {
	if d <= 0 {
		return "0 с"
	}
	switch {
	case d%time.Hour == 0:
		return fmt.Sprintf("%d ч", int(d/time.Hour))
	case d%time.Minute == 0:
		return fmt.Sprintf("%d мин", int(d/time.Minute))
	default:
		return fmt.Sprintf("%d с", int(d/time.Second))
	}
}

func (d *Daemon) bypassStatusText() string {
	active, until, ips := d.bypassStatus()
	if !active {
		return "⏱ Bypass выключен.\n\n" +
			"/bypass 30 — включить на 30 минут\n" +
			"/bypass 1h — на час\n" +
			"/bypass off — выключить\n\n" +
			"Во время bypass новые IP по-прежнему требуют подтверждения; после «Разрешить» этот IP пускается без запроса до конца окна."
	}
	remaining := time.Until(until).Round(time.Second)
	if remaining < 0 {
		remaining = 0
	}
	ipText := "пока нет"
	if len(ips) > 0 {
		ipText = strings.Join(ips, ", ")
	}
	return fmt.Sprintf("⏱ Bypass активен до %s UTC (осталось %s).\nОдобренные во время bypass IP: %s\n\nНовые IP по-прежнему требуют подтверждения; после «Разрешить» IP пускается без запроса до конца окна.\n/bypass off — выключить.",
		until.UTC().Format("15:04:05"), formatBypassDuration(remaining), ipText)
}

func (d *Daemon) handleBypassCommand(ctx context.Context, msg *tgMessage, args []string) {
	by := approverName(msg.From)
	arg := ""
	if len(args) > 0 {
		arg = strings.ToLower(args[0])
	}
	switch arg {
	case "", "status":
		d.reply(ctx, msg.Chat.ID, d.bypassStatusText())
	case "off", "stop", "disable":
		was, err := d.disableBypass(by)
		if err != nil {
			d.logger.Printf("disable bypass persist: %v", err)
		}
		if was {
			d.audit(auditEntry{Event: "bypass_disabled", User: "telegram", Approver: by})
			d.reply(ctx, msg.Chat.ID, "⛔ Bypass выключен. Список разрешённых IP очищен — SSH-входы снова требуют подтверждения.")
		} else {
			d.reply(ctx, msg.Chat.ID, "Bypass уже выключен.")
		}
	default:
		dur, err := parseBypassDuration(arg)
		if err != nil {
			d.reply(ctx, msg.Chat.ID, "❌ Неверная длительность. Пример: /bypass 30 (минут), /bypass 1h, /bypass 30s\n"+err.Error())
			return
		}
		exp, err := d.enableBypass(dur, by)
		if err != nil {
			d.logger.Printf("enable bypass persist: %v", err)
		}
		d.audit(auditEntry{
			Event: "bypass_enabled", User: "telegram", Approver: by,
			Reason: fmt.Sprintf("%s until %s", dur, exp.UTC().Format(time.RFC3339)),
		})
		reply := fmt.Sprintf("✅ Bypass включён на %s (до %s UTC).\n\nНовые IP по-прежнему требуют подтверждения в Telegram; после первого «Разрешить» с такого IP он пускается без запроса до конца окна.\n\n/bypass — статус, /bypass off — выключить.",
			formatBypassDuration(dur), exp.UTC().Format("15:04:05"))
		if err != nil {
			reply += "\n⚠️ Не удалось сохранить состояние bypass на диск."
		}
		d.reply(ctx, msg.Chat.ID, reply)
	}
}
