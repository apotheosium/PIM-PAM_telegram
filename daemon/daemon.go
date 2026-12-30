package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// Request is the line-delimited JSON sent by the PAM module over the unix socket.
type Request struct {
	User          string `json:"user"`
	RHost         string `json:"rhost"`
	RUser         string `json:"ruser"`
	TTY           string `json:"tty"`
	Service       string `json:"service"`
	PID           int    `json:"pid"`
	SSHConnection string `json:"ssh_connection,omitempty"`
}

// Response is the line-delimited JSON returned to the PAM module.
// Field order matters: the C module checks the leading `{"ok":true,"approved":true` prefix.
type Response struct {
	OK       bool   `json:"ok"`
	Approved bool   `json:"approved"`
	Reason   string `json:"reason,omitempty"`
	Approver string `json:"approver,omitempty"`
	ID       string `json:"id,omitempty"`
	Error    string `json:"error,omitempty"`
}

type Decision struct {
	Approved bool
	Reason   string // approved, denied, timeout, telegram_error, shutdown
	Approver string
}

type pendingRequest struct {
	id        string
	req       Request
	enrich    Enrichment
	chatID    int64
	text      string
	messageID int
	created   time.Time
	done      chan Decision
	timer     *time.Timer
}

type auditEntry struct {
	Time           string `json:"ts"`
	Event          string `json:"event"`
	RequestID      string `json:"request_id,omitempty"`
	User           string `json:"user"`
	RHost          string `json:"rhost,omitempty"`
	RUser          string `json:"ruser,omitempty"`
	TTY            string `json:"tty,omitempty"`
	Service        string `json:"service,omitempty"`
	PID            int    `json:"pid,omitempty"`
	Port           int    `json:"port,omitempty"`
	AuthMethod     string `json:"auth_method,omitempty"`
	KeyName        string `json:"key_name,omitempty"`
	KeyType        string `json:"key_type,omitempty"`
	KeyFingerprint string `json:"key_fingerprint,omitempty"`
	GeoCountry     string `json:"geo_country,omitempty"`
	GeoCity        string `json:"geo_city,omitempty"`
	GeoASN         string `json:"geo_asn,omitempty"`
	Approved       *bool  `json:"approved,omitempty"`
	Reason         string `json:"reason,omitempty"`
	Approver       string `json:"approver,omitempty"`
	WaitMs         int64  `json:"wait_ms,omitempty"`
}

type Daemon struct {
	cfg    *Config
	tg     *telegramClient
	logger *log.Logger

	mu         sync.Mutex
	pending    map[string]*pendingRequest
	exempt     map[string]bool
	state      State
	chatID     int64
	approvers  map[int64]bool
	pairingKey string

	auditMu   sync.Mutex
	auditFile *os.File

	geoMu    sync.Mutex
	geoCache map[string]geoCacheEntry

	bypassExpires time.Time
	bypassIPs     map[string]bool
	bypassTimer   *time.Timer

	wg sync.WaitGroup
}

func newDaemon(cfg *Config, logger *log.Logger) (*Daemon, error) {
	if cfg.tmpl == nil {
		if err := cfg.prepare(); err != nil {
			return nil, err
		}
	}
	d := &Daemon{
		cfg:       cfg,
		tg:        newTelegramClient(cfg.BotToken, cfg.APIBase),
		logger:    logger,
		pending:   make(map[string]*pendingRequest),
		exempt:    make(map[string]bool, len(cfg.ExemptUsers)),
		geoCache:  make(map[string]geoCacheEntry),
		bypassIPs: make(map[string]bool),
	}
	for _, u := range cfg.ExemptUsers {
		d.exempt[u] = true
	}
	if err := d.loadState(); err != nil {
		return nil, err
	}
	d.applyEffectiveLocked()
	d.loadBypassStateLocked()
	if err := d.ensurePairingKeyLocked(); err != nil {
		return nil, err
	}
	if d.pairingKey != "" {
		logger.Printf("========================================")
		logger.Printf("PAIRING REQUIRED: send this key to the bot in a private chat:")
		logger.Printf("  %s", d.pairingKey)
		logger.Printf("(or send: /pair %s)", d.pairingKey)
		logger.Printf("Key is also saved in %s", d.pairingKeyFilePath())
		logger.Printf("========================================")
	}
	if cfg.AuditLog != "" {
		if dir := filepath.Dir(cfg.AuditLog); dir != "." {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return nil, fmt.Errorf("create audit dir: %w", err)
			}
		}
		f, err := os.OpenFile(cfg.AuditLog, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open audit log: %w", err)
		}
		d.auditFile = f
	}
	return d, nil
}

func (d *Daemon) close() {
	if d.auditFile != nil {
		_ = d.auditFile.Close()
		d.auditFile = nil
	}
}

func (d *Daemon) audit(e auditEntry) {
	if e.Time == "" {
		e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	line, err := json.Marshal(e)
	if err != nil {
		return
	}
	d.auditMu.Lock()
	defer d.auditMu.Unlock()
	if d.auditFile == nil {
		return
	}
	line = append(line, '\n')
	if _, err := d.auditFile.Write(line); err != nil {
		d.logger.Printf("audit write failed: %v", err)
	}
}

func (d *Daemon) run(ctx context.Context) error {
	if dir := filepath.Dir(d.cfg.SocketPath); dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("create socket dir: %w", err)
		}
	}
	if err := os.Remove(d.cfg.SocketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale socket: %w", err)
	}
	ln, err := net.Listen("unix", d.cfg.SocketPath)
	if err != nil {
		return fmt.Errorf("listen unix %s: %w", d.cfg.SocketPath, err)
	}
	// Only root (the PAM module runs as root inside sshd) may talk to the daemon.
	if err := os.Chmod(d.cfg.SocketPath, 0o600); err != nil {
		_ = ln.Close()
		return fmt.Errorf("chmod socket: %w", err)
	}
	defer os.Remove(d.cfg.SocketPath)

	d.logger.Printf("daemon listening on %s (timeout %ds)", d.cfg.SocketPath, d.cfg.TimeoutSec)

	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		d.pollLoop(ctx)
	}()

	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			d.logger.Printf("accept: %v", err)
			break
		}
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			d.handleConn(ctx, conn)
		}()
	}

	// Unblock every waiter so PAM requests fail closed immediately on shutdown.
	d.failAllPending("shutdown")
	d.wg.Wait()
	<-pollDone
	<-acceptDone
	return nil
}

func (d *Daemon) failAllPending(reason string) {
	d.mu.Lock()
	ids := make([]string, 0, len(d.pending))
	for id := range d.pending {
		ids = append(ids, id)
	}
	d.mu.Unlock()
	for _, id := range ids {
		d.resolve(id, Decision{Approved: false, Reason: reason})
	}
}

func (d *Daemon) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(io.LimitReader(conn, 8192))
	line, err := reader.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return
	}
	if len(line) == 0 {
		return
	}

	var req Request
	if err := json.Unmarshal(line, &req); err != nil {
		writeResponse(conn, Response{OK: false, Error: "bad request"})
		return
	}
	req.User = sanitizeField(req.User, 128)
	req.RHost = sanitizeField(req.RHost, 256)
	req.RUser = sanitizeField(req.RUser, 128)
	req.TTY = sanitizeField(req.TTY, 128)
	req.Service = sanitizeField(req.Service, 64)
	req.SSHConnection = sanitizeField(req.SSHConnection, 256)
	if req.User == "" {
		writeResponse(conn, Response{OK: false, Error: "empty user"})
		return
	}
	if req.PID < 0 {
		req.PID = 0
	}

	// Accounts explicitly exempted from approval.
	if d.exempt[req.User] {
		approved := true
		d.audit(auditEntry{
			Event: "decision", User: req.User, RHost: req.RHost, RUser: req.RUser,
			TTY: req.TTY, Service: req.Service, PID: req.PID,
			Approved: &approved, Reason: "exempt",
		})
		writeResponse(conn, Response{OK: true, Approved: true, Reason: "exempt"})
		return
	}

	chatID, paired := d.pairingSnapshot()
	if !paired {
		approved := false
		d.audit(auditEntry{
			Event: "decision", User: req.User, RHost: req.RHost, RUser: req.RUser,
			TTY: req.TTY, Service: req.Service, PID: req.PID,
			Approved: &approved, Reason: "not_paired",
		})
		writeResponse(conn, Response{OK: true, Approved: false, Reason: "not_paired"})
		return
	}

	// Telegram-enabled bypass: only IPs already approved during the current
	// bypass window are let in without asking again.
	if ok, until := d.bypassIPAllowed(req.RHost); ok {
		approved := true
		d.audit(auditEntry{
			Event: "decision", User: req.User, RHost: req.RHost, RUser: req.RUser,
			TTY: req.TTY, Service: req.Service, PID: req.PID,
			Approved: &approved, Reason: "bypass_ip",
		})
		d.logger.Printf("bot bypass: auto-approved user=%s rhost=%s until %s",
			req.User, req.RHost, until.UTC().Format(time.RFC3339))
		writeResponse(conn, Response{OK: true, Approved: true, Reason: "bypass_ip"})
		return
	}

	id, err := randomID(8)
	if err != nil {
		d.logger.Printf("random: %v", err)
		writeResponse(conn, Response{OK: false, Error: "internal error"})
		return
	}
	enrich := d.enrich(ctx, req)
	text, err := d.cfg.renderMessage(req, enrich, time.Now())
	if err != nil {
		d.logger.Printf("render message: %v", err)
		writeResponse(conn, Response{OK: false, Error: "internal error"})
		return
	}

	p := &pendingRequest{
		id:      id,
		req:     req,
		enrich:  enrich,
		chatID:  chatID,
		text:    text,
		created: time.Now(),
		done:    make(chan Decision, 1),
	}
	p.timer = time.AfterFunc(time.Duration(d.cfg.TimeoutSec)*time.Second, func() {
		d.resolve(id, Decision{Approved: false, Reason: "timeout"})
	})

	d.mu.Lock()
	d.pending[id] = p
	d.mu.Unlock()

	d.audit(auditEntry{
		Event: "request", RequestID: id, User: req.User, RHost: req.RHost,
		RUser: req.RUser, TTY: req.TTY, Service: req.Service, PID: req.PID,
		Port: enrich.Port, AuthMethod: enrich.AuthMethod, KeyName: enrich.KeyName,
		KeyType: enrich.KeyType, KeyFingerprint: enrich.KeyFingerprint,
		GeoCountry: enrich.Geo.Country, GeoCity: enrich.Geo.City, GeoASN: enrich.Geo.ASN,
	})

	markup := map[string]any{
		"inline_keyboard": [][]map[string]any{
			{
				{"text": "✅ Разрешить", "callback_data": "a:" + id},
				{"text": "❌ Отклонить", "callback_data": "d:" + id},
			},
		},
	}
	sendCtx, cancelSend := context.WithTimeout(ctx, 15*time.Second)
	msg, err := d.tg.sendMessage(sendCtx, chatID, text, markup)
	cancelSend()
	if err != nil {
		d.logger.Printf("sendMessage failed for %s@%s: %v", req.User, req.RHost, err)
		d.resolve(id, Decision{Approved: false, Reason: "telegram_error"})
	} else {
		d.mu.Lock()
		p.messageID = msg.MessageID
		d.mu.Unlock()
	}

	var dec Decision
	select {
	case dec = <-p.done:
	case <-ctx.Done():
		d.resolve(id, Decision{Approved: false, Reason: "shutdown"})
		dec = <-p.done
	}

	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	writeResponse(conn, Response{
		OK:       true,
		Approved: dec.Approved,
		Reason:   dec.Reason,
		Approver: dec.Approver,
		ID:       id,
	})
}

func writeResponse(conn net.Conn, r Response) {
	data, err := json.Marshal(r)
	if err != nil {
		return
	}
	data = append(data, '\n')
	_, _ = conn.Write(data)
}

// resolve removes the pending request exactly once and delivers the decision.
func (d *Daemon) resolve(id string, dec Decision) bool {
	d.mu.Lock()
	p, ok := d.pending[id]
	if ok {
		delete(d.pending, id)
		if p.timer != nil {
			p.timer.Stop()
		}
	}
	messageID := 0
	if ok {
		messageID = p.messageID
	}
	d.mu.Unlock()
	if !ok {
		return false
	}

	approved := dec.Approved
	d.audit(auditEntry{
		Event: "decision", RequestID: id, User: p.req.User, RHost: p.req.RHost,
		RUser: p.req.RUser, TTY: p.req.TTY, Service: p.req.Service, PID: p.req.PID,
		Port: p.enrich.Port, AuthMethod: p.enrich.AuthMethod, KeyName: p.enrich.KeyName,
		KeyType: p.enrich.KeyType, KeyFingerprint: p.enrich.KeyFingerprint,
		GeoCountry: p.enrich.Geo.Country, GeoCity: p.enrich.Geo.City, GeoASN: p.enrich.Geo.ASN,
		Approved: &approved, Reason: dec.Reason, Approver: dec.Approver,
		WaitMs: time.Since(p.created).Milliseconds(),
	})

	d.logger.Printf("decision id=%s user=%s rhost=%s approved=%v reason=%s approver=%q",
		id, p.req.User, p.req.RHost, dec.Approved, dec.Reason, dec.Approver)

	if dec.Approved && dec.Reason == "approved" {
		// Remember IPs approved during a Telegram bypass window.
		d.addBypassIP(p.req.RHost, p.req.User, id)
	}

	p.done <- dec

	if messageID != 0 {
		msgID := messageID
		go d.editResult(p, msgID, dec)
	}
	return true
}

func (d *Daemon) editResult(p *pendingRequest, messageID int, dec Decision) {
	status := "❌ Отклонено"
	switch dec.Reason {
	case "approved":
		status = "✅ Разрешено"
	case "denied":
		status = "❌ Отклонено"
	case "timeout":
		status = "⏰ Время ожидания истекло"
	case "shutdown":
		status = "⚠️ Сервис одобрения остановлен"
	case "telegram_error":
		status = "⚠️ Ошибка отправки запроса в Telegram"
	default:
		status = "❌ Отклонено (" + dec.Reason + ")"
	}
	if (dec.Reason == "approved" || dec.Reason == "denied") && dec.Approver != "" {
		status += ": " + dec.Approver
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := d.tg.editMessageText(ctx, p.chatID, messageID, p.text+"\n\n"+status); err != nil {
		d.logger.Printf("editMessageText id=%s: %v", p.id, err)
	}
}

func (d *Daemon) pollLoop(ctx context.Context) {
	offset := int64(0)
	// Skip stale updates left over from before a restart so old button presses
	// are not replayed against new requests.
	if ups, err := d.tg.getUpdates(ctx, -1, 0); err == nil && len(ups) > 0 {
		offset = ups[len(ups)-1].UpdateID + 1
	}

	for {
		if ctx.Err() != nil {
			return
		}
		updates, err := d.tg.getUpdates(ctx, offset, 25)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			d.logger.Printf("getUpdates: %v", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
			continue
		}
		for _, u := range updates {
			if u.UpdateID >= offset {
				offset = u.UpdateID + 1
			}
			d.handleUpdate(ctx, u)
		}
	}
}

func (d *Daemon) handleUpdate(ctx context.Context, u tgUpdate) {
	if u.CallbackQuery != nil {
		d.handleCallback(ctx, u.CallbackQuery)
		return
	}
	if u.Message != nil {
		d.handleMessage(ctx, u.Message)
	}
}

func (d *Daemon) handleMessage(ctx context.Context, msg *tgMessage) {
	text := strings.TrimSpace(msg.Text)
	if text == "" {
		return
	}

	d.mu.Lock()
	pairingKey := d.pairingKey
	chatID := d.chatID
	d.mu.Unlock()

	// Pairing mode: accept the one-time key from any chat (private chat with
	// the bot is the recommended way; in groups use "/pair KEY").
	if pairingKey != "" {
		candidate := extractPairingCandidate(text)
		if candidate != "" && pairingKeyMatches(pairingKey, candidate) {
			if d.completePairing(msg, candidate) {
				reply := fmt.Sprintf("✅ Привязка выполнена.\nTelegram-пользователь: %s (id %d)\nЧат для запросов: %d\n\nТеперь подтверждения входа по SSH будут приходить сюда.",
					approverName(msg.From), msg.From.ID, msg.Chat.ID)
				d.reply(ctx, msg.Chat.ID, reply)
			}
			return
		}
		attempt := strings.HasPrefix(strings.ToLower(text), "/pair") || looksLikePairingKey(text)
		if attempt {
			d.logger.Printf("pairing failed attempt from user id=%d username=%q chat_id=%d", msg.From.ID, msg.From.Username, msg.Chat.ID)
			d.audit(auditEntry{
				Event: "pairing_failed", User: fmt.Sprintf("telegram:%d", msg.From.ID),
				Reason: "wrong pairing key",
			})
			d.reply(ctx, msg.Chat.ID, "❌ Неверный ключ привязки. Проверьте ключ в логе сервиса (journalctl -u pam-telegram-daemon) или в /var/lib/pam-telegram/pairing.key.")
		} else if msg.Chat.Type == "private" {
			d.reply(ctx, msg.Chat.ID, "Отправьте ключ привязки, который напечатал сервис pam-telegram-daemon (journalctl -u pam-telegram-daemon или /var/lib/pam-telegram/pairing.key).")
		}
		return
	}

	// Normal mode: only react to commands in the configured chat.
	if msg.Chat.ID != chatID {
		return
	}
	fields := strings.Fields(text)
	if len(fields) > 0 {
		base := strings.ToLower(fields[0])
		if i := strings.IndexByte(base, '@'); i >= 0 {
			base = base[:i]
		}
		if base == "/bypass" {
			if !d.isApprover(msg.From.ID) {
				d.logger.Printf("unauthorized /bypass command from user id=%d username=%q", msg.From.ID, msg.From.Username)
				d.audit(auditEntry{
					Event: "unauthorized_bypass_command", User: fmt.Sprintf("telegram:%d", msg.From.ID),
					Reason: "not in allowed_approvers",
				})
				d.reply(ctx, msg.Chat.ID, "⛔ У вас нет прав управлять bypass.")
				return
			}
			d.handleBypassCommand(ctx, msg, fields[1:])
			return
		}
	}
	switch text {
	case "/start", "/chatid", "/help":
		reply := fmt.Sprintf("PAM Telegram Approval\nchat_id: %d\n\nКнопки Разрешить/Отклонить приходят в этот чат при SSH-входе.\n\n/bypass — статус bypass\n/bypass 30 — включить bypass на 30 минут\n/bypass off — выключить bypass", msg.Chat.ID)
		d.reply(ctx, msg.Chat.ID, reply)
	}
}

func looksLikePairingKey(text string) bool {
	n := normalizePairingKey(text)
	if len(n) != 16 {
		return false
	}
	for _, r := range text {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == ' ') {
			return false
		}
	}
	return true
}

func (d *Daemon) reply(ctx context.Context, chatID int64, text string) {
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := d.tg.sendMessage(c, chatID, text, nil); err != nil {
		d.logger.Printf("sendMessage reply: %v", err)
	}
}

func (d *Daemon) handleCallback(ctx context.Context, cq *tgCallbackQuery) {
	answer := func(text string, alert bool) {
		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := d.tg.answerCallbackQuery(c, cq.ID, text, alert); err != nil {
			d.logger.Printf("answerCallbackQuery: %v", err)
		}
	}

	chatID, _ := d.pairingSnapshot()
	if cq.Message == nil || chatID == 0 || cq.Message.Chat.ID != chatID {
		answer("Чат не авторизован", true)
		return
	}
	if !d.isApprover(cq.From.ID) {
		d.logger.Printf("unauthorized callback from user id=%d username=%q", cq.From.ID, cq.From.Username)
		d.audit(auditEntry{
			Event: "unauthorized_callback", User: fmt.Sprintf("telegram:%d", cq.From.ID),
			Reason: "not in allowed_approvers",
		})
		answer("У вас нет прав подтверждать вход", true)
		return
	}

	data := cq.Data
	if len(data) < 4 || (data[0] != 'a' && data[0] != 'd') || data[1] != ':' {
		answer("Некорректный запрос", true)
		return
	}
	approve := data[0] == 'a'
	id := data[2:]

	reason := "denied"
	if approve {
		reason = "approved"
	}
	dec := Decision{
		Approved: approve,
		Reason:   reason,
		Approver: approverName(cq.From),
	}
	if d.resolve(id, dec) {
		if approve {
			answer("Вход разрешён", false)
		} else {
			answer("Вход отклонён", false)
		}
	} else {
		answer("Запрос уже неактуален или истёк", true)
	}
}

func (d *Daemon) isApprover(userID int64) bool {
	if d.cfg.AllowAnyInChat {
		return true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.approvers[userID]
}

// pairingSnapshot returns the current effective chat id and whether the
// daemon is paired (has both a chat and at least one approver).
func (d *Daemon) pairingSnapshot() (int64, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.chatID, d.chatID != 0 && len(d.approvers) > 0
}

func approverName(u tgUser) string {
	if u.Username != "" {
		return "@" + u.Username
	}
	if u.FirstName != "" {
		return u.FirstName
	}
	return fmt.Sprintf("id:%d", u.ID)
}

func randomID(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func sanitizeField(s string, maxLen int) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError {
			// Invalid UTF-8 from json.Unmarshal arrives as U+FFFD.
			return -1
		}
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) || !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > maxLen {
		// Trim on a rune boundary.
		r := []rune(s)
		for len(string(r)) > maxLen && len(r) > 0 {
			r = r[:len(r)-1]
		}
		s = string(r)
	}
	return s
}
