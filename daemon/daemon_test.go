package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const testToken = "TESTTOKEN"

type sentMessage struct {
	ChatID       int64
	MessageID    int
	Text         string
	CallbackData []string
}

type callbackAnswer struct {
	Text  string
	Alert bool
}

type fakeTelegram struct {
	mu           sync.Mutex
	updates      []tgUpdate
	nextUpdateID int64
	nextMessage  int
	sent         []sentMessage
	edits        []string
	answers      []callbackAnswer
	notify       chan struct{}
	syncSeen     bool
}

func newFakeTelegram() *fakeTelegram {
	return &fakeTelegram{notify: make(chan struct{}, 1)}
}

func (f *fakeTelegram) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	method := strings.TrimPrefix(r.URL.Path, "/bot"+testToken+"/")
	switch method {
	case "getMe":
		writeOK(w, map[string]any{"id": 1, "is_bot": true, "username": "test_bot"})
	case "getUpdates":
		f.handleGetUpdates(w, r)
	case "sendMessage":
		var p struct {
			ChatID      int64  `json:"chat_id"`
			Text        string `json:"text"`
			ReplyMarkup struct {
				InlineKeyboard [][]struct {
					Text         string `json:"text"`
					CallbackData string `json:"callback_data"`
				} `json:"inline_keyboard"`
			} `json:"reply_markup"`
		}
		_ = json.NewDecoder(r.Body).Decode(&p)
		f.mu.Lock()
		f.nextMessage++
		msgID := f.nextMessage
		sm := sentMessage{ChatID: p.ChatID, MessageID: msgID, Text: p.Text}
		for _, row := range p.ReplyMarkup.InlineKeyboard {
			for _, btn := range row {
				sm.CallbackData = append(sm.CallbackData, btn.CallbackData)
			}
		}
		f.sent = append(f.sent, sm)
		f.mu.Unlock()
		writeOK(w, map[string]any{
			"message_id": msgID,
			"chat":       map[string]any{"id": p.ChatID},
			"text":       p.Text,
		})
	case "editMessageText":
		var p struct {
			Text string `json:"text"`
		}
		_ = json.NewDecoder(r.Body).Decode(&p)
		f.mu.Lock()
		f.edits = append(f.edits, p.Text)
		f.mu.Unlock()
		writeOK(w, map[string]any{})
	case "answerCallbackQuery":
		var p struct {
			Text  string `json:"text"`
			Alert bool   `json:"show_alert"`
		}
		_ = json.NewDecoder(r.Body).Decode(&p)
		f.mu.Lock()
		f.answers = append(f.answers, callbackAnswer{Text: p.Text, Alert: p.Alert})
		f.mu.Unlock()
		writeOK(w, true)
	default:
		http.Error(w, "unknown method "+method, http.StatusNotFound)
	}
}

func (f *fakeTelegram) handleGetUpdates(w http.ResponseWriter, r *http.Request) {
	var p struct {
		Offset  int64 `json:"offset"`
		Timeout int   `json:"timeout"`
	}
	_ = json.NewDecoder(r.Body).Decode(&p)
	deadline := time.Now().Add(150 * time.Millisecond)
	for {
		f.mu.Lock()
		var out []tgUpdate
		if p.Offset == -1 {
			f.syncSeen = true
			if len(f.updates) > 0 {
				out = []tgUpdate{f.updates[len(f.updates)-1]}
			}
			f.mu.Unlock()
			writeOK(w, out)
			return
		}
		for _, u := range f.updates {
			if u.UpdateID >= p.Offset {
				out = append(out, u)
			}
		}
		f.mu.Unlock()
		if len(out) > 0 || time.Now().After(deadline) {
			writeOK(w, out)
			return
		}
		select {
		case <-f.notify:
		case <-time.After(10 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
	}
}

func writeOK(w http.ResponseWriter, result any) {
	raw, _ := json.Marshal(result)
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true,"result":` + string(raw) + `}`))
}

func (f *fakeTelegram) injectCallback(fromID int64, username, data string) {
	f.injectCallbackInChat(-100123, fromID, username, data)
}

func (f *fakeTelegram) injectCallbackInChat(chatID, fromID int64, username, data string) {
	f.mu.Lock()
	f.nextUpdateID++
	msg := &tgMessage{
		MessageID: 1,
		Chat:      tgChat{ID: chatID, Type: "group"},
		From:      tgUser{ID: fromID, Username: username},
		Text:      "request",
	}
	f.updates = append(f.updates, tgUpdate{
		UpdateID: f.nextUpdateID,
		CallbackQuery: &tgCallbackQuery{
			ID:      fmt.Sprintf("cq%d", f.nextUpdateID),
			From:    tgUser{ID: fromID, Username: username},
			Message: msg,
			Data:    data,
		},
	})
	f.mu.Unlock()
	select {
	case f.notify <- struct{}{}:
	default:
	}
}

func (f *fakeTelegram) injectMessage(chatID int64, chatType string, fromID int64, username, text string) {
	f.mu.Lock()
	f.nextUpdateID++
	f.updates = append(f.updates, tgUpdate{
		UpdateID: f.nextUpdateID,
		Message: &tgMessage{
			MessageID: int(f.nextUpdateID),
			Chat:      tgChat{ID: chatID, Type: chatType},
			From:      tgUser{ID: fromID, Username: username},
			Text:      text,
		},
	})
	f.mu.Unlock()
	select {
	case f.notify <- struct{}{}:
	default:
	}
}

func (f *fakeTelegram) initSynced() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.syncSeen
}

func (f *fakeTelegram) snapshot() (sent []sentMessage, edits []string, answers []callbackAnswer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sentMessage(nil), f.sent...),
		append([]string(nil), f.edits...),
		append([]callbackAnswer(nil), f.answers...)
}

type testEnv struct {
	sock  string
	audit string
	dir   string
	fake  *fakeTelegram
	cfg   *Config
}

func boolPtr(v bool) *bool { return &v }

func baseTestConfig(dir string) *Config {
	return &Config{
		BotToken:            testToken,
		ChatID:              -100123,
		AllowedApprovers:    []int64{42},
		SocketPath:          filepath.Join(dir, "daemon.sock"),
		StatePath:           filepath.Join(dir, "state.json"),
		TimeoutSec:          5,
		AuditLog:            filepath.Join(dir, "audit.log"),
		GeoIPEnabled:        boolPtr(false),
		GeoIPPTR:            boolPtr(false),
		JournalctlFallback:  boolPtr(false),
		AuthLogPaths:        []string{},
		AuthorizedKeysFiles: []string{},
	}
}

func launchDaemon(t *testing.T, cfg *Config, srv *httptest.Server, fake *fakeTelegram) (context.CancelFunc, chan struct{}, *Daemon) {
	t.Helper()
	cfg.APIBase = srv.URL
	if err := cfg.prepare(); err != nil {
		t.Fatalf("prepare config: %v", err)
	}
	d, err := newDaemon(cfg, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatalf("newDaemon: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := d.run(ctx); err != nil && ctx.Err() == nil {
			t.Errorf("daemon run: %v", err)
		}
	}()
	waitFor(t, 3*time.Second, "socket file", func() bool {
		_, err := os.Stat(cfg.SocketPath)
		return err == nil
	})
	waitFor(t, 3*time.Second, "initial getUpdates sync", func() bool {
		return fake.initSynced()
	})
	return cancel, done, d
}

func stopDaemon(t *testing.T, cancel context.CancelFunc, done chan struct{}, d *Daemon) {
	t.Helper()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Errorf("daemon did not stop in time")
	}
	d.close()
}

func startTestDaemon(t *testing.T, mutate func(*Config)) *testEnv {
	t.Helper()
	fake := newFakeTelegram()
	srv := httptest.NewServer(fake)
	dir := t.TempDir()
	cfg := baseTestConfig(dir)
	if mutate != nil {
		mutate(cfg)
	}
	cancel, done, d := launchDaemon(t, cfg, srv, fake)
	t.Cleanup(func() {
		stopDaemon(t, cancel, done, d)
		srv.Close()
	})
	return &testEnv{sock: cfg.SocketPath, audit: cfg.AuditLog, dir: dir, fake: fake, cfg: cfg}
}

func sendRequest(t *testing.T, sock string, req Request) net.Conn {
	t.Helper()
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	payload, _ := json.Marshal(req)
	payload = append(payload, '\n')
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	return conn
}

func readResponse(t *testing.T, conn net.Conn) Response {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	var resp Response
	if err := json.Unmarshal(bytes.TrimSpace(buf[:n]), &resp); err != nil {
		t.Fatalf("decode response %q: %v", string(buf[:n]), err)
	}
	return resp
}

func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func defaultReq() Request {
	return Request{User: "alice", RHost: "10.0.0.5", RUser: "bob", TTY: "ssh", Service: "sshd", PID: 1234}
}

func TestApproveFlow(t *testing.T) {
	env := startTestDaemon(t, nil)
	conn := sendRequest(t, env.sock, defaultReq())
	defer conn.Close()

	waitFor(t, 3*time.Second, "telegram message", func() bool {
		sent, _, _ := env.fake.snapshot()
		return len(sent) == 1
	})
	sent, _, _ := env.fake.snapshot()
	msg := sent[0]
	if msg.ChatID != -100123 {
		t.Fatalf("chat id = %d", msg.ChatID)
	}
	for _, want := range []string{"alice", "10.0.0.5", "sshd", "1234"} {
		if !strings.Contains(msg.Text, want) {
			t.Errorf("message text %q missing %q", msg.Text, want)
		}
	}
	if len(msg.CallbackData) != 2 {
		t.Fatalf("expected 2 buttons, got %v", msg.CallbackData)
	}
	approveData := msg.CallbackData[0]
	if !strings.HasPrefix(approveData, "a:") {
		t.Fatalf("approve callback data = %q", approveData)
	}
	if denyData := msg.CallbackData[1]; !strings.HasPrefix(denyData, "d:") {
		t.Fatalf("deny callback data = %q", denyData)
	}

	env.fake.injectCallback(42, "admin", approveData)
	resp := readResponse(t, conn)
	if !resp.OK || !resp.Approved || resp.Reason != "approved" || resp.Approver != "@admin" {
		t.Fatalf("unexpected response: %+v", resp)
	}

	waitFor(t, 3*time.Second, "message edit", func() bool {
		_, edits, _ := env.fake.snapshot()
		return len(edits) == 1
	})
	_, edits, answers := env.fake.snapshot()
	if !strings.Contains(edits[0], "Разрешено: @admin") {
		t.Errorf("edit text = %q", edits[0])
	}
	if len(answers) != 1 || !strings.Contains(answers[0].Text, "разрешён") {
		t.Errorf("callback answer = %+v", answers)
	}

	waitFor(t, 2*time.Second, "audit decision", func() bool {
		data, _ := os.ReadFile(env.audit)
		return strings.Contains(string(data), `"event":"decision"`) &&
			strings.Contains(string(data), `"approver":"@admin"`) &&
			strings.Contains(string(data), `"approved":true`)
	})
}

func TestDenyFlow(t *testing.T) {
	env := startTestDaemon(t, nil)
	conn := sendRequest(t, env.sock, defaultReq())
	defer conn.Close()

	waitFor(t, 3*time.Second, "telegram message", func() bool {
		sent, _, _ := env.fake.snapshot()
		return len(sent) == 1
	})
	sent, _, _ := env.fake.snapshot()
	env.fake.injectCallback(42, "admin", sent[0].CallbackData[1])
	resp := readResponse(t, conn)
	if !resp.OK || resp.Approved || resp.Reason != "denied" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	waitFor(t, 3*time.Second, "message edit", func() bool {
		_, edits, _ := env.fake.snapshot()
		return len(edits) == 1 && strings.Contains(edits[0], "Отклонено: @admin")
	})
}

func TestUnauthorizedApproverIgnored(t *testing.T) {
	env := startTestDaemon(t, nil)
	conn := sendRequest(t, env.sock, defaultReq())
	defer conn.Close()

	waitFor(t, 3*time.Second, "telegram message", func() bool {
		sent, _, _ := env.fake.snapshot()
		return len(sent) == 1
	})
	sent, _, _ := env.fake.snapshot()
	approveData := sent[0].CallbackData[0]

	respCh := make(chan Response, 1)
	go func() {
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		var r Response
		if json.Unmarshal(bytes.TrimSpace(buf[:n]), &r) == nil {
			respCh <- r
		}
	}()

	env.fake.injectCallback(99, "intruder", approveData)

	waitFor(t, 3*time.Second, "rejection answer", func() bool {
		_, _, answers := env.fake.snapshot()
		return len(answers) == 1
	})
	_, edits, answers := env.fake.snapshot()
	if !answers[0].Alert || !strings.Contains(answers[0].Text, "нет прав") {
		t.Errorf("unexpected answer: %+v", answers[0])
	}
	if len(edits) != 0 {
		t.Errorf("unauthorized click must not edit the message: %v", edits)
	}
	select {
	case r := <-respCh:
		t.Fatalf("request was resolved by an unauthorized user: %+v", r)
	case <-time.After(200 * time.Millisecond):
	}

	env.fake.injectCallback(42, "admin", approveData)
	select {
	case r := <-respCh:
		if !r.Approved || r.Approver != "@admin" {
			t.Fatalf("unexpected response: %+v", r)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("request not resolved after approved click")
	}
}

func TestTimeout(t *testing.T) {
	env := startTestDaemon(t, func(c *Config) { c.TimeoutSec = 1 })
	start := time.Now()
	conn := sendRequest(t, env.sock, defaultReq())
	defer conn.Close()

	resp := readResponse(t, conn)
	if !resp.OK || resp.Approved || resp.Reason != "timeout" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if elapsed := time.Since(start); elapsed < 900*time.Millisecond {
		t.Errorf("resolved too early: %v", elapsed)
	}
	waitFor(t, 3*time.Second, "timeout edit", func() bool {
		_, edits, _ := env.fake.snapshot()
		return len(edits) == 1 && strings.Contains(edits[0], "истекло")
	})
	data, _ := os.ReadFile(env.audit)
	if !strings.Contains(string(data), `"reason":"timeout"`) {
		t.Errorf("audit log missing timeout decision: %s", data)
	}
}

func TestExemptUser(t *testing.T) {
	env := startTestDaemon(t, func(c *Config) { c.ExemptUsers = []string{"deploy"} })
	req := defaultReq()
	req.User = "deploy"
	conn := sendRequest(t, env.sock, req)
	defer conn.Close()

	resp := readResponse(t, conn)
	if !resp.OK || !resp.Approved || resp.Reason != "exempt" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	sent, _, _ := env.fake.snapshot()
	if len(sent) != 0 {
		t.Errorf("exempt user must not trigger telegram message: %+v", sent)
	}
	data, _ := os.ReadFile(env.audit)
	if !strings.Contains(string(data), `"reason":"exempt"`) {
		t.Errorf("audit log missing exempt decision: %s", data)
	}
}

func TestBadRequest(t *testing.T) {
	env := startTestDaemon(t, nil)
	conn, err := net.Dial("unix", env.sock)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("garbage\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	resp := readResponse(t, conn)
	if resp.OK || resp.Error == "" {
		t.Fatalf("expected error response, got %+v", resp)
	}
}

func TestConfigDefaultsAndValidation(t *testing.T) {
	if err := (&Config{}).prepare(); err == nil {
		t.Fatal("expected error for empty config")
	}
	cfg := &Config{BotToken: "x"}
	if err := cfg.prepare(); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if cfg.SocketPath != defaultSocketPath || cfg.TimeoutSec != defaultTimeoutSec ||
		cfg.StatePath != defaultStatePath {
		t.Errorf("defaults not applied: %+v", cfg)
	}
	text, err := cfg.renderMessage(defaultReq(), Enrichment{}, time.Unix(0, 0))
	if err != nil || !strings.Contains(text, "alice") {
		t.Errorf("renderMessage: %q, %v", text, err)
	}
	bad := &Config{BotToken: "x", ChatID: 1, AllowedApprovers: []int64{42}, TimeoutSec: 1000}
	if err := bad.prepare(); err == nil {
		t.Error("expected timeout validation error")
	}
}

func messageExists(fake *fakeTelegram, substr string) bool {
	sent, _, _ := fake.snapshot()
	for _, m := range sent {
		if strings.Contains(m.Text, substr) {
			return true
		}
	}
	return false
}

func TestFirstRunPairingPersistsAcrossRestart(t *testing.T) {
	fake := newFakeTelegram()
	srv := httptest.NewServer(fake)
	defer srv.Close()
	dir := t.TempDir()
	cfg := baseTestConfig(dir)
	cfg.ChatID = 0
	cfg.AllowedApprovers = nil

	cancel, done, d := launchDaemon(t, cfg, srv, fake)

	keyData, err := os.ReadFile(filepath.Join(dir, "pairing.key"))
	if err != nil {
		t.Fatalf("pairing.key not created: %v", err)
	}
	key := strings.TrimSpace(string(keyData))
	if n := normalizePairingKey(key); len(n) != 16 {
		t.Fatalf("unexpected pairing key %q", key)
	}

	// Wrong key must not pair and must be audited.
	fake.injectMessage(555, "private", 99, "stranger", "AAAA-BBBB-CCCC-DDDD")
	waitFor(t, 3*time.Second, "pairing_failed audit", func() bool {
		data, _ := os.ReadFile(cfg.AuditLog)
		return strings.Contains(string(data), `"event":"pairing_failed"`)
	})

	// Correct key, sent in lowercase without dashes, pairs user 42 and chat 555.
	candidate := strings.ToLower(strings.ReplaceAll(key, "-", " "))
	fake.injectMessage(555, "private", 42, "admin", candidate)
	waitFor(t, 3*time.Second, "pairing confirmation", func() bool {
		return messageExists(fake, "Привязка выполнена")
	})
	waitFor(t, 3*time.Second, "state file", func() bool {
		data, err := os.ReadFile(cfg.StatePath)
		if err != nil {
			return false
		}
		var st State
		if json.Unmarshal(data, &st) != nil {
			return false
		}
		return st.ChatID == 555 && len(st.Approvers) == 1 && st.Approvers[0] == 42 &&
			st.PairingKey == "" && st.PairedAt != ""
	})
	if _, err := os.Stat(filepath.Join(dir, "pairing.key")); !os.IsNotExist(err) {
		t.Fatalf("pairing.key should be removed after pairing")
	}
	stopDaemon(t, cancel, done, d)

	// Restart with the same config (still chat_id=0, no approvers in config).
	// The verified Telegram user must survive the restart via state.json.
	cancel2, done2, d2 := launchDaemon(t, cfg, srv, fake)
	t.Cleanup(func() { stopDaemon(t, cancel2, done2, d2) })
	if _, err := os.Stat(filepath.Join(dir, "pairing.key")); !os.IsNotExist(err) {
		t.Fatalf("pairing key must not be regenerated after verification")
	}

	conn := sendRequest(t, cfg.SocketPath, defaultReq())
	defer conn.Close()
	var approvalReq sentMessage
	waitFor(t, 3*time.Second, "approval message", func() bool {
		sent, _, _ := fake.snapshot()
		for _, m := range sent {
			if len(m.CallbackData) == 2 {
				approvalReq = m
				return true
			}
		}
		return false
	})
	if approvalReq.ChatID != 555 {
		t.Fatalf("approval request went to chat %d, want 555", approvalReq.ChatID)
	}
	if len(approvalReq.CallbackData) != 2 {
		t.Fatalf("expected 2 buttons, got %v", approvalReq.CallbackData)
	}
	fake.injectCallbackInChat(555, 42, "admin", approvalReq.CallbackData[0])
	resp := readResponse(t, conn)
	if !resp.OK || !resp.Approved || resp.Reason != "approved" {
		t.Fatalf("unexpected response after restart: %+v", resp)
	}
}

func TestNotPairedDeniesImmediately(t *testing.T) {
	env := startTestDaemon(t, func(c *Config) {
		c.ChatID = 0
		c.AllowedApprovers = nil
	})
	conn := sendRequest(t, env.sock, defaultReq())
	defer conn.Close()
	resp := readResponse(t, conn)
	if !resp.OK || resp.Approved || resp.Reason != "not_paired" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	sent, _, _ := env.fake.snapshot()
	if len(sent) != 0 {
		t.Fatalf("no telegram messages expected while unpaired, got %+v", sent)
	}
}

func TestEnrichmentKeyNameAndGeo(t *testing.T) {
	fake := newFakeTelegram()
	srv := httptest.NewServer(fake)
	defer srv.Close()

	geoPaths := make(chan string, 4)
	geoServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case geoPaths <- r.URL.Path:
		default:
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"success":true,"country":"Россия","country_code":"RU","region":"Москва","city":"Москва","postal":"101000","latitude":55.7558,"longitude":37.6173,"continent":"Европа","timezone":{"id":"Europe/Moscow","utc":"+03:00"},"connection":{"asn":15169,"org":"Test Org","isp":"Test ISP","domain":"example.com"}}`)
	}))
	defer geoServer.Close()

	dir := t.TempDir()
	blob := []byte("fake-ssh-public-key-blob")
	sum := sha256.Sum256(blob)
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	authKeys := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(authKeys, []byte(fmt.Sprintf("ssh-ed25519 %s user@laptop\n", base64.StdEncoding.EncodeToString(blob))), 0o600); err != nil {
		t.Fatal(err)
	}
	authLog := filepath.Join(dir, "auth.log")
	logLine := fmt.Sprintf("Dec 29 12:00:00 host sshd[123]: Accepted publickey for alice from 203.0.113.5 port 4242 ssh2: ED25519 %s\n", fp)
	if err := os.WriteFile(authLog, []byte(logLine), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := baseTestConfig(dir)
	cfg.GeoIPEnabled = boolPtr(true)
	cfg.GeoIPURLTemplate = geoServer.URL + "/{ip}"
	cfg.AuthLogPaths = []string{authLog}
	cfg.AuthorizedKeysFiles = []string{authKeys}
	cancel, done, d := launchDaemon(t, cfg, srv, fake)
	t.Cleanup(func() { stopDaemon(t, cancel, done, d) })

	req := Request{
		User: "alice", RHost: "203.0.113.5", RUser: "bob", TTY: "ssh", Service: "sshd", PID: 5,
		SSHConnection: "203.0.113.5 4242 10.0.0.1 22",
	}
	conn := sendRequest(t, cfg.SocketPath, req)
	defer conn.Close()

	waitFor(t, 3*time.Second, "approval message", func() bool {
		sent, _, _ := fake.snapshot()
		return len(sent) == 1
	})
	sent, _, _ := fake.snapshot()
	text := sent[0].Text
	for _, want := range []string{
		"IP: 203.0.113.5:4242",
		"Имя ключа: user@laptop",
		"Тип ключа: ED25519",
		"Отпечаток: " + fp,
		"Способ входа: publickey",
		"Страна: Россия (RU)",
		"Регион: Москва",
		"Город: Москва",
		"Индекс: 101000",
		"55.7558, 37.6173",
		"https://www.openstreetmap.org/?mlat=55.7558&mlon=37.6173",
		"Europe/Moscow (UTC+03:00)",
		"Провайдер: Test ISP",
		"Организация: Test Org",
		"ASN: AS15169",
		"Домен: example.com",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("message missing %q\n---\n%s", want, text)
		}
	}
	select {
	case p := <-geoPaths:
		if p != "/203.0.113.5" {
			t.Errorf("geo path = %q", p)
		}
	default:
		t.Error("geoip service was not called")
	}

	// Cancel -> message edited; audit contains enrichment fields.
	fake.injectCallback(42, "admin", sent[0].CallbackData[1])
	resp := readResponse(t, conn)
	if resp.Approved || resp.Reason != "denied" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	waitFor(t, 2*time.Second, "audit enrichment", func() bool {
		data, _ := os.ReadFile(cfg.AuditLog)
		return strings.Contains(string(data), `"key_name":"user@laptop"`) &&
			strings.Contains(string(data), `"geo_country":"Россия"`) &&
			strings.Contains(string(data), `"port":4242`)
	})
}

func TestExampleConfigLoads(t *testing.T) {
	data, err := os.ReadFile("../config/config.example.json")
	if err != nil {
		t.Fatalf("read example config: %v", err)
	}
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		t.Fatalf("decode example config: %v", err)
	}
	if err := cfg.prepare(); err != nil {
		t.Fatalf("prepare example config: %v", err)
	}
	text, err := cfg.renderMessage(defaultReq(), Enrichment{Geo: newDashGeo()}, time.Unix(0, 0))
	if err != nil {
		t.Fatalf("render with example template: %v", err)
	}
	if !strings.Contains(text, "Имя ключа") || !strings.Contains(text, "Страна") {
		t.Errorf("unexpected rendered template: %s", text)
	}
}

func countApprovalMessages(fake *fakeTelegram) int {
	sent, _, _ := fake.snapshot()
	n := 0
	for _, m := range sent {
		if len(m.CallbackData) == 2 {
			n++
		}
	}
	return n
}

func latestApprovalMessage(t *testing.T, fake *fakeTelegram) sentMessage {
	t.Helper()
	sent, _, _ := fake.snapshot()
	for i := len(sent) - 1; i >= 0; i-- {
		if len(sent[i].CallbackData) == 2 {
			return sent[i]
		}
	}
	t.Fatal("no approval message found")
	return sentMessage{}
}

func readStateFile(t *testing.T, path string) State {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		return State{}
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return State{}
	}
	return st
}

func TestTelegramBypassOnlyApprovedIPs(t *testing.T) {
	env := startTestDaemon(t, nil)

	env.fake.injectMessage(-100123, "group", 42, "admin", "/bypass 1")
	waitFor(t, 3*time.Second, "bypass enabled reply", func() bool {
		return messageExists(env.fake, "Bypass включён")
	})
	st := readStateFile(t, env.cfg.StatePath)
	if st.Bypass == nil || st.Bypass.ExpiresAt == "" || len(st.Bypass.AllowedIPs) != 0 {
		t.Fatalf("unexpected bypass state after enable: %+v", st.Bypass)
	}

	// First IP: still requires normal Telegram approval.
	reqA := defaultReq()
	reqA.RHost = "198.51.100.10"
	connA := sendRequest(t, env.sock, reqA)
	waitFor(t, 3*time.Second, "approval message for IP A", func() bool {
		return countApprovalMessages(env.fake) == 1
	})
	msgA := latestApprovalMessage(t, env.fake)
	if !strings.Contains(msgA.Text, "198.51.100.10") {
		t.Errorf("message for IP A missing IP: %s", msgA.Text)
	}
	env.fake.injectCallback(42, "admin", msgA.CallbackData[0])
	respA := readResponse(t, connA)
	connA.Close()
	if !respA.Approved || respA.Reason != "approved" {
		t.Fatalf("IP A first login: %+v", respA)
	}
	waitFor(t, 3*time.Second, "IP A remembered", func() bool {
		st := readStateFile(t, env.cfg.StatePath)
		return st.Bypass != nil && len(st.Bypass.AllowedIPs) == 1 && st.Bypass.AllowedIPs[0] == "198.51.100.10"
	})
	waitFor(t, 2*time.Second, "audit bypass_ip_added", func() bool {
		data, _ := os.ReadFile(env.cfg.AuditLog)
		return strings.Contains(string(data), `"event":"bypass_ip_added"`)
	})

	// Same IP again: auto-approved without a new Telegram prompt.
	connA2 := sendRequest(t, env.sock, reqA)
	respA2 := readResponse(t, connA2)
	connA2.Close()
	if !respA2.OK || !respA2.Approved || respA2.Reason != "bypass_ip" {
		t.Fatalf("IP A second login: %+v", respA2)
	}
	if n := countApprovalMessages(env.fake); n != 1 {
		t.Fatalf("IP A bypass must not send Telegram prompt, approval messages=%d", n)
	}

	// Different IP must still go through Telegram approval.
	reqB := defaultReq()
	reqB.RHost = "198.51.100.11"
	connB := sendRequest(t, env.sock, reqB)
	waitFor(t, 3*time.Second, "approval message for IP B", func() bool {
		return countApprovalMessages(env.fake) == 2
	})
	msgB := latestApprovalMessage(t, env.fake)
	env.fake.injectCallback(42, "admin", msgB.CallbackData[0])
	respB := readResponse(t, connB)
	connB.Close()
	if !respB.Approved {
		t.Fatalf("IP B approval: %+v", respB)
	}
	waitFor(t, 2*time.Second, "both IPs remembered", func() bool {
		st := readStateFile(t, env.cfg.StatePath)
		return st.Bypass != nil && len(st.Bypass.AllowedIPs) == 2
	})

	// Disable bypass: allowlist is cleared and IP A needs Telegram again.
	env.fake.injectMessage(-100123, "group", 42, "admin", "/bypass off")
	waitFor(t, 3*time.Second, "bypass disabled reply", func() bool {
		return messageExists(env.fake, "Bypass выключен")
	})
	st = readStateFile(t, env.cfg.StatePath)
	if st.Bypass != nil {
		t.Fatalf("bypass state should be cleared after off: %+v", st.Bypass)
	}
	connA3 := sendRequest(t, env.sock, reqA)
	waitFor(t, 3*time.Second, "approval message after off", func() bool {
		return countApprovalMessages(env.fake) == 3
	})
	msgA3 := latestApprovalMessage(t, env.fake)
	env.fake.injectCallback(42, "admin", msgA3.CallbackData[1])
	respA3 := readResponse(t, connA3)
	connA3.Close()
	if respA3.Approved || respA3.Reason != "denied" {
		t.Fatalf("after bypass off expected normal approval flow, got %+v", respA3)
	}
	data, _ := os.ReadFile(env.cfg.AuditLog)
	for _, ev := range []string{`"event":"bypass_enabled"`, `"event":"bypass_disabled"`} {
		if !strings.Contains(string(data), ev) {
			t.Errorf("audit missing %s", ev)
		}
	}
}

func TestTelegramBypassExpires(t *testing.T) {
	env := startTestDaemon(t, nil)

	env.fake.injectMessage(-100123, "group", 42, "admin", "/bypass 2s")
	waitFor(t, 3*time.Second, "bypass enabled reply", func() bool {
		return messageExists(env.fake, "Bypass включён на 2 с")
	})

	req := defaultReq()
	req.RHost = "198.51.100.20"
	conn := sendRequest(t, env.sock, req)
	waitFor(t, 3*time.Second, "approval message", func() bool {
		return countApprovalMessages(env.fake) == 1
	})
	msg := latestApprovalMessage(t, env.fake)
	env.fake.injectCallback(42, "admin", msg.CallbackData[0])
	resp := readResponse(t, conn)
	conn.Close()
	if !resp.Approved {
		t.Fatalf("expected approved, got %+v", resp)
	}

	waitFor(t, 5*time.Second, "bypass expiry notification", func() bool {
		return messageExists(env.fake, "Bypass истёк")
	})
	st := readStateFile(t, env.cfg.StatePath)
	if st.Bypass != nil {
		t.Fatalf("bypass state should be cleared on expiry: %+v", st.Bypass)
	}

	// After expiry the same IP needs Telegram approval again.
	conn2 := sendRequest(t, env.sock, req)
	waitFor(t, 3*time.Second, "approval message after expiry", func() bool {
		return countApprovalMessages(env.fake) == 2
	})
	msg2 := latestApprovalMessage(t, env.fake)
	env.fake.injectCallback(42, "admin", msg2.CallbackData[1])
	resp2 := readResponse(t, conn2)
	conn2.Close()
	if resp2.Approved || resp2.Reason != "denied" {
		t.Fatalf("expected normal flow after expiry, got %+v", resp2)
	}
	data, _ := os.ReadFile(env.cfg.AuditLog)
	if !strings.Contains(string(data), `"event":"bypass_expired"`) {
		t.Errorf("audit missing bypass_expired")
	}
}

func TestTelegramBypassPersistsAcrossRestart(t *testing.T) {
	fake := newFakeTelegram()
	srv := httptest.NewServer(fake)
	defer srv.Close()
	dir := t.TempDir()
	cfg := baseTestConfig(dir)

	cancel, done, d := launchDaemon(t, cfg, srv, fake)
	fake.injectMessage(-100123, "group", 42, "admin", "/bypass 1h")
	waitFor(t, 3*time.Second, "bypass enabled reply", func() bool {
		return messageExists(fake, "Bypass включён на 1 ч")
	})
	req := defaultReq()
	req.RHost = "198.51.100.30"
	conn := sendRequest(t, cfg.SocketPath, req)
	waitFor(t, 3*time.Second, "approval message", func() bool {
		return countApprovalMessages(fake) == 1
	})
	msg := latestApprovalMessage(t, fake)
	fake.injectCallback(42, "admin", msg.CallbackData[0])
	resp := readResponse(t, conn)
	conn.Close()
	if !resp.Approved {
		t.Fatalf("expected approved, got %+v", resp)
	}
	waitFor(t, 2*time.Second, "IP persisted", func() bool {
		st := readStateFile(t, cfg.StatePath)
		return st.Bypass != nil && len(st.Bypass.AllowedIPs) == 1
	})
	stopDaemon(t, cancel, done, d)

	// Restart: bypass window and allowed IP must survive.
	cancel2, done2, d2 := launchDaemon(t, cfg, srv, fake)
	t.Cleanup(func() { stopDaemon(t, cancel2, done2, d2) })
	approvalsBefore := countApprovalMessages(fake)
	conn2 := sendRequest(t, cfg.SocketPath, req)
	resp2 := readResponse(t, conn2)
	conn2.Close()
	if !resp2.OK || !resp2.Approved || resp2.Reason != "bypass_ip" {
		t.Fatalf("expected bypass_ip after restart, got %+v", resp2)
	}
	if got := countApprovalMessages(fake); got != approvalsBefore {
		t.Fatalf("restored bypass should not send Telegram prompt (before=%d after=%d)", approvalsBefore, got)
	}
}

func TestTelegramBypassAuthorizationAndValidation(t *testing.T) {
	env := startTestDaemon(t, nil)

	// Unauthorized user cannot enable bypass.
	env.fake.injectMessage(-100123, "group", 99, "stranger", "/bypass 30")
	waitFor(t, 3*time.Second, "unauthorized reply", func() bool {
		return messageExists(env.fake, "нет прав управлять bypass")
	})
	if st := readStateFile(t, env.cfg.StatePath); st.Bypass != nil {
		t.Fatalf("unauthorized user must not enable bypass: %+v", st.Bypass)
	}
	waitFor(t, 2*time.Second, "unauthorized audit", func() bool {
		data, _ := os.ReadFile(env.cfg.AuditLog)
		return strings.Contains(string(data), `"event":"unauthorized_bypass_command"`)
	})

	// Invalid duration is rejected.
	env.fake.injectMessage(-100123, "group", 42, "admin", "/bypass abc")
	waitFor(t, 3*time.Second, "invalid duration reply", func() bool {
		return messageExists(env.fake, "Неверная длительность")
	})
	if st := readStateFile(t, env.cfg.StatePath); st.Bypass != nil {
		t.Fatalf("invalid duration must not enable bypass: %+v", st.Bypass)
	}

	// Status works when disabled.
	env.fake.injectMessage(-100123, "group", 42, "admin", "/bypass")
	waitFor(t, 3*time.Second, "bypass status reply", func() bool {
		return messageExists(env.fake, "Bypass выключен")
	})

	// Command with bot mention and hour suffix works.
	env.fake.injectMessage(-100123, "group", 42, "admin", "/bypass@sshpam_ne_bot 1h")
	waitFor(t, 3*time.Second, "bypass enabled 1h", func() bool {
		return messageExists(env.fake, "Bypass включён на 1 ч")
	})
	st := readStateFile(t, env.cfg.StatePath)
	if st.Bypass == nil || st.Bypass.StartedBy != "@admin" {
		t.Fatalf("unexpected bypass state: %+v", st.Bypass)
	}
	// Status shows active bypass.
	env.fake.injectMessage(-100123, "group", 42, "admin", "/bypass status")
	waitFor(t, 3*time.Second, "active bypass status reply", func() bool {
		return messageExists(env.fake, "Bypass активен до")
	})
}
