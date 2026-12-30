package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type VerifiedUser struct {
	ID        int64  `json:"id"`
	Username  string `json:"username,omitempty"`
	FirstName string `json:"first_name,omitempty"`
	PairedAt  string `json:"paired_at,omitempty"`
}

// State is persisted to state_path (default /var/lib/pam-telegram/state.json)
// so that the Telegram user verified during the first-run pairing survives
// daemon and host restarts.
type State struct {
	PairingKey    string         `json:"pairing_key,omitempty"`
	ChatID        int64          `json:"chat_id,omitempty"`
	Approvers     []int64        `json:"approvers,omitempty"`
	VerifiedUsers []VerifiedUser `json:"verified_users,omitempty"`
	PairedAt      string         `json:"paired_at,omitempty"`
	Bypass        *BypassState   `json:"bypass,omitempty"`
}

func (d *Daemon) pairingKeyFilePath() string {
	return filepath.Join(filepath.Dir(d.cfg.StatePath), "pairing.key")
}

func (d *Daemon) loadState() error {
	data, err := os.ReadFile(d.cfg.StatePath)
	if err != nil {
		if os.IsNotExist(err) {
			d.state = State{}
			return nil
		}
		return fmt.Errorf("read state %s: %w", d.cfg.StatePath, err)
	}
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return fmt.Errorf("parse state %s: %w", d.cfg.StatePath, err)
	}
	d.state = st
	return nil
}

// persistStateLocked writes the state atomically. Caller must hold d.mu or be
// in single-threaded startup code.
func (d *Daemon) persistStateLocked() error {
	dir := filepath.Dir(d.cfg.StatePath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	data, err := json.MarshalIndent(d.state, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, d.cfg.StatePath)
}

func (d *Daemon) writePairingKeyFile() error {
	if d.pairingKey == "" {
		return nil
	}
	dir := filepath.Dir(d.cfg.StatePath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	return os.WriteFile(d.pairingKeyFilePath(), []byte(d.pairingKey+"\n"), 0o600)
}

func (d *Daemon) removePairingKeyFile() {
	_ = os.Remove(d.pairingKeyFilePath())
}

// applyEffectiveLocked recomputes the effective chat id and approver set from
// config + persisted state. Caller must hold d.mu or be in single-threaded
// startup code.
func (d *Daemon) applyEffectiveLocked() {
	d.chatID = d.cfg.ChatID
	if d.chatID == 0 {
		d.chatID = d.state.ChatID
	}
	d.approvers = make(map[int64]bool)
	for _, id := range d.cfg.AllowedApprovers {
		d.approvers[id] = true
	}
	for _, id := range d.state.Approvers {
		d.approvers[id] = true
	}
	d.pairingKey = d.state.PairingKey
}

func (d *Daemon) needsPairingLocked() bool {
	return d.chatID == 0 || len(d.approvers) == 0
}

func generatePairingKey() (string, error) {
	raw := make([]byte, 10) // 80 bits -> 16 base32 chars
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	s := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	return s[0:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:16], nil
}

func normalizePairingKey(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		if r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// extractPairingCandidate returns the potential pairing key from a Telegram
// message text. Both "KEY" and "/pair KEY" / "/start KEY" are accepted.
func extractPairingCandidate(text string) string {
	t := strings.TrimSpace(text)
	lower := strings.ToLower(t)
	for _, cmd := range []string{"/pair", "/start"} {
		if lower == cmd {
			return ""
		}
		if strings.HasPrefix(lower, cmd+" ") || strings.HasPrefix(lower, cmd+"\n") {
			return strings.TrimSpace(t[len(cmd):])
		}
		if strings.HasPrefix(lower, cmd+"@") {
			// /pair@botname KEY
			if i := strings.IndexAny(t, " \n"); i >= 0 {
				return strings.TrimSpace(t[i:])
			}
			return ""
		}
	}
	return t
}

func pairingKeyMatches(expected, candidate string) bool {
	ne := normalizePairingKey(expected)
	nc := normalizePairingKey(candidate)
	if ne == "" || len(ne) != len(nc) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(ne), []byte(nc)) == 1
}

func (d *Daemon) ensurePairingKeyLocked() error {
	if !d.needsPairingLocked() {
		if d.state.PairingKey != "" {
			d.state.PairingKey = ""
			d.pairingKey = ""
			if err := d.persistStateLocked(); err != nil {
				return err
			}
		}
		d.removePairingKeyFile()
		return nil
	}
	if d.pairingKey == "" {
		key, err := generatePairingKey()
		if err != nil {
			return fmt.Errorf("generate pairing key: %w", err)
		}
		d.pairingKey = key
		d.state.PairingKey = key
		if err := d.persistStateLocked(); err != nil {
			return err
		}
	}
	if err := d.writePairingKeyFile(); err != nil {
		return err
	}
	return nil
}

// completePairing verifies the key and stores the Telegram user + chat in the
// persistent state. Returns false if the key no longer matches (e.g. a second
// concurrent message after pairing already happened).
func (d *Daemon) completePairing(msg *tgMessage, key string) bool {
	d.mu.Lock()
	if d.pairingKey == "" || !pairingKeyMatches(d.pairingKey, key) {
		d.mu.Unlock()
		return false
	}
	now := time.Now().UTC().Format(time.RFC3339)
	user := msg.From
	found := false
	for i := range d.state.Approvers {
		if d.state.Approvers[i] == user.ID {
			found = true
			break
		}
	}
	if !found {
		d.state.Approvers = append(d.state.Approvers, user.ID)
	}
	verifiedFound := false
	for i := range d.state.VerifiedUsers {
		if d.state.VerifiedUsers[i].ID == user.ID {
			d.state.VerifiedUsers[i].Username = user.Username
			d.state.VerifiedUsers[i].FirstName = user.FirstName
			d.state.VerifiedUsers[i].PairedAt = now
			verifiedFound = true
			break
		}
	}
	if !verifiedFound {
		d.state.VerifiedUsers = append(d.state.VerifiedUsers, VerifiedUser{
			ID: user.ID, Username: user.Username, FirstName: user.FirstName, PairedAt: now,
		})
	}
	d.state.ChatID = msg.Chat.ID
	d.state.PairingKey = ""
	d.state.PairedAt = now
	d.applyEffectiveLocked()
	err := d.persistStateLocked()
	d.mu.Unlock()

	if err != nil {
		d.logger.Printf("persist state after pairing: %v", err)
		d.audit(auditEntry{Event: "pairing_state_error", User: "telegram:" + itoa(user.ID), Reason: err.Error()})
	} else {
		d.removePairingKeyFile()
	}
	d.audit(auditEntry{
		Event: "pairing_success", User: "telegram:" + itoa(user.ID),
		Approver: approverName(user), Reason: fmt.Sprintf("chat_id=%d", msg.Chat.ID),
	})
	d.logger.Printf("pairing completed: telegram user %s (id=%d) chat_id=%d", approverName(user), user.ID, msg.Chat.ID)
	return true
}

func itoa(v int64) string {
	return fmt.Sprintf("%d", v)
}
