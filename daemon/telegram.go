package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// telegramClient is a minimal Telegram Bot API client (stdlib only).
type telegramClient struct {
	token string
	base  string
	http  *http.Client
}

type tgEnvelope struct {
	OK          bool            `json:"ok"`
	Result      json.RawMessage `json:"result"`
	Description string          `json:"description"`
	ErrorCode   int             `json:"error_code"`
}

type tgUser struct {
	ID        int64  `json:"id"`
	Username  string `json:"username"`
	FirstName string `json:"first_name"`
}

type tgChat struct {
	ID    int64  `json:"id"`
	Type  string `json:"type"`
	Title string `json:"title"`
}

type tgMessage struct {
	MessageID int    `json:"message_id"`
	Chat      tgChat `json:"chat"`
	From      tgUser `json:"from"`
	Text      string `json:"text"`
}

type tgCallbackQuery struct {
	ID      string     `json:"id"`
	From    tgUser     `json:"from"`
	Message *tgMessage `json:"message"`
	Data    string     `json:"data"`
}

type tgUpdate struct {
	UpdateID      int64            `json:"update_id"`
	Message       *tgMessage       `json:"message"`
	CallbackQuery *tgCallbackQuery `json:"callback_query"`
}

func newTelegramClient(token, base string) *telegramClient {
	if base == "" {
		base = "https://api.telegram.org"
	}
	return &telegramClient{
		token: token,
		base:  strings.TrimRight(base, "/"),
		http:  &http.Client{Timeout: 45 * time.Second},
	}
}

func (c *telegramClient) sanitize(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if c.token != "" {
		msg = strings.ReplaceAll(msg, c.token, "***")
	}
	return fmt.Errorf("%s", msg)
}

func (c *telegramClient) call(ctx context.Context, method string, payload any) (json.RawMessage, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	u := fmt.Sprintf("%s/bot%s/%s", c.base, c.token, method)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return nil, c.sanitize(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, c.sanitize(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, c.sanitize(err)
	}
	var env tgEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("%s: invalid response (http %d)", method, resp.StatusCode)
	}
	if !env.OK {
		return nil, fmt.Errorf("%s: telegram error %d: %s", method, env.ErrorCode, env.Description)
	}
	return env.Result, nil
}

func (c *telegramClient) getUpdates(ctx context.Context, offset int64, timeoutSec int) ([]tgUpdate, error) {
	payload := map[string]any{
		"offset":          offset,
		"timeout":         timeoutSec,
		"allowed_updates": []string{"message", "callback_query"},
	}
	raw, err := c.call(ctx, "getUpdates", payload)
	if err != nil {
		return nil, err
	}
	var updates []tgUpdate
	if err := json.Unmarshal(raw, &updates); err != nil {
		return nil, fmt.Errorf("getUpdates: bad result: %w", err)
	}
	return updates, nil
}

func (c *telegramClient) sendMessage(ctx context.Context, chatID int64, text string, replyMarkup any) (tgMessage, error) {
	payload := map[string]any{
		"chat_id": chatID,
		"text":    text,
	}
	if replyMarkup != nil {
		payload["reply_markup"] = replyMarkup
	}
	raw, err := c.call(ctx, "sendMessage", payload)
	if err != nil {
		return tgMessage{}, err
	}
	var msg tgMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		return tgMessage{}, fmt.Errorf("sendMessage: bad result: %w", err)
	}
	return msg, nil
}

func (c *telegramClient) editMessageText(ctx context.Context, chatID int64, messageID int, text string) error {
	payload := map[string]any{
		"chat_id":    chatID,
		"message_id": messageID,
		"text":       text,
	}
	_, err := c.call(ctx, "editMessageText", payload)
	return err
}

func (c *telegramClient) answerCallbackQuery(ctx context.Context, callbackID, text string, alert bool) error {
	payload := map[string]any{
		"callback_query_id": callbackID,
		"text":              text,
		"show_alert":        alert,
	}
	_, err := c.call(ctx, "answerCallbackQuery", payload)
	return err
}
