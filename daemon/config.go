package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"text/template"
	"time"
	"unicode/utf8"
)

const (
	defaultSocketPath   = "/run/pam-telegram/daemon.sock"
	defaultStatePath    = "/var/lib/pam-telegram/state.json"
	defaultTimeoutSec   = 120
	defaultAuditLog     = "/var/log/pam-telegram/audit.log"
	defaultAPIBase      = "https://api.telegram.org"
	defaultGeoIPURL     = "https://ipwho.is/{ip}?lang=ru"
	defaultGeoIPTimeout = 4
	defaultMessageTmpl  = `🔐 Запрос на вход по SSH

Пользователь: {{.User}}
IP: {{.RHost}}{{if .Port}}:{{.Port}}{{end}}
Имя ключа: {{.KeyName}}
Тип ключа: {{.KeyType}}
Отпечаток: {{.KeyFingerprint}}
Способ входа: {{.AuthMethod}}
Сервис: {{.Service}}
TTY: {{.TTY}}
RUser: {{.RUser}}
PID: {{.PID}}
Время: {{.Time}}

🌍 Информация об IP
Страна: {{.GeoCountry}} ({{.GeoCountryCode}})
Регион: {{.GeoRegion}}
Город: {{.GeoCity}}
Индекс: {{.GeoPostal}}
Континент: {{.GeoContinent}}
Координаты: {{.GeoCoords}}
Карта: {{.GeoMapURL}}
Часовой пояс: {{.GeoTimezone}}
Провайдер: {{.GeoISP}}
Организация: {{.GeoOrg}}
ASN: {{.GeoASN}}
Домен: {{.GeoDomain}}
PTR: {{.GeoPTR}}`
)

type Config struct {
	BotToken         string   `json:"bot_token"`
	ChatID           int64    `json:"chat_id"`
	AllowedApprovers []int64  `json:"allowed_approvers"`
	AllowAnyInChat   bool     `json:"allow_any_in_chat"`
	ExemptUsers      []string `json:"exempt_users"`
	SocketPath       string   `json:"socket_path"`
	StatePath        string   `json:"state_path"`
	TimeoutSec       int      `json:"timeout_sec"`
	AuditLog         string   `json:"audit_log"`
	APIBase          string   `json:"api_base"`
	MessageTemplate  string   `json:"message_template"`

	GeoIPEnabled        *bool    `json:"geoip_enabled"`
	GeoIPPTR            *bool    `json:"geoip_ptr"`
	GeoIPURLTemplate    string   `json:"geoip_url_template"`
	GeoIPTimeoutSec     int      `json:"geoip_timeout_sec"`
	AuthLogPaths        []string `json:"auth_log_paths"`
	JournalctlFallback  *bool    `json:"journalctl_fallback"`
	AuthorizedKeysFiles []string `json:"authorized_keys_files"`

	tmpl *template.Template
}

type templateData struct {
	User    string
	RHost   string
	RUser   string
	TTY     string
	Service string
	PID     int
	Time    string

	Port           int
	KeyName        string
	KeyType        string
	KeyFingerprint string
	AuthMethod     string

	GeoCountry     string
	GeoCountryCode string
	GeoRegion      string
	GeoCity        string
	GeoPostal      string
	GeoContinent   string
	GeoCoords      string
	GeoMapURL      string
	GeoTimezone    string
	GeoISP         string
	GeoOrg         string
	GeoASN         string
	GeoDomain      string
	GeoPTR         string
}

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := cfg.prepare(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// prepare applies defaults, validates the config and compiles the template.
// chat_id and allowed_approvers may be empty: the daemon then enters pairing
// mode and learns them from the pairing key sent to the bot.
func (c *Config) prepare() error {
	c.BotToken = strings.TrimSpace(c.BotToken)
	if c.BotToken == "" {
		return errors.New("config: bot_token is required")
	}
	for i, id := range c.AllowedApprovers {
		if id == 0 {
			return fmt.Errorf("config: allowed_approvers[%d] is zero", i)
		}
	}
	if c.SocketPath == "" {
		c.SocketPath = defaultSocketPath
	}
	if c.StatePath == "" {
		c.StatePath = defaultStatePath
	}
	if c.TimeoutSec == 0 {
		c.TimeoutSec = defaultTimeoutSec
	}
	if c.TimeoutSec < 1 || c.TimeoutSec > 600 {
		return fmt.Errorf("config: timeout_sec must be between 1 and 600, got %d", c.TimeoutSec)
	}
	if c.AuditLog == "" {
		c.AuditLog = defaultAuditLog
	}
	if c.APIBase == "" {
		c.APIBase = defaultAPIBase
	}
	if strings.TrimSpace(c.MessageTemplate) == "" {
		c.MessageTemplate = defaultMessageTmpl
	}
	tmpl, err := template.New("message").Parse(c.MessageTemplate)
	if err != nil {
		return fmt.Errorf("config: invalid message_template: %w", err)
	}
	c.tmpl = tmpl

	if c.GeoIPURLTemplate == "" {
		c.GeoIPURLTemplate = defaultGeoIPURL
	}
	if c.GeoIPTimeoutSec == 0 {
		c.GeoIPTimeoutSec = defaultGeoIPTimeout
	}
	if c.GeoIPTimeoutSec < 1 || c.GeoIPTimeoutSec > 30 {
		return fmt.Errorf("config: geoip_timeout_sec must be between 1 and 30, got %d", c.GeoIPTimeoutSec)
	}
	if c.AuthLogPaths == nil {
		c.AuthLogPaths = []string{"/var/log/auth.log", "/var/log/secure"}
	}
	if c.AuthorizedKeysFiles == nil {
		c.AuthorizedKeysFiles = []string{"~/.ssh/authorized_keys", "~/.ssh/authorized_keys2", "/etc/ssh/authorized_keys/%u"}
	}

	exempt := make([]string, 0, len(c.ExemptUsers))
	for _, u := range c.ExemptUsers {
		u = strings.TrimSpace(u)
		if u != "" {
			exempt = append(exempt, u)
		}
	}
	c.ExemptUsers = exempt
	return nil
}

func (c *Config) geoIPEnabled() bool {
	return c.GeoIPEnabled == nil || *c.GeoIPEnabled
}

func (c *Config) journalctlFallback() bool {
	return c.JournalctlFallback == nil || *c.JournalctlFallback
}

func (c *Config) geoIPPTR() bool {
	return c.GeoIPPTR == nil || *c.GeoIPPTR
}

func (c *Config) renderMessage(req Request, en Enrichment, now time.Time) (string, error) {
	if c.tmpl == nil {
		return "", errors.New("message template is not compiled")
	}
	data := templateData{
		User:    req.User,
		RHost:   req.RHost,
		RUser:   req.RUser,
		TTY:     req.TTY,
		Service: req.Service,
		PID:     req.PID,
		Time:    now.Format("2006-01-02 15:04:05 MST"),

		Port:           en.Port,
		KeyName:        en.KeyName,
		KeyType:        en.KeyType,
		KeyFingerprint: en.KeyFingerprint,
		AuthMethod:     en.AuthMethod,

		GeoCountry:     en.Geo.Country,
		GeoCountryCode: en.Geo.CountryCode,
		GeoRegion:      en.Geo.Region,
		GeoCity:        en.Geo.City,
		GeoPostal:      en.Geo.Postal,
		GeoContinent:   en.Geo.Continent,
		GeoCoords:      en.Geo.Coords(),
		GeoMapURL:      en.Geo.MapURL,
		GeoTimezone:    en.Geo.Timezone,
		GeoISP:         en.Geo.ISP,
		GeoOrg:         en.Geo.Org,
		GeoASN:         en.Geo.ASN,
		GeoDomain:      en.Geo.Domain,
		GeoPTR:         en.Geo.PTR,
	}
	var buf bytes.Buffer
	if err := c.tmpl.Execute(&buf, data); err != nil {
		return "", err
	}
	return truncateRunes(buf.String(), 3900), nil
}

func truncateRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max]) + "…"
}
