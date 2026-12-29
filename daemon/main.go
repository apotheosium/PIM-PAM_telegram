package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"
)

const version = "1.0.0"

func main() {
	configPath := flag.String("config", "/etc/pam-telegram/config.json", "path to config file")
	discover := flag.Bool("discover", false, "print chats visible to the bot (send /start to the bot first) и выйти")
	tokenFlag := flag.String("token", "", "bot token for -discover (overrides config)")
	showVersion := flag.Bool("version", false, "print version")
	flag.Parse()

	if *showVersion {
		fmt.Println("pam-telegram-daemon", version)
		return
	}
	if *discover {
		runDiscover(*configPath, *tokenFlag)
		return
	}

	cfg, err := loadConfig(*configPath)
	if err != nil {
		log.Fatalf("pam-telegram-daemon: %v", err)
	}
	logger := log.New(os.Stdout, "", log.LstdFlags)
	d, err := newDaemon(cfg, logger)
	if err != nil {
		logger.Fatalf("pam-telegram-daemon: %v", err)
	}
	defer d.close()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := d.run(ctx); err != nil {
		logger.Fatalf("pam-telegram-daemon: %v", err)
	}
}

func runDiscover(configPath, token string) {
	if token == "" {
		data, err := os.ReadFile(configPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cannot read config %s: %v\n", configPath, err)
			os.Exit(1)
		}
		var partial struct {
			BotToken string `json:"bot_token"`
		}
		if err := json.Unmarshal(data, &partial); err != nil {
			fmt.Fprintf(os.Stderr, "cannot parse config %s: %v\n", configPath, err)
			os.Exit(1)
		}
		token = partial.BotToken
	}
	if token == "" {
		fmt.Fprintln(os.Stderr, "no bot token: pass -token or set bot_token in config")
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tg := newTelegramClient(token, "")
	ups, err := tg.getUpdates(ctx, -1, 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "getUpdates failed: %v\n", err)
		os.Exit(1)
	}
	// offset=-1 returns only the last update; also fetch everything pending.
	ups, err = tg.getUpdates(ctx, 0, 10)
	if err != nil {
		fmt.Fprintf(os.Stderr, "getUpdates failed: %v\n", err)
		os.Exit(1)
	}
	if len(ups) == 0 {
		fmt.Println("No messages found. Send /start to your bot in Telegram and run -discover again.")
		return
	}
	seen := map[int64]bool{}
	for _, u := range ups {
		var chat tgChat
		var from tgUser
		var text string
		switch {
		case u.Message != nil:
			chat, from, text = u.Message.Chat, u.Message.From, u.Message.Text
		case u.CallbackQuery != nil && u.CallbackQuery.Message != nil:
			chat, from, text = u.CallbackQuery.Message.Chat, u.CallbackQuery.From, "(button press)"
		default:
			continue
		}
		if seen[chat.ID] {
			continue
		}
		seen[chat.ID] = true
		title := chat.Title
		if title == "" {
			title = chat.Type
		}
		fmt.Printf("chat_id=%d type=%s title=%q from_id=%d from_username=%q text=%q\n",
			chat.ID, chat.Type, title, from.ID, from.Username, text)
	}
}
