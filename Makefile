SHELL := /bin/sh
CC ?= gcc
GO ?= go
PREFIX ?= /usr/local
PAM_MODULE_DIR ?= /lib/$(shell $(CC) -dumpmachine)/security

CFLAGS ?= -O2 -Wall -Wextra

# Use the system Linux-PAM headers when available, otherwise the minimal
# ABI-compatible fallback shipped in pam/compat.
PAM_HEADER := $(wildcard /usr/include/security/pam_modules.h)
ifeq ($(PAM_HEADER),)
PAM_CFLAGS := -Ipam/compat
else
PAM_CFLAGS :=
endif

.PHONY: all pam daemon test install clean

all: pam daemon

pam: pam/pam_telegram.so

daemon: daemon/pam-telegram-daemon

pam/pam_telegram.so: pam/pam_telegram.c pam/compat/security/pam_modules.h
	$(CC) $(CFLAGS) -fPIC -shared $(PAM_CFLAGS) -o $@ pam/pam_telegram.c

daemon/pam-telegram-daemon: daemon/go.mod $(wildcard daemon/*.go)
	cd daemon && CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w" -o pam-telegram-daemon .

test:
	cd daemon && $(GO) test -race ./...
	$(CC) $(CFLAGS) -fPIC -shared $(PAM_CFLAGS) -o /tmp/pam_telegram_test.so pam/pam_telegram.c
	@rm -f /tmp/pam_telegram_test.so
	sh -n scripts/install.sh
	sh -n scripts/pam-telegram-ctl.sh
	@echo "pam module compiles OK, scripts syntax OK"

install: all
	install -D -m 0755 daemon/pam-telegram-daemon $(DESTDIR)$(PREFIX)/sbin/pam-telegram-daemon
	install -D -m 0755 scripts/pam-telegram-ctl.sh $(DESTDIR)$(PREFIX)/sbin/pam-telegram-ctl
	install -D -m 0755 pam/pam_telegram.so $(DESTDIR)$(PAM_MODULE_DIR)/pam_telegram.so
	install -D -m 0644 systemd/pam-telegram-daemon.service $(DESTDIR)/etc/systemd/system/pam-telegram-daemon.service
	install -D -m 0600 config/config.example.json $(DESTDIR)/etc/pam-telegram/config.example.json
	@echo "Installed. Next: create /etc/pam-telegram/config.json, enable pam-telegram-daemon,"
	@echo "then add pam_telegram.so to /etc/pam.d/sshd (see README.md)."

clean:
	rm -f pam/pam_telegram.so daemon/pam-telegram-daemon
