/*
 * pam_telegram - PAM module that asks a Telegram bot for login approval.
 *
 * The module is a thin client: it sends a JSON request to a local daemon
 * (pam-telegram-daemon) over a root-only unix socket and waits for the
 * decision. The daemon owns the Telegram bot, inline buttons, approver
 * whitelist, timeout and audit log.
 *
 * Can be used in the "auth" and/or "session" stack. For OpenSSH with
 * publickey authentication the "session" phase is the one that is always
 * executed, so it is the recommended placement.
 *
 * Options:
 *   socket=PATH       unix socket path (default /run/pam-telegram/daemon.sock)
 *   timeout=SECONDS   total wait for the daemon decision (default 130)
 *   service=NAME      only enforce for this PAM service (e.g. service=sshd)
 *   fail_open         allow login if the daemon is unreachable/times out
 *                     (an explicit Deny from Telegram still denies)
 *   allow_no_rhost    do not skip requests without PAM_RHOST (local logins)
 *   bypass_file=PATH  emergency bypass file (default /etc/pam-telegram/bypass);
 *                     if present (0600 root:root), approval is skipped and a
 *                     warning is logged
 *   no_bypass         ignore the bypass file completely
 *   debug             verbose syslog logging
 *
 * Build: see Makefile (-fPIC -shared). Linux only (unix sockets, poll).
 */

#define _GNU_SOURCE

#include <security/pam_modules.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_SOCKET "/run/pam-telegram/daemon.sock"
#define DEFAULT_BYPASS_FILE "/etc/pam-telegram/bypass"
#define DEFAULT_TIMEOUT 130
#define MAX_FIELD 384
#define PAYLOAD_CAP 4096
#define RESPONSE_CAP 1024

struct options {
	char socket_path[PATH_MAX];
	char bypass_file[PATH_MAX];
	int timeout;
	char service[128];
	int fail_open;
	int require_rhost;
	int bypass_enabled;
	int debug;
};

static void parse_args(int argc, const char **argv, struct options *o)
{
	int i;

	memset(o, 0, sizeof(*o));
	snprintf(o->socket_path, sizeof(o->socket_path), "%s", DEFAULT_SOCKET);
	snprintf(o->bypass_file, sizeof(o->bypass_file), "%s", DEFAULT_BYPASS_FILE);
	o->timeout = DEFAULT_TIMEOUT;
	o->require_rhost = 1;
	o->bypass_enabled = 1;

	for (i = 0; i < argc; i++) {
		const char *arg = argv[i];

		if (strcmp(arg, "debug") == 0) {
			o->debug = 1;
		} else if (strcmp(arg, "fail_open") == 0) {
			o->fail_open = 1;
		} else if (strcmp(arg, "allow_no_rhost") == 0) {
			o->require_rhost = 0;
		} else if (strcmp(arg, "no_bypass") == 0) {
			o->bypass_enabled = 0;
		} else if (strncmp(arg, "bypass_file=", 12) == 0) {
			if (arg[12] != '\0')
				snprintf(o->bypass_file, sizeof(o->bypass_file), "%s", arg + 12);
		} else if (strncmp(arg, "socket=", 7) == 0) {
			if (arg[7] != '\0')
				snprintf(o->socket_path, sizeof(o->socket_path), "%s", arg + 7);
		} else if (strncmp(arg, "timeout=", 8) == 0) {
			long v = strtol(arg + 8, NULL, 10);
			if (v >= 1 && v <= 3600)
				o->timeout = (int)v;
		} else if (strncmp(arg, "service=", 8) == 0) {
			snprintf(o->service, sizeof(o->service), "%s", arg + 8);
		} else if (o->debug) {
			syslog(LOG_AUTHPRIV | LOG_WARNING,
			       "pam_telegram: ignoring unknown option '%s'", arg);
		}
	}
}

static long long now_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;
	return (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

/* Returns 1 when fd is ready, 0 on timeout, -1 on poll error. */
static int wait_fd(int fd, short events, long long deadline)
{
	for (;;) {
		long long rem = deadline - now_ms();
		struct pollfd pfd;
		int r;

		if (rem <= 0)
			return 0;
		if (rem > INT_MAX)
			rem = INT_MAX;
		pfd.fd = fd;
		pfd.events = events;
		pfd.revents = 0;
		r = poll(&pfd, 1, (int)rem);
		if (r > 0)
			return 1;
		if (r == 0)
			return 0;
		if (errno == EINTR)
			continue;
		return -1;
	}
}

static size_t json_escape(char *dst, size_t cap, size_t pos, const char *src)
{
	const unsigned char *p;

	if (src == NULL)
		return pos;
	for (p = (const unsigned char *)src; *p != '\0'; p++) {
		unsigned char c = *p;

		if (pos + 8 >= cap)
			break;
		if (c == '"' || c == '\\') {
			dst[pos++] = '\\';
			dst[pos++] = (char)c;
		} else if (c == '\n') {
			dst[pos++] = '\\';
			dst[pos++] = 'n';
		} else if (c == '\r') {
			dst[pos++] = '\\';
			dst[pos++] = 'r';
		} else if (c == '\t') {
			dst[pos++] = '\\';
			dst[pos++] = 't';
		} else if (c < 0x20 || c >= 0x7f) {
			/* drop control and non-ASCII bytes (PAM fields are ASCII;
			 * sshd may leave garbage in PAM_RUSER) */
			continue;
		} else {
			dst[pos++] = (char)c;
		}
	}
	return pos;
}

static int append_lit(char *buf, size_t cap, size_t *pos, const char *lit)
{
	size_t n = strlen(lit);

	if (*pos + n >= cap)
		return -1;
	memcpy(buf + *pos, lit, n);
	*pos += n;
	return 0;
}

static int append_escaped_field(char *buf, size_t cap, size_t *pos, const char *s)
{
	*pos = json_escape(buf, cap, *pos, s);
	if (*pos + 8 >= cap)
		return -1;
	return 0;
}

static int build_payload(char *buf, size_t cap, const char *user, const char *rhost,
			 const char *ruser, const char *tty, const char *service,
			 const char *ssh_connection, long pid)
{
	size_t pos = 0;
	char num[32];

	buf[0] = '\0';
	if (append_lit(buf, cap, &pos, "{\"user\":\"") != 0 ||
	    append_escaped_field(buf, cap, &pos, user) != 0 ||
	    append_lit(buf, cap, &pos, "\",\"rhost\":\"") != 0 ||
	    append_escaped_field(buf, cap, &pos, rhost) != 0 ||
	    append_lit(buf, cap, &pos, "\",\"ruser\":\"") != 0 ||
	    append_escaped_field(buf, cap, &pos, ruser) != 0 ||
	    append_lit(buf, cap, &pos, "\",\"tty\":\"") != 0 ||
	    append_escaped_field(buf, cap, &pos, tty) != 0 ||
	    append_lit(buf, cap, &pos, "\",\"service\":\"") != 0 ||
	    append_escaped_field(buf, cap, &pos, service) != 0 ||
	    append_lit(buf, cap, &pos, "\",\"ssh_connection\":\"") != 0 ||
	    append_escaped_field(buf, cap, &pos, ssh_connection) != 0 ||
	    append_lit(buf, cap, &pos, "\",\"pid\":") != 0)
		return -1;

	snprintf(num, sizeof(num), "%ld", pid);
	if (append_lit(buf, cap, &pos, num) != 0)
		return -1;
	if (append_lit(buf, cap, &pos, "}\n") != 0)
		return -1;
	return (int)pos;
}

/*
 * Sends payload, waits for one line of JSON response.
 * Returns 0 on transport success (resp filled), -1 on failure (*errmsg set).
 */
static int exchange(const char *sock_path, const char *payload, int timeout_sec,
		    char *resp, size_t resp_cap, const char **errmsg)
{
	struct sockaddr_un sa;
	long long deadline;
	int fd, flags, r;
	size_t len, sent, got;

	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		*errmsg = "socket() failed";
		return -1;
	}
	memset(&sa, 0, sizeof(sa));
	sa.sun_family = AF_UNIX;
	if (strlen(sock_path) >= sizeof(sa.sun_path)) {
		close(fd);
		*errmsg = "socket path too long";
		return -1;
	}
	strcpy(sa.sun_path, sock_path);

	flags = fcntl(fd, F_GETFL, 0);
	if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
		close(fd);
		*errmsg = "fcntl() failed";
		return -1;
	}

	deadline = now_ms() + (long long)timeout_sec * 1000LL;

	r = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
	if (r < 0 && errno != EINPROGRESS) {
		close(fd);
		*errmsg = "connect() failed (daemon not running?)";
		return -1;
	}
	if (r < 0) {
		int soerr = 0;
		socklen_t slen = sizeof(soerr);

		r = wait_fd(fd, POLLOUT, deadline);
		if (r <= 0) {
			close(fd);
			*errmsg = (r == 0) ? "connect timed out" : "poll() failed";
			return -1;
		}
		if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0 || soerr != 0) {
			close(fd);
			*errmsg = "connect() failed";
			return -1;
		}
	}

	len = strlen(payload);
	sent = 0;
	while (sent < len) {
		ssize_t n;

		r = wait_fd(fd, POLLOUT, deadline);
		if (r <= 0) {
			close(fd);
			*errmsg = (r == 0) ? "write timed out" : "poll() failed";
			return -1;
		}
		n = send(fd, payload + sent, len - sent, MSG_NOSIGNAL);
		if (n < 0) {
			if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
				continue;
			close(fd);
			*errmsg = "send() failed";
			return -1;
		}
		sent += (size_t)n;
	}

	got = 0;
	resp[0] = '\0';
	while (got + 1 < resp_cap) {
		ssize_t n;

		r = wait_fd(fd, POLLIN, deadline);
		if (r <= 0) {
			close(fd);
			*errmsg = (r == 0) ? "timed out waiting for approval" : "poll() failed";
			return -1;
		}
		n = recv(fd, resp + got, resp_cap - 1 - got, 0);
		if (n < 0) {
			if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
				continue;
			close(fd);
			*errmsg = "recv() failed";
			return -1;
		}
		if (n == 0)
			break;
		got += (size_t)n;
		if (memchr(resp, '\n', got) != NULL)
			break;
	}
	close(fd);
	resp[got] = '\0';
	if (got == 0) {
		*errmsg = "empty response from daemon";
		return -1;
	}
	return 0;
}

/* Extracts a small string value for logging; not used for decisions. */
static void extract_string(const char *json, const char *key, char *out, size_t out_cap)
{
	char pat[64];
	const char *p, *end;
	size_t n = 0;

	out[0] = '\0';
	snprintf(pat, sizeof(pat), "\"%s\":\"", key);
	p = strstr(json, pat);
	if (p == NULL)
		return;
	p += strlen(pat);
	end = strchr(p, '"');
	if (end == NULL)
		return;
	while (p < end && n + 1 < out_cap) {
		if (*p == '\\' && p + 1 < end)
			p++;
		out[n++] = *p++;
	}
	out[n] = '\0';
}

/*
 * Emergency bypass: the file must be a regular file owned by root and not
 * writable by group/others. Its presence allows login without Telegram
 * approval and is loudly logged on every use.
 */
static int bypass_active(const char *path)
{
	struct stat st;

	if (path == NULL || path[0] == '\0')
		return 0;
	if (lstat(path, &st) != 0)
		return 0;
	if (!S_ISREG(st.st_mode)) {
		syslog(LOG_AUTHPRIV | LOG_ERR,
		       "pam_telegram: bypass path %s is not a regular file, ignored", path);
		return 0;
	}
	if (st.st_uid != 0) {
		syslog(LOG_AUTHPRIV | LOG_ERR,
		       "pam_telegram: bypass file %s is not owned by root, ignored", path);
		return 0;
	}
	if ((st.st_mode & 0022) != 0) {
		syslog(LOG_AUTHPRIV | LOG_ERR,
		       "pam_telegram: bypass file %s is writable by group/others, ignored", path);
		return 0;
	}
	return 1;
}

static int do_check(pam_handle_t *pamh, int argc, const char **argv, int is_session)
{
	static const char prefix_approved[] = "{\"ok\":true,\"approved\":true";
	static const char prefix_denied[] = "{\"ok\":true,\"approved\":false";
	struct options opt;
	const char *service = NULL, *rhost = NULL, *ruser = NULL, *tty = NULL;
	const char *user = NULL, *ssh_connection = NULL;
	const char *errmsg = NULL;
	char payload[PAYLOAD_CAP];
	char resp[RESPONSE_CAP];
	char reason[64] = "";
	char approver[128] = "";
	int fail_rc = is_session ? PAM_SESSION_ERR : PAM_AUTH_ERR;

	parse_args(argc, argv, &opt);

	if (pam_get_item(pamh, PAM_SERVICE, (const void **)&service) != PAM_SUCCESS)
		service = NULL;
	if (opt.service[0] != '\0' &&
	    (service == NULL || strcmp(service, opt.service) != 0)) {
		if (opt.debug)
			syslog(LOG_AUTHPRIV | LOG_DEBUG,
			       "pam_telegram: skip, service='%s' not in scope",
			       service ? service : "(null)");
		return PAM_SUCCESS;
	}

	if (pam_get_item(pamh, PAM_RHOST, (const void **)&rhost) != PAM_SUCCESS)
		rhost = NULL;
	if (opt.require_rhost && (rhost == NULL || rhost[0] == '\0')) {
		if (opt.debug)
			syslog(LOG_AUTHPRIV | LOG_DEBUG,
			       "pam_telegram: skip, no PAM_RHOST (local login)");
		return PAM_SUCCESS;
	}

	if (pam_get_item(pamh, PAM_USER, (const void **)&user) != PAM_SUCCESS ||
	    user == NULL || user[0] == '\0') {
		syslog(LOG_AUTHPRIV | LOG_ERR, "pam_telegram: PAM_USER is not set");
		return fail_rc;
	}
	if (opt.bypass_enabled && bypass_active(opt.bypass_file)) {
		syslog(LOG_AUTHPRIV | LOG_WARNING,
		       "pam_telegram: EMERGENCY BYPASS active (%s): user=%s rhost=%s service=%s allowed without Telegram approval",
		       opt.bypass_file, user, rhost ? rhost : "",
		       service ? service : "");
		return PAM_SUCCESS;
	}
	if (pam_get_item(pamh, PAM_RUSER, (const void **)&ruser) != PAM_SUCCESS || ruser == NULL)
		ruser = "";
	if (pam_get_item(pamh, PAM_TTY, (const void **)&tty) != PAM_SUCCESS || tty == NULL)
		tty = "";
	ssh_connection = pam_getenv(pamh, "SSH_CONNECTION");
	if (ssh_connection == NULL)
		ssh_connection = "";

	if (build_payload(payload, sizeof(payload), user, rhost ? rhost : "", ruser, tty,
			  service ? service : "", ssh_connection, (long)getpid()) < 0) {
		syslog(LOG_AUTHPRIV | LOG_ERR,
		       "pam_telegram: failed to build request for user=%s", user);
		return opt.fail_open ? PAM_SUCCESS : fail_rc;
	}

	if (opt.debug)
		syslog(LOG_AUTHPRIV | LOG_DEBUG,
		       "pam_telegram: user=%s rhost=%s service=%s -> %s (timeout=%ds)",
		       user, rhost ? rhost : "", service ? service : "",
		       opt.socket_path, opt.timeout);

	if (exchange(opt.socket_path, payload, opt.timeout, resp, sizeof(resp), &errmsg) != 0) {
		syslog(LOG_AUTHPRIV | LOG_WARNING,
		       "pam_telegram: user=%s rhost=%s: %s (fail_open=%d)",
		       user, rhost ? rhost : "", errmsg, opt.fail_open);
		return opt.fail_open ? PAM_SUCCESS : fail_rc;
	}

	if (strncmp(resp, prefix_approved, sizeof(prefix_approved) - 1) == 0) {
		extract_string(resp, "approver", approver, sizeof(approver));
		syslog(LOG_AUTHPRIV | LOG_INFO,
		       "pam_telegram: user=%s rhost=%s service=%s approved by %s",
		       user, rhost ? rhost : "", service ? service : "",
		       approver[0] ? approver : "(unknown)");
		return PAM_SUCCESS;
	}

	if (strncmp(resp, prefix_denied, sizeof(prefix_denied) - 1) == 0) {
		extract_string(resp, "reason", reason, sizeof(reason));
		extract_string(resp, "approver", approver, sizeof(approver));
		syslog(LOG_AUTHPRIV | LOG_NOTICE,
		       "pam_telegram: user=%s rhost=%s service=%s DENIED (%s%s%s)",
		       user, rhost ? rhost : "", service ? service : "",
		       reason[0] ? reason : "denied",
		       approver[0] ? " by " : "", approver);
		return fail_rc;
	}

	/* Malformed or {"ok":false,...} response from the daemon. */
	syslog(LOG_AUTHPRIV | LOG_ERR,
	       "pam_telegram: user=%s rhost=%s: unexpected daemon response (fail_open=%d)",
	       user, rhost ? rhost : "", opt.fail_open);
	return opt.fail_open ? PAM_SUCCESS : fail_rc;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)flags;
	return do_check(pamh, argc, argv, 0);
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)pamh;
	(void)flags;
	(void)argc;
	(void)argv;
	return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_open_session(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)flags;
	return do_check(pamh, argc, argv, 1);
}

PAM_EXTERN int pam_sm_close_session(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)pamh;
	(void)flags;
	(void)argc;
	(void)argv;
	return PAM_SUCCESS;
}
