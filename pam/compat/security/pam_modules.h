/*
 * Minimal Linux-PAM ABI declarations.
 *
 * This header is only used by the Makefile when the system Linux-PAM
 * development headers (libpam0g-dev) are not installed. The types, item
 * constants and return codes match Linux-PAM (x86_64 and other Linux archs).
 * If pam_modules.h is available on the build host, the real header is used.
 */
#ifndef _SECURITY_PAM_MODULES_H
#define _SECURITY_PAM_MODULES_H

#ifdef __cplusplus
extern "C" {
#endif

typedef struct pam_handle pam_handle_t;

/* PAM item types (Linux-PAM _pam_types.h) */
#define PAM_SERVICE 1
#define PAM_USER 2
#define PAM_TTY 3
#define PAM_RHOST 4
#define PAM_RUSER 5
#define PAM_CONV 6
#define PAM_AUTHTOK 7
#define PAM_OLDAUTHTOK 8
#define PAM_RUSER_PROMPT 9
#define PAM_USER_PROMPT 10

/* PAM return codes (Linux-PAM _pam_types.h) */
#define PAM_SUCCESS 0
#define PAM_OPEN_ERR 1
#define PAM_SYMBOL_ERR 2
#define PAM_SERVICE_ERR 3
#define PAM_SYSTEM_ERR 4
#define PAM_BUF_ERR 5
#define PAM_PERM_DENIED 6
#define PAM_AUTH_ERR 7
#define PAM_CRED_INSUFFICIENT 8
#define PAM_AUTHINFO_UNAVAIL 9
#define PAM_USER_UNKNOWN 10
#define PAM_MAXTRIES 11
#define PAM_NEW_AUTHTOK_REQD 12
#define PAM_ACCT_EXPIRED 13
#define PAM_SESSION_ERR 14
#define PAM_CRED_UNAVAIL 15
#define PAM_CRED_EXPIRED 16
#define PAM_CRED_ERR 17
#define PAM_NO_MODULE_DATA 18
#define PAM_CONV_ERR 19
#define PAM_AUTHTOK_ERR 20
#define PAM_AUTHTOK_RECOVERY_ERR 21
#define PAM_AUTHTOK_LOCK_BUSY 22
#define PAM_AUTHTOK_DISABLE_AGING 23
#define PAM_TRY_AGAIN 24
#define PAM_IGNORE 25
#define PAM_ABORT 26
#define PAM_AUTHTOK_EXPIRED 27
#define PAM_MODULE_UNKNOWN 28
#define PAM_BAD_ITEM 29
#define PAM_CONV_AGAIN 30
#define PAM_INCOMPLETE 31

/* PAM flags */
#define PAM_SILENT 0x8000

#define PAM_EXTERN extern

int pam_get_item(const pam_handle_t *pamh, int item_type, const void **item);
const char *pam_getenv(pam_handle_t *pamh, const char *variable_name);

int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv);
int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv);
int pam_sm_acct_mgmt(pam_handle_t *pamh, int flags, int argc, const char **argv);
int pam_sm_open_session(pam_handle_t *pamh, int flags, int argc, const char **argv);
int pam_sm_close_session(pam_handle_t *pamh, int flags, int argc, const char **argv);
int pam_sm_chauthtok(pam_handle_t *pamh, int flags, int argc, const char **argv);

#ifdef __cplusplus
}
#endif

#endif /* _SECURITY_PAM_MODULES_H */
