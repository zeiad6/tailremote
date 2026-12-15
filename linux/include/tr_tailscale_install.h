#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Tailscale installation and lifecycle management for TailRemote's Linux host.
 *
 * TailRemote supports Omarchy / Arch Linux. Installation therefore goes through
 * the distribution package manager (pacman) and the systemd service the package
 * owns (tailscaled), elevated with pkexec so the OS authorization boundary is
 * never bypassed. No installer script is downloaded or executed.
 *
 * Installation, service state, authentication, and tailnet connectivity are
 * reported separately: a package being present says nothing about the daemon
 * running, and a running daemon says nothing about the device being signed in.
 */

typedef enum {
    TR_TS_INSTALL_UNSUPPORTED = 0, /* distribution is not pacman-based */
    TR_TS_INSTALL_NOT_INSTALLED,   /* `tailscale` CLI not found */
    TR_TS_INSTALL_INSTALLED,       /* CLI present; service/auth state separate */
    TR_TS_INSTALL_FAILED,          /* last install attempt failed */
    TR_TS_INSTALL_VERIFY_FAILED,   /* package present but CLI unusable */
} tr_ts_install_state_t;

typedef enum {
    TR_TS_SERVICE_UNKNOWN = 0,
    TR_TS_SERVICE_INACTIVE,
    TR_TS_SERVICE_ACTIVE,
    TR_TS_SERVICE_FAILED,
} tr_ts_service_state_t;

typedef enum {
    TR_TS_AUTH_UNKNOWN = 0,       /* backend state not yet queried */
    TR_TS_AUTH_NEEDED,            /* NeedsLogin / Stopped */
    TR_TS_AUTH_RUNNING,           /* Running */
} tr_ts_auth_state_t;

/* The single action the UI offers for the detected state. */
typedef enum {
    TR_TS_ACTION_NONE = 0,       /* connected and usable, or state unknown */
    TR_TS_ACTION_INSTALL,        /* install the tailscale package */
    TR_TS_ACTION_START_SERVICE,  /* enable and start tailscaled */
    TR_TS_ACTION_LOGIN,          /* open the browser-based login flow */
    TR_TS_ACTION_RECHECK,        /* previous attempt failed; offer a retry */
} tr_ts_action_t;

typedef struct {
    tr_ts_install_state_t install;
    tr_ts_service_state_t service;
    tr_ts_auth_state_t auth;
    tr_ts_action_t action;
    char version[64];    /* installed CLI version; empty when not installed */
    char distro_id[32];  /* os-release ID, e.g. "arch", "endeavouros" */
    char arch[16];       /* uname -m, e.g. "x86_64" */
    char error[256];     /* actionable failure detail; empty when fine */
} tr_tsi_status_t;

enum {
    TR_TS_INSTALL_TIMEOUT_MS = 600000, /* pacman may download for minutes */
    TR_TS_CMD_TIMEOUT_MS = 10000,
    TR_TS_MAX_ARGS = 16,
};

/* Map an os-release ID (or ID_LIKE) to a supported distribution family.
 * Only pacman-based distributions are supported; everything else is refused. */
bool tr_ts_is_supported_distro(const char *distro_id);

/* True when the package is published for this uname -m architecture. */
bool tr_ts_is_supported_arch(const char *uname_m);

/* Parse `systemctl is-active`/`is-enabled` style output into a service state. */
tr_ts_service_state_t tr_ts_service_state_from_output(const char *output);

/* Map `tailscale status --json` BackendState to the auth state. */
tr_ts_auth_state_t tr_ts_auth_state_from_backend(const char *backend_state);

/* Parse the first line of `tailscale version` ("1.106.6" + trailing notes).
 * Returns false when no version token is present. */
bool tr_ts_parse_version(const char *output, char *out, size_t out_cap);

/* Combine detected facts into the action the UI should offer. */
tr_ts_action_t tr_ts_next_action(tr_ts_install_state_t install,
                                tr_ts_service_state_t service,
                                tr_ts_auth_state_t auth);

/* Build the elevated pacman install argv into *argv (capacity TR_TS_MAX_ARGS).
 * Elements reference static strings and pkexec_path; nothing is concatenated. */
bool tr_ts_build_install_argv(const char *const **out_argv);

/* Build the elevated `systemctl enable --now tailscaled` argv. */
bool tr_ts_build_service_argv(const char *const **out_argv);

/* Fill distro_id/arch (os-release ID, uname -m). Never fails hard. */
void tr_ts_detect_platform(char *distro_id, size_t distro_cap, char *arch, size_t arch_cap);

/*
 * Detect the current state: distribution, architecture, package presence,
 * installed version, service state, and authentication state. Never installs.
 */
int tr_ts_probe(tr_tsi_status_t *out);

/*
 * Same as tr_ts_probe with the detected distribution ID and architecture
 * supplied by the caller. Used by tests to drive the flow on any host.
 */
int tr_ts_probe_with(const char *distro_id, const char *arch, tr_tsi_status_t *out);

/*
 * Install the tailscale package with elevation and enable/start tailscaled.
 * Returns 0 only after the CLI and the running service have been verified.
 * On failure fills out->error with an actionable message.
 */
int tr_ts_install(tr_tsi_status_t *out);

/* Same as tr_ts_install with the detected values supplied by the caller. */
int tr_ts_install_with(const char *distro_id, const char *arch, tr_tsi_status_t *out);

/* Enable and start tailscaled with elevation. Returns 0 on success. */
int tr_ts_start_service(tr_tsi_status_t *out);

/* Same as tr_ts_start_service with the detected values supplied by the caller. */
int tr_ts_start_service_with(const char *distro_id, const char *arch, tr_tsi_status_t *out);

/*
 * Begin the browser-based login flow (`tailscale up` prints an authentication
 * URL) and copy the URL into url_out. Returns 0 when a URL was produced.
 */
int tr_ts_login_url(char *url_out, size_t url_cap, char *err_out, size_t err_cap);

#ifdef __cplusplus
}
#endif