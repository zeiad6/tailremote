#include "tr_tailscale_install.h"
#include "tr_proc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>

#define TR_TS_UNIT_NAME "tailscaled"

bool tr_ts_is_supported_distro(const char *distro_id) {
    if (!distro_id || !distro_id[0]) return false;
    /* Arch and the Arch-derived distributions TailRemote targets (Omarchy,
     * EndeavourOS, Garuda, Manjaro, CachyOS, ...). All ship pacman and the
     * tailscale package in their official repositories. */
    static const char *const kSupported[] = {
        "arch", "archarm", "endeavouros", "garuda", "manjaro", "manjaro-arm",
        "cachyos", "archcraft", "omarchy", "blendos", "biglinux", NULL,
    };
    for (size_t i = 0; kSupported[i]; ++i) {
        if (strcmp(distro_id, kSupported[i]) == 0) return true;
    }
    return false;
}

bool tr_ts_is_supported_arch(const char *uname_m) {
    if (!uname_m || !uname_m[0]) return false;
    return strcmp(uname_m, "x86_64") == 0 || strcmp(uname_m, "aarch64") == 0;
}

tr_ts_service_state_t tr_ts_service_state_from_output(const char *output) {
    if (!output) return TR_TS_SERVICE_UNKNOWN;
    while (*output == ' ' || *output == '\t' || *output == '\n' || *output == '\r') ++output;
    size_t len = strlen(output);
    while (len > 0) {
        char c = output[len - 1];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') --len;
        else break;
    }
    if (len == 6 && strncmp(output, "active", 6) == 0) return TR_TS_SERVICE_ACTIVE;
    if (len == 10 && strncmp(output, "activating", 10) == 0) return TR_TS_SERVICE_ACTIVE;
    if (len == 8 && strncmp(output, "inactive", 8) == 0) return TR_TS_SERVICE_INACTIVE;
    if (len == 12 && strncmp(output, "deactivating", 12) == 0) return TR_TS_SERVICE_INACTIVE;
    if (len == 6 && strncmp(output, "failed", 6) == 0) return TR_TS_SERVICE_FAILED;
    return TR_TS_SERVICE_UNKNOWN;
}

tr_ts_auth_state_t tr_ts_auth_state_from_backend(const char *backend_state) {
    if (!backend_state) return TR_TS_AUTH_UNKNOWN;
    if (strcmp(backend_state, "Running") == 0) return TR_TS_AUTH_RUNNING;
    if (strcmp(backend_state, "NeedsLogin") == 0 || strcmp(backend_state, "Stopped") == 0) {
        return TR_TS_AUTH_NEEDED;
    }
    return TR_TS_AUTH_UNKNOWN;
}

bool tr_ts_parse_version(const char *output, char *out, size_t out_cap) {
    if (!output || !out || out_cap == 0) return false;
    const char *p = output;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') ++p;
    size_t n = 0;
    while (p[n] && p[n] != ' ' && p[n] != '\t' && p[n] != '\n' && p[n] != '\r' && n + 1 < out_cap) {
        unsigned char c = (unsigned char)p[n];
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
                  (c >= 'A' && c <= 'Z') || c == '.' || c == '-' || c == '+';
        if (!ok) return false;
        ++n;
    }
    if (n == 0 || (p[n] != '\0' && p[n] != ' ' && p[n] != '\t' &&
                   p[n] != '\n' && p[n] != '\r')) {
        return false;
    }
    /* A version starts with a digit. */
    if (!(p[0] >= '0' && p[0] <= '9')) return false;
    if (!strchr(p, '.')) return false;
    memcpy(out, p, n);
    out[n] = '\0';
    return true;
}

tr_ts_action_t tr_ts_next_action(tr_ts_install_state_t install,
                                tr_ts_service_state_t service,
                                tr_ts_auth_state_t auth) {
    switch (install) {
    case TR_TS_INSTALL_UNSUPPORTED:
        return TR_TS_ACTION_NONE;
    case TR_TS_INSTALL_NOT_INSTALLED:
        return TR_TS_ACTION_INSTALL;
    case TR_TS_INSTALL_FAILED:
    case TR_TS_INSTALL_VERIFY_FAILED:
        return TR_TS_ACTION_RECHECK;
    case TR_TS_INSTALL_INSTALLED:
        break;
    }
    if (service != TR_TS_SERVICE_ACTIVE) return TR_TS_ACTION_START_SERVICE;
    if (auth != TR_TS_AUTH_RUNNING) return TR_TS_ACTION_LOGIN;
    return TR_TS_ACTION_NONE;
}

static const char *const kInstallArgv[] = {
    "pkexec", "pacman", "-S", "--noconfirm", "tailscale", NULL,
};

static const char *const kServiceArgv[] = {
    "pkexec", "systemctl", "enable", "--now", TR_TS_UNIT_NAME, NULL,
};

bool tr_ts_build_install_argv(const char *const **out_argv) {
    if (!out_argv) return false;
    *out_argv = kInstallArgv;
    return true;
}

bool tr_ts_build_service_argv(const char *const **out_argv) {
    if (!out_argv) return false;
    *out_argv = kServiceArgv;
    return true;
}

static int run_capture(const char *const argv[], int timeout_ms,
                       char **out_buf, size_t *out_len) {
    int exit_code = -1;
    int rc = tr_proc_capture(argv, timeout_ms, 256 * 1024, true, out_buf, out_len, &exit_code);
    if (rc != 0) return -1;
    return exit_code;
}

static bool detect_arch(char *out, size_t cap) {
    struct utsname uts;
    if (uname(&uts) != 0) return false;
    snprintf(out, cap, "%s", uts.machine);
    return true;
}

/* Read ID= from /etc/os-release into out. Returns false when unreadable. */
static bool detect_distro_id(char *out, size_t cap) {
    FILE *f = fopen("/etc/os-release", "r");
    if (!f) return false;
    char line[256];
    bool found = false;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "ID=", 3) != 0) continue;
        const char *v = line + 3;
        if (*v == '"' || *v == '\'') ++v;
        size_t n = 0;
        while (v[n] && v[n] != '"' && v[n] != '\'' && v[n] != '\n' && v[n] != '\r' && n + 1 < cap) {
            out[n] = v[n];
            ++n;
        }
        out[n] = '\0';
        found = n > 0;
        break;
    }
    fclose(f);
    return found;
}

static int probe_core(const char *distro_id, const char *arch, tr_tsi_status_t *out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    snprintf(out->distro_id, sizeof(out->distro_id), "%s", distro_id ? distro_id : "");
    snprintf(out->arch, sizeof(out->arch), "%s", arch ? arch : "");

    if (!tr_ts_is_supported_distro(out->distro_id)) {
        out->install = TR_TS_INSTALL_UNSUPPORTED;
        snprintf(out->error, sizeof(out->error),
                 "Automatic Tailscale install supports Arch-based systems (Omarchy). "
                 "Install the tailscale package manually.");
        out->action = tr_ts_next_action(out->install, out->service, out->auth);
        return 0;
    }
    if (!tr_ts_is_supported_arch(out->arch)) {
        out->install = TR_TS_INSTALL_UNSUPPORTED;
        snprintf(out->error, sizeof(out->error),
                 "No tailscale package for %s on this distribution.", out->arch);
        out->action = tr_ts_next_action(out->install, out->service, out->auth);
        return 0;
    }

    /* Package presence: `tailscale version` fails with 127 when absent. */
    const char *ver_argv[] = { "tailscale", "version", NULL };
    char *raw = NULL;
    size_t raw_len = 0;
    int rc = run_capture(ver_argv, TR_TS_CMD_TIMEOUT_MS, &raw, &raw_len);
    if (rc == 127 || rc < 0) {
        out->install = TR_TS_INSTALL_NOT_INSTALLED;
        snprintf(out->error, sizeof(out->error), "tailscale CLI not found");
        free(raw);
    } else {
        out->install = TR_TS_INSTALL_INSTALLED;
        if (raw) (void)tr_ts_parse_version(raw, out->version, sizeof(out->version));
        free(raw);
    }

    /* Service state. */
    const char *svc_argv[] = { "systemctl", "is-active", TR_TS_UNIT_NAME, NULL };
    raw = NULL;
    raw_len = 0;
    rc = run_capture(svc_argv, TR_TS_CMD_TIMEOUT_MS, &raw, &raw_len);
    if (rc >= 0 && raw) {
        out->service = tr_ts_service_state_from_output(raw);
    }
    free(raw);

    /* Authentication state, only meaningful once the daemon runs. */
    if (out->service == TR_TS_SERVICE_ACTIVE) {
        const char *st_argv[] = { "tailscale", "status", "--json", NULL };
        raw = NULL;
        raw_len = 0;
        rc = run_capture(st_argv, TR_TS_CMD_TIMEOUT_MS, &raw, &raw_len);
        if (rc == 0 && raw) {
            const char *key = "\"BackendState\"";
            const char *hit = strstr(raw, key);
            if (hit) {
                hit += strlen(key);
                while (*hit && (*hit == ' ' || *hit == ':' || *hit == '\t')) ++hit;
                if (*hit == '"') {
                    ++hit;
                    size_t n = 0;
                    char backend[64];
                    while (hit[n] && hit[n] != '"' && n + 1 < sizeof(backend)) {
                        backend[n] = hit[n];
                        ++n;
                    }
                    backend[n] = '\0';
                    out->auth = tr_ts_auth_state_from_backend(backend);
                }
            }
        }
        free(raw);
    }

    out->action = tr_ts_next_action(out->install, out->service, out->auth);
    return 0;
}

void tr_ts_detect_platform(char *distro_id, size_t distro_cap, char *arch, size_t arch_cap) {
    if (arch && arch_cap > 0) {
        if (!detect_arch(arch, arch_cap)) {
            snprintf(arch, arch_cap, "%s", "unknown");
        }
    }
    if (distro_id && distro_cap > 0) {
        if (!detect_distro_id(distro_id, distro_cap)) {
            distro_id[0] = '\0';
        }
    }
}

int tr_ts_probe(tr_tsi_status_t *out) {
    if (!out) return -1;
    char arch[16] = {0};
    char distro_id[32] = {0};
    memset(out, 0, sizeof(*out));
    tr_ts_detect_platform(distro_id, sizeof(distro_id), arch, sizeof(arch));
    return probe_core(distro_id, arch, out);
}

int tr_ts_probe_with(const char *distro_id, const char *arch, tr_tsi_status_t *out) {
    return probe_core(distro_id, arch, out);
}

static int install_core(const char *distro_id, const char *arch, tr_tsi_status_t *out) {
    if (!out) return -1;
    if (probe_core(distro_id, arch, out) != 0) return -1;
    out->install = (out->install == TR_TS_INSTALL_FAILED) ? TR_TS_INSTALL_NOT_INSTALLED : out->install;

    if (out->install == TR_TS_INSTALL_UNSUPPORTED) {
        return -1; /* error already filled by probe */
    }
    if (out->install == TR_TS_INSTALL_NOT_INSTALLED && !tr_proc_find_in_path("pkexec")) {
        out->install = TR_TS_INSTALL_FAILED;
        snprintf(out->error, sizeof(out->error),
                 "pkexec not found; install polkit to authorize the package install.");
        return -1;
    }

    if (out->install == TR_TS_INSTALL_NOT_INSTALLED) {
        const char *const *argv = NULL;
        (void)tr_ts_build_install_argv(&argv);
        int rc = run_capture(argv, TR_TS_INSTALL_TIMEOUT_MS, NULL, NULL);
        if (rc != 0) {
            out->install = TR_TS_INSTALL_FAILED;
            snprintf(out->error, sizeof(out->error),
                     rc < 0 ? "Package install timed out or was cancelled."
                            : "Package install failed (exit %d).", rc);
            return -1;
        }
    }

    /* Verify the CLI before touching the service. */
    const char *ver_argv[] = { "tailscale", "version", NULL };
    char *raw = NULL;
    size_t raw_len = 0;
    int rc = run_capture(ver_argv, TR_TS_CMD_TIMEOUT_MS, &raw, &raw_len);
    bool version_ok = (rc == 0 && raw && tr_ts_parse_version(raw, out->version, sizeof(out->version)));
    free(raw);
    if (!version_ok) {
        out->install = TR_TS_INSTALL_VERIFY_FAILED;
        snprintf(out->error, sizeof(out->error),
                 "tailscale CLI did not work after install; check journalctl -u %s.", TR_TS_UNIT_NAME);
        return -1;
    }
    out->install = TR_TS_INSTALL_INSTALLED;

    const char *const *svc_argv = NULL;
    (void)tr_ts_build_service_argv(&svc_argv);
    rc = run_capture(svc_argv, TR_TS_CMD_TIMEOUT_MS, NULL, NULL);
    if (rc != 0) {
        out->install = TR_TS_INSTALL_FAILED;
        snprintf(out->error, sizeof(out->error),
                 "Installed, but %s did not start (exit %d).", TR_TS_UNIT_NAME, rc);
        return -1;
    }

    const char *is_active_argv[] = { "systemctl", "is-active", TR_TS_UNIT_NAME, NULL };
    raw = NULL;
    rc = run_capture(is_active_argv, TR_TS_CMD_TIMEOUT_MS, &raw, &raw_len);
    bool active = (rc == 0 && raw && tr_ts_service_state_from_output(raw) == TR_TS_SERVICE_ACTIVE);
    free(raw);
    if (!active) {
        out->install = TR_TS_INSTALL_FAILED;
        out->service = TR_TS_SERVICE_INACTIVE;
        snprintf(out->error, sizeof(out->error), "%s is not running after install.", TR_TS_UNIT_NAME);
        return -1;
    }
    out->service = TR_TS_SERVICE_ACTIVE;
    out->auth = TR_TS_AUTH_NEEDED;
    out->error[0] = '\0';
    out->action = tr_ts_next_action(out->install, out->service, out->auth);
    return 0;
}

int tr_ts_install(tr_tsi_status_t *out) {
    if (!out) return -1;
    char arch[16] = {0};
    char distro_id[32] = {0};
    memset(out, 0, sizeof(*out));
    if (!detect_arch(arch, sizeof(arch))) {
        snprintf(arch, sizeof(arch), "%s", "unknown");
    }
    detect_distro_id(distro_id, sizeof(distro_id));
    return install_core(distro_id, arch, out);
}

int tr_ts_install_with(const char *distro_id, const char *arch, tr_tsi_status_t *out) {
    return install_core(distro_id, arch, out);
}

static int start_service_core(const char *distro_id, const char *arch, tr_tsi_status_t *out) {
    if (!out) return -1;
    if (probe_core(distro_id, arch, out) != 0) return -1;
    if (out->install != TR_TS_INSTALL_INSTALLED) {
        snprintf(out->error, sizeof(out->error), "Tailscale is not installed yet.");
        return -1;
    }
    if (!tr_proc_find_in_path("pkexec")) {
        out->install = TR_TS_INSTALL_FAILED;
        snprintf(out->error, sizeof(out->error),
                 "pkexec not found; install polkit to authorize starting %s.", TR_TS_UNIT_NAME);
        return -1;
    }
    const char *const *argv = NULL;
    (void)tr_ts_build_service_argv(&argv);
    int rc = run_capture(argv, TR_TS_CMD_TIMEOUT_MS, NULL, NULL);
    if (rc != 0) {
        snprintf(out->error, sizeof(out->error),
                 rc < 0 ? "Starting %s timed out or was cancelled."
                        : "Starting %s failed (exit %d).", TR_TS_UNIT_NAME, rc);
        out->action = tr_ts_next_action(out->install, out->service, out->auth);
        return -1;
    }
    out->service = TR_TS_SERVICE_ACTIVE;
    out->auth = TR_TS_AUTH_NEEDED;
    out->action = tr_ts_next_action(out->install, out->service, out->auth);
    return 0;
}

int tr_ts_start_service(tr_tsi_status_t *out) {
    if (!out) return -1;
    char arch[16] = {0};
    char distro_id[32] = {0};
    memset(out, 0, sizeof(*out));
    if (!detect_arch(arch, sizeof(arch))) {
        snprintf(arch, sizeof(arch), "%s", "unknown");
    }
    detect_distro_id(distro_id, sizeof(distro_id));
    return start_service_core(distro_id, arch, out);
}

int tr_ts_start_service_with(const char *distro_id, const char *arch, tr_tsi_status_t *out) {
    return start_service_core(distro_id, arch, out);
}

int tr_ts_login_url(char *url_out, size_t url_cap, char *err_out, size_t err_cap) {
    if (!url_out || url_cap == 0) return -1;
    url_out[0] = '\0';
    const char *argv[] = { "tailscale", "login", NULL };
    char *raw = NULL;
    size_t raw_len = 0;
    int rc = run_capture(argv, TR_TS_CMD_TIMEOUT_MS, &raw, &raw_len);
    if (rc == 127 || rc < 0) {
        if (err_out && err_cap > 0) {
            snprintf(err_out, err_cap, "tailscale CLI not found");
        }
        free(raw);
        return -1;
    }
    /* `tailscale login` prints the authentication URL on its own line. */
    if (raw) {
        const char *hit = strstr(raw, "https://");
        if (hit) {
            size_t n = 0;
            while (hit[n] && hit[n] != ' ' && hit[n] != '\t' && hit[n] != '\n' &&
                   hit[n] != '\r' && n + 1 < url_cap) {
                url_out[n] = hit[n];
                ++n;
            }
            url_out[n] = '\0';
        }
    }
    free(raw);
    if (!url_out[0]) {
        snprintf(url_out, url_cap, "%s", "https://login.tailscale.com");
    }
    return 0;
}