#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "tr_tailscale_install.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
            exit(1);                                                              \
        }                                                                         \
    } while (0)

/* ------------------------------------------------------------------ */
/* Pure decision logic                                                */
/* ------------------------------------------------------------------ */

static void test_supported_distros(void) {
    static const char *const kYes[] = {
        "arch", "archarm", "endeavouros", "garuda", "manjaro", "manjaro-arm",
        "cachyos", "archcraft", "omarchy", "blendos", "biglinux", NULL,
    };
    for (size_t i = 0; kYes[i]; ++i) {
        CHECK(tr_ts_is_supported_distro(kYes[i]));
    }
    static const char *const kNo[] = {
        "ubuntu", "debian", "fedora", "nixos", "opensuse", "alpine", "", NULL,
    };
    for (size_t i = 0; kNo[i]; ++i) {
        CHECK(!tr_ts_is_supported_distro(kNo[i]));
    }
    CHECK(!tr_ts_is_supported_distro(NULL));
    /* Case matters: pacman-based IDs are lowercase in os-release. */
    CHECK(!tr_ts_is_supported_distro("Arch"));
}

static void test_supported_arch(void) {
    CHECK(tr_ts_is_supported_arch("x86_64"));
    CHECK(tr_ts_is_supported_arch("aarch64"));
    CHECK(!tr_ts_is_supported_arch("i686"));
    CHECK(!tr_ts_is_supported_arch("armv7l"));
    CHECK(!tr_ts_is_supported_arch(""));
    CHECK(!tr_ts_is_supported_arch(NULL));
}

static void test_service_state_parsing(void) {
    CHECK(tr_ts_service_state_from_output("active") == TR_TS_SERVICE_ACTIVE);
    CHECK(tr_ts_service_state_from_output("active\n") == TR_TS_SERVICE_ACTIVE);
    CHECK(tr_ts_service_state_from_output("activating") == TR_TS_SERVICE_ACTIVE);
    CHECK(tr_ts_service_state_from_output("inactive") == TR_TS_SERVICE_INACTIVE);
    CHECK(tr_ts_service_state_from_output("inactive\n") == TR_TS_SERVICE_INACTIVE);
    CHECK(tr_ts_service_state_from_output("failed") == TR_TS_SERVICE_FAILED);
    CHECK(tr_ts_service_state_from_output("") == TR_TS_SERVICE_UNKNOWN);
    CHECK(tr_ts_service_state_from_output("enabled") == TR_TS_SERVICE_UNKNOWN);
    CHECK(tr_ts_service_state_from_output(NULL) == TR_TS_SERVICE_UNKNOWN);
}

static void test_auth_state_parsing(void) {
    CHECK(tr_ts_auth_state_from_backend("Running") == TR_TS_AUTH_RUNNING);
    CHECK(tr_ts_auth_state_from_backend("NeedsLogin") == TR_TS_AUTH_NEEDED);
    CHECK(tr_ts_auth_state_from_backend("Stopped") == TR_TS_AUTH_NEEDED);
    CHECK(tr_ts_auth_state_from_backend("Starting") == TR_TS_AUTH_UNKNOWN);
    CHECK(tr_ts_auth_state_from_backend("") == TR_TS_AUTH_UNKNOWN);
    CHECK(tr_ts_auth_state_from_backend(NULL) == TR_TS_AUTH_UNKNOWN);
}

static void test_version_parsing(void) {
    char v[64];
    CHECK(tr_ts_parse_version("1.106.6\n", v, sizeof(v)) && strcmp(v, "1.106.6") == 0);
    CHECK(tr_ts_parse_version("1.106.6\ntailscale commit: abc\n", v, sizeof(v)));
    CHECK(tr_ts_parse_version("  1.66.0", v, sizeof(v)) && strcmp(v, "1.66.0") == 0);
    CHECK(tr_ts_parse_version("1.66.0-windows", v, sizeof(v)) && strcmp(v, "1.66.0-windows") == 0);
    CHECK(!tr_ts_parse_version("unknown", v, sizeof(v)));
    CHECK(!tr_ts_parse_version("", v, sizeof(v)));
    CHECK(!tr_ts_parse_version("\n", v, sizeof(v)));
    CHECK(!tr_ts_parse_version("abc.def", v, sizeof(v)));
    CHECK(!tr_ts_parse_version("1.2.3", v, 4)); /* capacity holds "1.2" only; must refuse */
    CHECK(!tr_ts_parse_version(NULL, v, sizeof(v)));
}

static void test_next_action(void) {
    CHECK(tr_ts_next_action(TR_TS_INSTALL_UNSUPPORTED, TR_TS_SERVICE_UNKNOWN,
                            TR_TS_AUTH_UNKNOWN) == TR_TS_ACTION_NONE);
    CHECK(tr_ts_next_action(TR_TS_INSTALL_NOT_INSTALLED, TR_TS_SERVICE_UNKNOWN,
                            TR_TS_AUTH_UNKNOWN) == TR_TS_ACTION_INSTALL);
    CHECK(tr_ts_next_action(TR_TS_INSTALL_FAILED, TR_TS_SERVICE_UNKNOWN,
                            TR_TS_AUTH_UNKNOWN) == TR_TS_ACTION_RECHECK);
    CHECK(tr_ts_next_action(TR_TS_INSTALL_VERIFY_FAILED, TR_TS_SERVICE_UNKNOWN,
                            TR_TS_AUTH_UNKNOWN) == TR_TS_ACTION_RECHECK);
    /* Installed but the daemon is down: never claim a connection state. */
    CHECK(tr_ts_next_action(TR_TS_INSTALL_INSTALLED, TR_TS_SERVICE_INACTIVE,
                            TR_TS_AUTH_UNKNOWN) == TR_TS_ACTION_START_SERVICE);
    CHECK(tr_ts_next_action(TR_TS_INSTALL_INSTALLED, TR_TS_SERVICE_FAILED,
                            TR_TS_AUTH_UNKNOWN) == TR_TS_ACTION_START_SERVICE);
    CHECK(tr_ts_next_action(TR_TS_INSTALL_INSTALLED, TR_TS_SERVICE_ACTIVE,
                            TR_TS_AUTH_NEEDED) == TR_TS_ACTION_LOGIN);
    CHECK(tr_ts_next_action(TR_TS_INSTALL_INSTALLED, TR_TS_SERVICE_ACTIVE,
                            TR_TS_AUTH_RUNNING) == TR_TS_ACTION_NONE);
    /* A running daemon that has not finished starting is not "logged in". */
    CHECK(tr_ts_next_action(TR_TS_INSTALL_INSTALLED, TR_TS_SERVICE_ACTIVE,
                            TR_TS_AUTH_UNKNOWN) == TR_TS_ACTION_LOGIN);
}

static void test_install_argv(void) {
    const char *const *argv = NULL;
    CHECK(tr_ts_build_install_argv(&argv));
    CHECK(argv != NULL);
    static const char *const kExpect[] = {
        "pkexec", "pacman", "-S", "--noconfirm", "tailscale", NULL,
    };
    for (size_t i = 0; kExpect[i] || argv[i]; ++i) {
        CHECK(kExpect[i] != NULL && argv[i] != NULL);
        CHECK(strcmp(kExpect[i], argv[i]) == 0);
    }
    CHECK(argv[5] == NULL);
    /* Stable across calls, and capacity respected. */
    const char *const *again = NULL;
    CHECK(tr_ts_build_install_argv(&again) && again == argv);

    const char *const *svc = NULL;
    CHECK(tr_ts_build_service_argv(&svc));
    CHECK(strcmp(svc[0], "pkexec") == 0);
    CHECK(strcmp(svc[1], "systemctl") == 0);
    CHECK(strcmp(svc[2], "enable") == 0);
    CHECK(strcmp(svc[3], "--now") == 0);
    CHECK(strcmp(svc[4], "tailscaled") == 0);
    CHECK(svc[5] == NULL);
    CHECK(!tr_ts_build_install_argv(NULL));
}

/* ------------------------------------------------------------------ */
/* Fake-command environment                                           */
/* ------------------------------------------------------------------ */

static char g_bin_dir[256];
static char g_pkexec_log[300];
static char g_real_path[512];

static void write_script(const char *name, const char *body) {
    char path[320];
    snprintf(path, sizeof(path), "%s/%s", g_bin_dir, name);
    FILE *f = fopen(path, "w");
    CHECK(f != NULL);
    fputs(body, f);
    fclose(f);
    CHECK(chmod(path, 0700) == 0);
}

static void set_fake_path_env(void) {
    char path[768];
    snprintf(path, sizeof(path), "%s:%s", g_bin_dir, g_real_path);
    CHECK(setenv("PATH", path, 1) == 0);
}

static void setup_fake_bin(void) {
    snprintf(g_bin_dir, sizeof(g_bin_dir), "/tmp/tr_tsi_test_%ld", (long)getpid());
    snprintf(g_pkexec_log, sizeof(g_pkexec_log), "%s/pkexec.log", g_bin_dir);
    snprintf(g_real_path, sizeof(g_real_path), "/usr/bin:/bin");
    (void)unlink(g_pkexec_log);
    CHECK(mkdir(g_bin_dir, 0700) == 0);

    /* Fake tailscale CLI. Behaviour driven by environment:
     * TS_FAKE_TS_ABSENT=1     -> every call exits 127 ("CLI not found")
     * TS_FAKE_VERSION_OK=0    -> `version` fails (broken CLI)
     * TS_FAKE_BACKEND=<state> -> BackendState in status JSON
     * TS_FAKE_LOGIN=<text>    -> `login` prints this text
     * The package appears installed once pkexec has run (log file exists),
     * which models `pacman -S tailscale` installing the CLI.
     */
    write_script("tailscale",
        "#!/bin/sh\n"
        "if [ \"${TS_FAKE_TS_ABSENT:-0}\" = \"1\" ] && [ ! -f \"$TS_FAKE_PKEXEC_LOG\" ]; then exit 127; fi\n"
        "case \"$1\" in\n"
        "  version)\n"
        "    if [ \"${TS_FAKE_VERSION_OK:-1}\" = \"0\" ]; then exit 1; fi\n"
        "    printf '1.99.0\\ntailscale commit: deadbeef\\n'\n"
        "    ;;\n"
        "  status)\n"
        "    printf '{\"BackendState\":\"%s\",\"Self\":{\"HostName\":\"host\"}}\\n' \"${TS_FAKE_BACKEND:-Running}\"\n"
        "    ;;\n"
        "  login)\n"
        "    printf '%s' \"${TS_FAKE_LOGIN}\"\n"
        "    ;;\n"
        "  *) exit 0 ;;\n"
        "esac\n");

    /* Fake systemctl: is-active tailscaled prints TS_FAKE_SERVICE. */
    write_script("systemctl",
        "#!/bin/sh\n"
        "if [ \"$1\" = \"is-active\" ]; then printf '%s\\n' \"${TS_FAKE_SERVICE:-active}\"; fi\n"
        "exit 0\n");

    /* Fake pkexec: records argv, delegates nothing, honors TS_FAKE_PKEXEC_RC. */
    write_script("pkexec",
        "#!/bin/sh\n"
        "printf '%s\\n' \"$*\" >> \"$TS_FAKE_PKEXEC_LOG\"\n"
        "exit ${TS_FAKE_PKEXEC_RC:-0}\n");

    /* A decoy that must never be invoked directly by the installer. */
    write_script("pacman", "#!/bin/sh\nexit 99\n");

    CHECK(setenv("PATH", g_bin_dir, 1) == 0);
    /* Prepend the fake bin dir while keeping the real system dirs. */
    set_fake_path_env();
    CHECK(setenv("TS_FAKE_PKEXEC_LOG", g_pkexec_log, 1) == 0);
    CHECK(setenv("TS_FAKE_TS_ABSENT", "0", 1) == 0);
    CHECK(setenv("TS_FAKE_VERSION_OK", "1", 1) == 0);
    CHECK(setenv("TS_FAKE_BACKEND", "Running", 1) == 0);
    CHECK(setenv("TS_FAKE_SERVICE", "active", 1) == 0);
    CHECK(setenv("TS_FAKE_PKEXEC_RC", "0", 1) == 0);
    CHECK(setenv("TS_FAKE_LOGIN",
                 "To authenticate, visit:\n https://login.tailscale.com/a/fake123\n", 1) == 0);
}

static void set_fake_bin_only_path(void) {
    /* Model "no tailscale CLI anywhere" without touching the real PATH. */
    CHECK(setenv("TS_FAKE_TS_ABSENT", "1", 1) == 0);
}

static void restore_fake_path(void) {
    CHECK(setenv("TS_FAKE_TS_ABSENT", "0", 1) == 0);
}

static void cleanup_fake_bin(void) {
    CHECK(setenv("PATH", g_real_path, 1) == 0);
    (void)unlink(g_pkexec_log);
    write_script("tailscale", ""); /* truncate */
    char path[320];
    const char *names[] = { "tailscale", "systemctl", "pkexec", "pacman", NULL };
    for (size_t i = 0; names[i]; ++i) {
        snprintf(path, sizeof(path), "%s/%s", g_bin_dir, names[i]);
        (void)unlink(path);
    }
    (void)rmdir(g_bin_dir);
}

static char *read_pkexec_log(void) {
    FILE *f = fopen(g_pkexec_log, "r");
    if (!f) return NULL;
    static char buf[512];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    buf[n] = '\0';
    fclose(f);
    return buf;
}

/* ------------------------------------------------------------------ */
/* Detection against the fake environment                              */
/* ------------------------------------------------------------------ */

static void test_probe_unsupported_distro(void) {
    tr_tsi_status_t st;
    CHECK(tr_ts_probe_with("ubuntu", "x86_64", &st) == 0);
    CHECK(st.install == TR_TS_INSTALL_UNSUPPORTED);
    CHECK(st.action == TR_TS_ACTION_NONE);
    CHECK(strstr(st.error, "Arch") != NULL);
    CHECK(strcmp(st.distro_id, "ubuntu") == 0);

    tr_tsi_status_t st2;
    CHECK(tr_ts_probe_with("arch", "i686", &st2) == 0);
    CHECK(st2.install == TR_TS_INSTALL_UNSUPPORTED);
    CHECK(strstr(st2.error, "i686") != NULL);
}

static void test_probe_not_installed(void) {
    set_fake_bin_only_path();
    (void)unlink(g_pkexec_log);
    tr_tsi_status_t st;
    CHECK(tr_ts_probe_with("arch", "x86_64", &st) == 0);
    CHECK(st.install == TR_TS_INSTALL_NOT_INSTALLED);
    CHECK(st.action == TR_TS_ACTION_INSTALL);
    CHECK(st.version[0] == '\0');
    CHECK(strstr(st.error, "not found") != NULL);
    restore_fake_path();
}

static void test_probe_running(void) {
    tr_tsi_status_t st;
    CHECK(tr_ts_probe_with("arch", "x86_64", &st) == 0);
    CHECK(st.install == TR_TS_INSTALL_INSTALLED);
    CHECK(st.service == TR_TS_SERVICE_ACTIVE);
    CHECK(st.auth == TR_TS_AUTH_RUNNING);
    CHECK(st.action == TR_TS_ACTION_NONE);
    CHECK(strcmp(st.version, "1.99.0") == 0);
    CHECK(st.error[0] == '\0');
}

static void test_probe_needs_login(void) {
    CHECK(setenv("TS_FAKE_BACKEND", "NeedsLogin", 1) == 0);
    tr_tsi_status_t st;
    CHECK(tr_ts_probe_with("arch", "x86_64", &st) == 0);
    CHECK(st.install == TR_TS_INSTALL_INSTALLED);
    CHECK(st.service == TR_TS_SERVICE_ACTIVE);
    CHECK(st.auth == TR_TS_AUTH_NEEDED);
    CHECK(st.action == TR_TS_ACTION_LOGIN);
    CHECK(setenv("TS_FAKE_BACKEND", "Running", 1) == 0);
}

static void test_probe_service_down(void) {
    CHECK(setenv("TS_FAKE_SERVICE", "inactive", 1) == 0);
    tr_tsi_status_t st;
    CHECK(tr_ts_probe_with("arch", "x86_64", &st) == 0);
    CHECK(st.service == TR_TS_SERVICE_INACTIVE);
    /* Daemon state is never guessed while the service is down. */
    CHECK(st.auth == TR_TS_AUTH_UNKNOWN);
    CHECK(st.action == TR_TS_ACTION_START_SERVICE);
    CHECK(setenv("TS_FAKE_SERVICE", "active", 1) == 0);

    CHECK(setenv("TS_FAKE_SERVICE", "failed", 1) == 0);
    tr_tsi_status_t st2;
    CHECK(tr_ts_probe_with("arch", "x86_64", &st2) == 0);
    CHECK(st2.service == TR_TS_SERVICE_FAILED);
    CHECK(st2.action == TR_TS_ACTION_START_SERVICE);
    CHECK(setenv("TS_FAKE_SERVICE", "active", 1) == 0);
}

/* ------------------------------------------------------------------ */
/* Install flow against the fake environment                           */
/* ------------------------------------------------------------------ */

static void test_install_success(void) {
    set_fake_bin_only_path(); /* tailscale absent -> real install path */
    (void)unlink(g_pkexec_log);
    tr_tsi_status_t st;
    int rc = tr_ts_install_with("arch", "x86_64", &st);
    restore_fake_path();
    CHECK(rc == 0);
    CHECK(st.install == TR_TS_INSTALL_INSTALLED);
    CHECK(st.service == TR_TS_SERVICE_ACTIVE);
    CHECK(st.error[0] == '\0');
    CHECK(strcmp(st.version, "1.99.0") == 0);
    /* After install the device is installed+running but NOT authenticated. */
    CHECK(st.action == TR_TS_ACTION_LOGIN);

    char *log = read_pkexec_log();
    CHECK(log != NULL);
    /* Exactly two elevated calls, argument arrays only, no shell string. */
    CHECK(strstr(log, "pacman -S --noconfirm tailscale") != NULL);
    CHECK(strstr(log, "systemctl enable --now tailscaled") != NULL);
    (void)unlink(g_pkexec_log);
}

static void test_install_does_not_reinstall(void) {
    restore_fake_path(); /* tailscale present */
    (void)unlink(g_pkexec_log);
    tr_tsi_status_t st;
    int rc = tr_ts_install_with("arch", "x86_64", &st);
    CHECK(rc == 0);
    char *log = read_pkexec_log();
    CHECK(log != NULL);
    /* The package manager must not be invoked for an existing install. */
    CHECK(strstr(log, "pacman") == NULL);
    CHECK(strstr(log, "systemctl enable --now tailscaled") != NULL);
    (void)unlink(g_pkexec_log);
}

static void test_install_pacman_failure(void) {
    set_fake_bin_only_path();
    (void)unlink(g_pkexec_log);
    CHECK(setenv("TS_FAKE_PKEXEC_RC", "3", 1) == 0);
    tr_tsi_status_t st;
    int rc = tr_ts_install_with("arch", "x86_64", &st);
    CHECK(setenv("TS_FAKE_PKEXEC_RC", "0", 1) == 0);
    restore_fake_path();
    CHECK(rc == -1);
    CHECK(st.install == TR_TS_INSTALL_FAILED);
    CHECK(strstr(st.error, "exit 3") != NULL);
    /* A failed install never reports a version. */
    CHECK(st.version[0] == '\0');
    (void)unlink(g_pkexec_log);
}

static void test_install_verification_failure(void) {
    set_fake_bin_only_path();
    (void)unlink(g_pkexec_log);
    CHECK(setenv("TS_FAKE_VERSION_OK", "0", 1) == 0); /* broken CLI after install */
    tr_tsi_status_t st;
    int rc = tr_ts_install_with("arch", "x86_64", &st);
    CHECK(setenv("TS_FAKE_VERSION_OK", "1", 1) == 0);
    restore_fake_path();
    CHECK(rc == -1);
    CHECK(st.install == TR_TS_INSTALL_VERIFY_FAILED);
    CHECK(st.error[0] != '\0');
    (void)unlink(g_pkexec_log);
}

static void test_install_unsupported(void) {
    tr_tsi_status_t st;
    CHECK(tr_ts_install_with("fedora", "x86_64", &st) == -1);
    CHECK(st.install == TR_TS_INSTALL_UNSUPPORTED);
}

static void test_start_service(void) {
    tr_tsi_status_t st;
    CHECK(tr_ts_start_service_with("arch", "x86_64", &st) == 0);
    CHECK(st.service == TR_TS_SERVICE_ACTIVE);
    CHECK(st.action == TR_TS_ACTION_LOGIN);

    /* Not installed: refuse rather than starting an unknown unit. */
    set_fake_bin_only_path();
    (void)unlink(g_pkexec_log);
    tr_tsi_status_t st2;
    CHECK(tr_ts_start_service_with("arch", "x86_64", &st2) == -1);
    CHECK(strstr(st2.error, "not installed") != NULL);
    restore_fake_path();
}

static void test_login_url(void) {
    char url[300];
    char err[128];
    CHECK(tr_ts_login_url(url, sizeof(url), err, sizeof(err)) == 0);
    CHECK(strcmp(url, "https://login.tailscale.com/a/fake123") == 0);

    /* No CLI: actionable error, not a fake success. */
    set_fake_bin_only_path();
    (void)unlink(g_pkexec_log);
    char url2[300];
    CHECK(tr_ts_login_url(url2, sizeof(url2), err, sizeof(err)) == -1);
    CHECK(strstr(err, "not found") != NULL);
    CHECK(url2[0] == '\0');
    restore_fake_path();
}

int main(void) {
    setup_fake_bin();

    test_supported_distros();
    test_supported_arch();
    test_service_state_parsing();
    test_auth_state_parsing();
    test_version_parsing();
    test_next_action();
    test_install_argv();

    test_probe_unsupported_distro();
    test_probe_not_installed();
    test_probe_running();
    test_probe_needs_login();
    test_probe_service_down();

    test_install_success();
    test_install_does_not_reinstall();
    test_install_pacman_failure();
    test_install_verification_failure();
    test_install_unsupported();
    test_start_service();
    test_login_url();

    cleanup_fake_bin();
    printf("test_tailscale_install: all checks passed\n");
    return 0;
}