#include "../host/TailscaleInstall.h"

#include <cstdio>
#include <string>

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
            return 1;                                                             \
        }                                                                         \
    } while (0)

namespace tv {

static int test_msi_url(void) {
    CHECK(tsMsiUrl(L"amd64", L"1.106.6") ==
          std::wstring(L"https://pkgs.tailscale.com/stable/tailscale-setup-1.106.6-amd64.msi"));
    CHECK(tsMsiUrl(L"arm64", L"1.66.0") ==
          std::wstring(L"https://pkgs.tailscale.com/stable/tailscale-setup-1.66.0-arm64.msi"));
    CHECK(tsMsiUrl(L"x86", L"1.60.0") ==
          std::wstring(L"https://pkgs.tailscale.com/stable/tailscale-setup-1.60.0-x86.msi"));
    /* Never build a URL from empty input. */
    CHECK(tsMsiUrl(L"", L"1.106.6").empty());
    CHECK(tsMsiUrl(L"amd64", L"").empty());
    return 0;
}

static int test_version_from_url(void) {
    CHECK(tsVersionFromUrl(L"https://pkgs.tailscale.com/stable/tailscale-setup-1.106.6-amd64.msi") ==
          L"1.106.6");
    CHECK(tsVersionFromUrl(L"https://pkgs.tailscale.com/stable/tailscale-setup-latest.exe").empty());
    CHECK(tsVersionFromUrl(L"https://pkgs.tailscale.com/stable/tailscale-setup-full-1.106.6.exe") ==
          L"1.106.6");
    CHECK(tsVersionFromUrl(L"https://pkgs.tailscale.com/stable/other-1.106.6.msi").empty());
    /* Version must look like a version, not arbitrary text. */
    CHECK(tsVersionFromUrl(L"https://pkgs.tailscale.com/stable/tailscale-setup-latest-amd64.msi").empty());
    CHECK(tsVersionFromUrl(L"https://pkgs.tailscale.com/stable/tailscale-setup-1.msi").empty());
    return 0;
}

static int test_msi_exit_codes(void) {
    /* Documented success codes. */
    CHECK(tsMsiExitSucceeded(0));
    CHECK(tsMsiExitSucceeded(3010)); /* ERROR_SUCCESS_REBOOT_REQUIRED */
    CHECK(tsMsiExitSucceeded(1641));  /* ERROR_SUCCESS_REBOOT_INITIATED */
    /* Documented failure codes. */
    CHECK(!tsMsiExitSucceeded(1603)); /* ERROR_INSTALL_FAILURE */
    CHECK(!tsMsiExitSucceeded(1602)); /* ERROR_INSTALL_USEREXIT */
    CHECK(!tsMsiExitSucceeded(1618)); /* ERROR_INSTALL_ALREADY_RUNNING */
    CHECK(!tsMsiExitSucceeded(1638)); /* ERROR_PRODUCT_VERSION */
    CHECK(!tsMsiExitSucceeded(1633)); /* ERROR_INSTALL_PLATFORM_UNSUPPORTED */
    CHECK(!tsMsiExitSucceeded(42));

    CHECK(tsMsiExitMessage(0) == L"Installed");
    CHECK(tsMsiExitMessage(1602).find(L"cancelled") != std::wstring::npos);
    CHECK(tsMsiExitMessage(1638).find(L"already installed") != std::wstring::npos);
    CHECK(tsMsiExitMessage(9999).find(L"9999") != std::wstring::npos);
    return 0;
}

static int test_publisher_match(void) {
    CHECK(tsSignerMatchesPublisher(L"Tailscale Inc."));
    CHECK(tsSignerMatchesPublisher(L"CN=Tailscale Inc., O=Tailscale Inc., C=CA"));
    CHECK(tsSignerMatchesPublisher(L"tailscale inc.")); /* certificates are not case marked */
    CHECK(!tsSignerMatchesPublisher(L"CN=Evil Corp, O=Evil Corp"));
    CHECK(!tsSignerMatchesPublisher(L""));
    return 0;
}

static int test_next_action(void) {
    /* Not installed: the only honest offer is installation. */
    CHECK(tsNextAction(TsInstallState::NotInstalled, TsAuthState::Unknown) == TsAction::Install);
    /* Installed but never reports a connection state until signed in. */
    CHECK(tsNextAction(TsInstallState::Installed, TsAuthState::Unknown) == TsAction::Connect);
    CHECK(tsNextAction(TsInstallState::Installed, TsAuthState::Needed) == TsAction::Connect);
    CHECK(tsNextAction(TsInstallState::Installed, TsAuthState::Running) == TsAction::None);
    CHECK(tsNextAction(TsInstallState::InstallFailed, TsAuthState::Unknown) == TsAction::Connect);
    CHECK(tsNextAction(TsInstallState::Unsupported, TsAuthState::Unknown) == TsAction::None);
    CHECK(tsNextAction(TsInstallState::VerifyFailed, TsAuthState::Unknown) == TsAction::None);
    return 0;
}

static int test_probe_states(void) {
    if (!tsIsSupportedWindows()) {
        printf("test_tailscale_install: host below the supported Windows version, probe skipped\n");
        return 0;
    }
    const std::wstring arch = tsSelectMsiArch();
    /* amd64 CI runners; arm64 and x86 hosts are all valid targets. */
    CHECK(arch == L"amd64" || arch == L"arm64" || arch == L"x86");

    /* Probe whatever this machine has. A CI runner has no Tailscale; a dev
     * machine that has it must report a version and a coherent action. */
    TsStatus st = tsProbe();
    if (st.install == TsInstallState::NotInstalled) {
        CHECK(st.action == TsAction::Install);
        CHECK(st.version.empty());
        CHECK(st.error == L"Install Tailscale for Windows");
    } else if (st.install == TsInstallState::Installed) {
        CHECK(!st.version.empty());
        CHECK(st.action == TsAction::Connect || st.action == TsAction::None);
    }

    /* An unsupported state offers nothing. */
    CHECK(tsNextAction(TsInstallState::Unsupported, TsAuthState::Running) == TsAction::None);
    return 0;
}

} // namespace tv

int main(void) {
    int rc = 0;
    rc |= tv::test_msi_url();
    rc |= tv::test_version_from_url();
    rc |= tv::test_msi_exit_codes();
    rc |= tv::test_publisher_match();
    rc |= tv::test_next_action();
    rc |= tv::test_probe_states();
    if (rc != 0) return rc;
    printf("test_tailscale_install: all checks passed\n");
    return 0;
}