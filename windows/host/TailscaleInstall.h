#pragma once
#include <string>

namespace tv {

/*
 * Tailscale installation and lifecycle management for the Windows host.
 *
 * Packages come from Tailscale's own distribution server
 * (pkgs.tailscale.com), matched to this CPU architecture. The installer runs
 * elevated through ShellExecuteExW (runas), so UAC is honored, and the MSI
 * runs with Tailscale's documented quiet properties. Installation, service
 * state, authentication, and tailnet connectivity are reported separately:
 * a package being present says nothing about the service running, and a
 * running service says nothing about the device being signed in.
 */

enum class TsInstallState {
    Unsupported,   /* Windows version not supported */
    NotInstalled,  /* neither the service nor the CLI is present */
    Installed,     /* service or CLI present */
    InstallFailed, /* last attempt failed */
    VerifyFailed,  /* package present but the CLI does not work */
};

enum class TsServiceState {
    Unknown,
    Inactive,
    Active,
    Failed,
};

enum class TsAuthState {
    Unknown,
    Needed,  /* "Connect to Tailscale" */
    Running, /* BackendState Running */
};

enum class TsAction {
    None,
    Install, /* offer the package install */
    Connect, /* offer the browser sign-in flow */
};

struct TsStatus {
    TsInstallState install = TsInstallState::NotInstalled;
    TsServiceState service = TsServiceState::Unknown;
    TsAuthState auth = TsAuthState::Unknown;
    TsAction action = TsAction::None;
    std::wstring version;
    std::wstring arch; /* MSI architecture: amd64, arm64, or x86 */
    std::wstring error;
};

/* Windows 10 / Windows Server 2016 or later, per Tailscale's documented minimum. */
bool tsIsSupportedWindows();

/* MSI architecture for this CPU: amd64, arm64, or x86 (32-bit). Empty if unknown. */
std::wstring tsSelectMsiArch();

/* Stable-track MSI URL for an architecture and version. */
std::wstring tsMsiUrl(const std::wstring& arch, const std::wstring& version);

/* Extract the version token from a pkgs.tailscale.com file URL or redirect target. */
std::wstring tsVersionFromUrl(const std::wstring& url);

/* 0 and the documented success-with-restart codes (3010, 1641) succeed. */
bool tsMsiExitSucceeded(unsigned long code);

/* Human-readable mapping for documented Windows Installer exit codes. */
std::wstring tsMsiExitMessage(unsigned long code);

/* True when a signer subject string identifies Tailscale Inc. */
bool tsSignerMatchesPublisher(const std::wstring& signer);

/* The action implied by the detected state. */
TsAction tsNextAction(TsInstallState install, TsAuthState auth);

/* Probe install / service / sign-in state. Never installs. */
TsStatus tsProbe();

/*
 * Install Tailscale: resolve the current version, download the arch-matched
 * MSI, verify its checksum and Authenticode publisher, install elevated with
 * the documented quiet properties, then verify the service and the CLI.
 * Returns a status whose action/error describe the outcome; success is set
 * only after verification.
 */
TsStatus tsInstall();

} // namespace tv