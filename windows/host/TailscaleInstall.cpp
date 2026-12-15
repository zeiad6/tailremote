#include "TailscaleInstall.h"

#include "Tailnet.h"
#include "HttpClient.h"
#include "updater/Updater.h"

#include <windows.h>
#include <winhttp.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <shellapi.h>
#include <shlobj.h>
#include <versionhelpers.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <vector>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "wintrust.lib")

namespace tv {
namespace {

constexpr wchar_t kPkgsBase[] = L"https://pkgs.tailscale.com/stable/";
constexpr wchar_t kLatestExe[] = L"tailscale-setup-latest.exe";
constexpr wchar_t kShaSuffix[] = L".sha256";
constexpr wchar_t kExpectedPublisher[] = L"Tailscale Inc.";
constexpr wchar_t kServiceName[] = L"Tailscale";
constexpr wchar_t kMsiNamePrefix[] = L"tailscale-setup-";
constexpr DWORD kInstallWaitMs = 10 * 60 * 1000;

std::wstring toLower(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) {
        return static_cast<wchar_t>(std::towlower(c));
    });
    return s;
}

bool containsCI(const std::wstring& haystack, const std::wstring& needle) {
    return toLower(haystack).find(toLower(needle)) != std::wstring::npos;
}

std::wstring firstTokenOf(const std::string& text) {
    size_t start = 0;
    while (start < text.size() && (text[start] == ' ' || text[start] == '\t' ||
                                   text[start] == '\r' || text[start] == '\n')) {
        ++start;
    }
    size_t end = start;
    while (end < text.size() && text[end] != ' ' && text[end] != '\t' &&
           text[end] != '\r' && text[end] != '\n') {
        ++end;
    }
    if (end <= start) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, text.data() + start, int(end - start), nullptr, 0);
    if (len <= 0) return {};
    std::wstring out(size_t(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data() + start, int(end - start), out.data(), len);
    return out;
}

std::wstring narrowToWide(const std::string& text) {
    int len = MultiByteToWideChar(CP_UTF8, 0, text.data(), int(text.size()), nullptr, 0);
    if (len <= 0) return {};
    std::wstring out(size_t(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), int(text.size()), out.data(), len);
    return out;
}

/* Query the "latest" EXE URL and follow the redirect by hand so the resolved
 * version can be used to build the arch-matched MSI URL. WinHTTP does not
 * follow redirects automatically. */
std::wstring resolveLatestUrl(std::wstring& error) {
    std::wstring url = std::wstring(kPkgsBase) + kLatestExe;
    for (int hop = 0; hop < 5; ++hop) {
        URL_COMPONENTS comp{};
        comp.dwStructLength = sizeof(comp);
        wchar_t host[128]{}, path[512]{};
        comp.lpszHostName = host;
        comp.dwHostNameLength = 128;
        comp.lpszUrlPath = path;
        comp.dwUrlPathLength = 512;
        if (!WinHttpCrackUrl(url.c_str(), 0, 0, &comp)) {
            error = L"Cannot parse " + url;
            return {};
        }
        HINTERNET session = WinHttpOpen(L"TailRemote/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                        WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!session) {
            error = L"Cannot open WinHTTP";
            return {};
        }
        WinHttpSetTimeouts(session, 10000, 10000, 10000, 15000);
        HINTERNET conn = WinHttpConnect(session, comp.lpszHostName, comp.nPort, 0);
        HINTERNET req = conn ? WinHttpOpenRequest(conn, L"HEAD", comp.lpszUrlPath, nullptr,
                                                  WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                                  comp.nScheme == INTERNET_SCHEME_HTTPS
                                                      ? WINHTTP_FLAG_SECURE : 0)
                             : nullptr;
        std::wstring location;
        bool redirected = false;
        bool sent = req && WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                              WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                     WinHttpReceiveResponse(req, nullptr);
        if (sent) {
            DWORD status = 0, size = sizeof(status);
            if (WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                    WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX)) {
                if (status >= 300 && status < 400) {
                    wchar_t buf[512]{};
                    size = sizeof(buf);
                    if (WinHttpQueryHeaders(req, WINHTTP_QUERY_LOCATION,
                                            WINHTTP_HEADER_NAME_BY_INDEX, buf, &size,
                                            WINHTTP_NO_HEADER_INDEX)) {
                        location = buf;
                        redirected = true;
                    }
                } else if (status == 200) {
                    /* Some mirrors answer HEAD without redirecting: nothing to follow. */
                }
            }
        }
        if (req) WinHttpCloseHandle(req);
        if (conn) WinHttpCloseHandle(conn);
        WinHttpCloseHandle(session);
        if (!sent && !redirected) {
            error = L"Cannot reach pkgs.tailscale.com";
            return {};
        }
        if (!redirected) return url;
        if (location.find(L"http") == 0) {
            url = location;
            continue;
        }
        if (!location.empty() && location[0] == L'/') {
            /* Absolute path: keep scheme and host. */
            auto schemeEnd = url.find(L"://");
            auto hostStart = schemeEnd == std::wstring::npos ? 0 : schemeEnd + 3;
            auto hostEnd = url.find(L'/', hostStart);
            std::wstring origin = url.substr(0, hostEnd == std::wstring::npos ? url.size() : hostEnd);
            url = origin + location;
            continue;
        }
        url = std::wstring(kPkgsBase) + location;
    }
    error = L"Too many redirects from pkgs.tailscale.com";
    return {};
}

std::wstring queryServiceState() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return L"unknown";
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_QUERY_STATUS);
    if (!svc) {
        CloseServiceHandle(scm);
        return L"absent";
    }
    SERVICE_STATUS_PROCESS status{};
    DWORD needed = 0;
    std::wstring state = L"unknown";
    if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&status),
                             sizeof(status), &needed)) {
        switch (status.dwCurrentState) {
        case SERVICE_RUNNING: state = L"active"; break;
        case SERVICE_STOPPED: state = L"inactive"; break;
        case SERVICE_STOP_PENDING:
        case SERVICE_START_PENDING: state = L"activating"; break;
        default: state = L"failed"; break;
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return state;
}

std::wstring cliVersion() {
    std::string out, err;
    TailnetErrKind kind = TailnetErrKind::None;
    if (!tailscale(L"version", out, err, &kind) || out.empty()) return {};
    return firstTokenOf(out);
}

/*
 * Verify the file's Authenticode signature and return the signer's subject.
 * Uses WinVerifyTrust with no UI, then reads the signer certificate subject
 * from the signed file. A missing or invalid signature returns false.
 */
bool verifyCodeSigner(const std::wstring& path, std::wstring& signerOut) {
    signerOut.clear();
    WINTRUST_FILE_INFO file{};
    file.cbStruct = sizeof(file);
    file.pcwszFilePath = path.c_str();
    file.hFile = nullptr;
    file.pgKnownSubject = nullptr;
    WINTRUST_DATA data{};
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &file;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    /* Same policy as the updater: cache-only first, then allow chain retrieval. */
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policy, &data);
    if (status == CERT_E_UNTRUSTEDROOT || status == CERT_E_CHAINING) {
        data.dwProvFlags = 0;
        status = WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policy, &data);
    }
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policy, &data);
    if (status != ERROR_SUCCESS) return false;

    HCERTSTORE store = nullptr;
    HCRYPTMSG msg = nullptr;
    const BYTE* context = nullptr;
    DWORD encoding = 0, contentType = 0, formatType = 0;
    if (!CryptQueryObject(CERT_QUERY_OBJECT_FILE, path.c_str(),
                          CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED |
                              CERT_QUERY_CONTENT_FLAG_ALL,
                          CERT_QUERY_FORMAT_FLAG_BINARY, 0, &encoding, &contentType,
                          &formatType, &store, &msg, reinterpret_cast<const void**>(&context))) {
        return false;
    }
    CERT_ID id{};
    id.dwIdChoice = CERT_ID_ISSUER_SERIAL_NUMBER;
    DWORD signerLen = 0;
    bool matched = false;
    if (CryptMsgGetParam(msg, CMSG_SIGNER_CERT_INFO_PARAM, 0, nullptr, &signerLen) && signerLen > 0) {
        std::vector<BYTE> buf(signerLen);
        if (CryptMsgGetParam(msg, CMSG_SIGNER_CERT_INFO_PARAM, 0, buf.data(), &signerLen)) {
            auto* ci = reinterpret_cast<PCERT_INFO>(buf.data());
            id.IssuerSerialNumber.Issuer = ci->Issuer;
            id.IssuerSerialNumber.SerialNumber = ci->SerialNumber;
            const CERT_CONTEXT* cert = CertFindCertificateInStore(
                store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0,
                CERT_FIND_CERT_ID, &id, nullptr);
            if (cert) {
                wchar_t name[256]{};
                if (CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE,
                                       0, nullptr, name, 256) > 1) {
                    signerOut = name;
                    matched = true;
                }
                CertFreeCertificateContext(cert);
            }
        }
    }
    if (msg) CryptMsgClose(msg);
    if (store) CertCloseStore(store, 0);
    return matched;
}

} // namespace

bool tsIsSupportedWindows() {
    /* Windows 10 / Windows Server 2016 and later. */
    return IsWindows10OrGreater() ? true : false;
}

std::wstring tsSelectMsiArch() {
    SYSTEM_INFO info{};
    GetNativeSystemInfo(&info);
    switch (info.wProcessorArchitecture) {
    case PROCESSOR_ARCHITECTURE_AMD64:
        return L"amd64";
    case PROCESSOR_ARCHITECTURE_ARM64:
        /* Tailscale publishes a native arm64 MSI; x64 emulation is the fallback. */
        return L"arm64";
    case PROCESSOR_ARCHITECTURE_INTEL:
        return L"x86";
    default:
        return {};
    }
}

std::wstring tsVersionFromUrl(const std::wstring& url) {
    auto at = url.find(kMsiNamePrefix);
    if (at == std::wstring::npos) return {};
    at += (sizeof(kMsiNamePrefix) / sizeof(kMsiNamePrefix[0]) - 1);
    auto end = url.find(L".msi", at);
    if (end == std::wstring::npos) end = url.find(L".exe", at);
    if (end == std::wstring::npos || end <= at) return {};
    std::wstring token = url.substr(at, end - at);
    if (token.empty() || !(token[0] >= L'0' && token[0] <= L'9')) return {};
    if (token.find(L'.') == std::wstring::npos) return {};
    for (wchar_t c : token) {
        bool ok = (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'z') ||
                  (c >= L'A' && c <= L'Z') || c == L'.' || c == L'-' || c == L'+';
        if (!ok) return {};
    }
    return token;
}

std::wstring tsMsiUrl(const std::wstring& arch, const std::wstring& version) {
    if (arch.empty() || version.empty()) return {};
    return std::wstring(kPkgsBase) + kMsiNamePrefix + version + L"-" + arch + L".msi";
}

bool tsMsiExitSucceeded(unsigned long code) {
    return code == 0 || code == 3010 /* ERROR_SUCCESS_REBOOT_REQUIRED */ ||
           code == 1641 /* ERROR_SUCCESS_REBOOT_INITIATED */;
}

std::wstring tsMsiExitMessage(unsigned long code) {
    switch (code) {
    case 0: return L"Installed";
    case 3010: return L"Installed (a restart is required)";
    case 1641: return L"Installed (a restart was initiated)";
    case 1602: return L"Installation was cancelled";
    case 1603: return L"Installation failed";
    case 1618: return L"Another installation is already in progress";
    case 1638: return L"Another version of this product is already installed";
    case 1633: return L"This package is not supported on this platform";
    default: return L"Installer exited with code " + std::to_wstring(code);
    }
}

bool tsSignerMatchesPublisher(const std::wstring& signer) {
    if (signer.empty()) return false;
    return containsCI(signer, kExpectedPublisher);
}

TsAction tsNextAction(TsInstallState install, TsAuthState auth) {
    switch (install) {
    case TsInstallState::Unsupported:
    case TsInstallState::VerifyFailed:
        return TsAction::None;
    case TsInstallState::NotInstalled:
        return TsAction::Install;
    case TsInstallState::Installed:
    case TsInstallState::InstallFailed:
        break;
    }
    (void)auth;
    return TsAction::Connect;
}

TsStatus tsProbe() {
    TsStatus st;
    st.arch = tsSelectMsiArch();
    if (!tsIsSupportedWindows()) {
        st.install = TsInstallState::Unsupported;
        st.error = L"Tailscale requires Windows 10 or Windows Server 2016 or later.";
        st.action = tsNextAction(st.install, st.auth);
        return st;
    }
    if (st.arch.empty()) {
        st.install = TsInstallState::Unsupported;
        st.error = L"Unsupported processor architecture.";
        st.action = tsNextAction(st.install, st.auth);
        return st;
    }

    const std::wstring serviceState = queryServiceState();
    st.service = serviceState == L"active" || serviceState == L"activating" ? TsServiceState::Active
               : serviceState == L"inactive"                            ? TsServiceState::Inactive
               : serviceState == L"failed"                              ? TsServiceState::Failed
                                                                        : TsServiceState::Unknown;
    st.version = cliVersion();

    st.install = (st.service != TsServiceState::Unknown || !st.version.empty())
                     ? TsInstallState::Installed
                     : TsInstallState::NotInstalled;

    TailnetResult net = readTailnet();
    if (net.ok()) {
        st.auth = TsAuthState::Running;
    } else if (net.error == "Connect to Tailscale" || net.error == "Tailscale is reconnecting...") {
        st.auth = TsAuthState::Needed;
    } else {
        st.auth = TsAuthState::Unknown;
    }

    st.action = tsNextAction(st.install, st.auth);
    if (st.install == TsInstallState::NotInstalled) {
        st.error = L"Install Tailscale for Windows";
    } else if (st.install == TsInstallState::Installed && st.auth == TsAuthState::Needed) {
        st.error = L"Connect to Tailscale";
    }
    return st;
}

TsStatus tsInstall() {
    TsStatus st = tsProbe();
    if (st.install == TsInstallState::Unsupported) {
        return st; /* error already set */
    }
    if (st.install == TsInstallState::Installed) {
        /* Never reinstall or downgrade an existing installation. */
        st.action = tsNextAction(st.install, st.auth);
        return st;
    }

    std::wstring error;
    std::wstring latest = resolveLatestUrl(error);
    if (latest.empty()) {
        st.install = TsInstallState::InstallFailed;
        st.error = error.empty() ? L"Cannot reach pkgs.tailscale.com" : error;
        return st;
    }
    std::wstring version = tsVersionFromUrl(latest);
    if (version.empty()) {
        st.install = TsInstallState::InstallFailed;
        st.error = L"Cannot determine the current Tailscale version";
        return st;
    }
    std::wstring msiUrl = tsMsiUrl(st.arch, version);
    if (msiUrl.empty()) {
        st.install = TsInstallState::InstallFailed;
        st.error = L"No MSI package for this architecture";
        return st;
    }

    wchar_t tempDir[MAX_PATH]{};
    if (!GetTempPathW(MAX_PATH, tempDir)) {
        st.install = TsInstallState::InstallFailed;
        st.error = L"Cannot locate the temporary directory";
        return st;
    }
    std::wstring msiPath = std::wstring(tempDir) + kMsiNamePrefix + version + L"-" + st.arch + L".msi";
    DeleteFileW(msiPath.c_str());
    std::string dlError;
    if (!tv::http::downloadFile(msiUrl, msiPath, dlError)) {
        st.install = TsInstallState::InstallFailed;
        st.error = L"Download failed: " + narrowToWide(dlError);
        DeleteFileW(msiPath.c_str());
        return st;
    }

    /* Checksum: Tailscale publishes the SHA-256 at <package URL>.sha256. */
    std::string expectedBody, dlError;
    if (!tv::http::getString(msiUrl + kShaSuffix, expectedBody, dlError,
                             L"TailRemote/1.0", L"Accept: text/plain\r\n", 4096)) {
        st.install = TsInstallState::InstallFailed;
        st.error = L"Cannot fetch the package checksum";
        DeleteFileW(msiPath.c_str());
        return st;
    }
    std::string expected;
    for (char c : expectedBody) {
        if (expected.size() >= 64) break;
        if (std::isxdigit(static_cast<unsigned char>(c))) expected.push_back(c);
    }
    std::string actual = tv::updater::computeFileSha256(msiPath);
    if (expected.size() != 64 || actual.size() != 64 ||
        toLower(narrowToWide(actual)) != toLower(narrowToWide(expected))) {
        st.install = TsInstallState::VerifyFailed;
        st.error = L"Downloaded package failed its SHA-256 check";
        DeleteFileW(msiPath.c_str());
        return st;
    }

    /* Authenticode publisher check before running anything. */
    std::wstring signer;
    if (!verifyCodeSigner(msiPath, signer) || !tsSignerMatchesPublisher(signer)) {
        st.install = TsInstallState::VerifyFailed;
        st.error = L"Downloaded package is not signed by Tailscale Inc.";
        DeleteFileW(msiPath.c_str());
        return st;
    }

    /* Elevated, quiet install: msiexec /i <msi> /quiet TS_NOLAUNCH=1. */
    std::wstring params = L"/i \"" + msiPath + L"\" /quiet TS_NOLAUNCH=1";
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    sei.lpVerb = L"runas"; /* UAC prompt; never bypassed */
    sei.lpFile = L"msiexec.exe";
    sei.lpParameters = params.c_str();
    sei.nShow = SW_HIDE;
    if (!ShellExecuteExW(&sei) || !sei.hProcess) {
        st.install = TsInstallState::InstallFailed;
        st.error = L"The installation was not authorized";
        DeleteFileW(msiPath.c_str());
        return st;
    }
    WaitForSingleObject(sei.hProcess, kInstallWaitMs);
    DWORD code = 1;
    GetExitCodeProcess(sei.hProcess, &code);
    CloseHandle(sei.hProcess);
    DeleteFileW(msiPath.c_str());

    if (!tsMsiExitSucceeded(code)) {
        st.install = TsInstallState::InstallFailed;
        st.error = tsMsiExitMessage(code);
        return st;
    }

    /* Verify: service installed and CLI working. */
    st = tsProbe();
    if (st.install != TsInstallState::Installed) {
        st.install = TsInstallState::VerifyFailed;
        st.error = L"The package installed but Tailscale was not found afterwards";
        return st;
    }
    if (st.version.empty()) {
        st.install = TsInstallState::VerifyFailed;
        st.error = L"The tailscale CLI did not work after install";
        return st;
    }
    if (st.service != TsServiceState::Active) {
        st.error = L"Tailscale is installed; start the Tailscale service to continue";
    } else if (st.auth != TsAuthState::Running) {
        st.auth = TsAuthState::Needed;
        st.error = L"Connect to Tailscale";
    } else {
        st.error.clear();
    }
    st.install = TsInstallState::Installed;
    st.action = tsNextAction(st.install, st.auth);
    return st;
}

} // namespace tv