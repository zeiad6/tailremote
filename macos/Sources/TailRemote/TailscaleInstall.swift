import CommonCrypto
import Foundation

/// Tailscale installation and lifecycle management for the macOS host.
///
/// The package comes from Tailscale's own distribution server
/// (pkgs.tailscale.com). Installation runs `installer` through the standard
/// administrator authorization prompt, so macOS authorization is never
/// bypassed. The system-extension and VPN consent that follow on first launch
/// are deliberately left to the user, because macOS requires an interactive
/// approval that cannot be granted programmatically.
struct TailscaleInstall {

    /// Detected state of the Tailscale package.
    enum InstallState: Equatable {
        case unsupported(String) // why this Mac cannot install
        case notInstalled
        case installed
        case installFailed(String)
        case verifyFailed(String)
    }

    /// The macOS GUI variants run inside the user login session; there is no
    /// separate system service to manage, so only sign-in state is reported.
    enum AuthState: Equatable {
        case unknown
        case needed
        case running
    }

    /// The single action the UI offers for the detected state.
    enum Action: Equatable {
        case none
        case install
        case retry
        case connect
    }

    struct Status: Equatable {
        var install: InstallState = .notInstalled
        var version = ""
        var auth: AuthState = .unknown
        var detail = ""

        var action: Action {
            switch install {
            case .unsupported, .verifyFailed:
                return .none
            case .notInstalled:
                return .install
            case .installFailed:
                return .retry
            case .installed:
                break
            }
            return auth == .running ? .none : .connect
        }
    }

    private static let packageURL = URL(string: "https://pkgs.tailscale.com/stable/Tailscale-latest-macos.pkg")!
    private static let appExecutable = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
    private static let cliCandidates = [
        appExecutable,
        "/opt/homebrew/bin/tailscale",
        "/usr/local/bin/tailscale",
    ]
    private static let checksumURL = URL(string: "https://pkgs.tailscale.com/stable/Tailscale-latest-macos.pkg.sha256")!
    static let expectedPublisher = "Developer ID Installer: Tailscale Inc."

    enum InstallError: LocalizedError {
        case unsupportedOS
        case downloadFailed(String)
        case checksumMismatch
        case signatureMismatch(String)
        case notAuthorized
        case installerFailed(String)
        case verificationFailed(String)

        var errorDescription: String? {
            switch self {
            case .unsupportedOS:
                return "Tailscale requires macOS Ventura 13 or later."
            case .downloadFailed(let reason):
                return "Could not download the Tailscale package: \(reason)"
            case .checksumMismatch:
                return "The downloaded Tailscale package failed its checksum."
            case .signatureMismatch(let reason):
                return "The downloaded package is not signed by Tailscale: \(reason)"
            case .notAuthorized:
                return "The installation was not authorized."
            case .installerFailed(let reason):
                return "The Tailscale installer failed: \(reason)"
            case .verificationFailed(let reason):
                return "Tailscale did not install correctly: \(reason)"
            }
        }
    }

    // MARK: Detection

    /// Detect install, version, and sign-in state without changing anything.
    static func probe() -> Status {
        var status = Status()
        if ProcessInfo.processInfo.operatingSystemVersion.majorVersion < 13 {
            status.install = .unsupported("macOS Ventura 13 or later is required")
            status.detail = "Tailscale requires macOS Ventura 13 or later."
            return status
        }
        let executable = cliCandidates.first { path in
            var isDir: ObjCBool = false
            return FileManager.default.fileExists(atPath: path, isDirectory: &isDir) &&
                   !isDir.boolValue && access(path, X_OK) == 0
        }
        if executable == nil {
            status.install = .notInstalled
            status.detail = "Tailscale isn't installed"
            return status
        }
        status.install = .installed
        if let path = executable, let (out, code) = try? run(path, ["version"], timeout: 10) {
            if code == 0 {
                let line = String(decoding: out, as: UTF8.self)
                    .split(whereSeparator: { $0 == "\n" || $0 == "\r" || $0 == " " || $0 == "\t" })
                    .first
                    .map(String.init) ?? ""
                if !line.isEmpty {
                    status.version = line
                }
            }
        }
        if status.version.isEmpty {
            status.install = .verifyFailed("The Tailscale CLI did not respond")
            status.detail = "The Tailscale CLI did not respond."
            return status
        }
        if let path = executable, let (out, code) = try? run(path, ["status", "--json"], timeout: 10),
           code == 0 {
            if let json = try? JSONSerialization.jsonObject(with: out) as? [String: Any],
               let backend = json["BackendState"] as? String {
                // Starting is transient: report it as unknown, not as connected.
                status.auth = backend == "Running" ? .running
                    : (backend == "NeedsLogin" || backend == "Stopped" ? .needed : .unknown)
            }
        }
        if status.auth == .needed {
            status.detail = "Tailscale needs sign-in"
        } else if status.auth == .running {
            status.detail = ""
        } else {
            status.detail = "Tailscale is connecting..."
        }
        return status
    }

    // MARK: Installation

    /// Download, verify, and install Tailscale, then verify the result.
    /// Success is returned only after the installed CLI is proven to work.
    static func install() async throws -> Status {
        if ProcessInfo.processInfo.operatingSystemVersion.majorVersion < 13 {
            throw InstallError.unsupportedOS
        }
        let temporary = FileManager.default.temporaryDirectory
            .appendingPathComponent("Tailscale-\(UUID().uuidString).pkg")
        defer { try? FileManager.default.removeItem(at: temporary) }

        var downloadError: String?
        do {
            try await download(packageURL, to: temporary)
        } catch {
            downloadError = error.localizedDescription
        }
        if let reason = downloadError {
            throw InstallError.downloadFailed(reason)
        }

        // Checksum: the package server publishes it at <url>.sha256.
        let expected = try await publishedChecksum()
        guard sha256(of: temporary) == expected else {
            throw InstallError.checksumMismatch
        }

        // Publisher identity from the package signature.
        guard let (signatureOut, code) = try? run(
            "/usr/sbin/pkgutil", ["--check-signature", temporary.path], timeout: 30),
              code == 0 else {
            throw InstallError.signatureMismatch("pkgutil could not read the signature")
        }
        let signature = String(decoding: signatureOut, as: UTF8.self)
        guard signature.contains(expectedPublisher) else {
            throw InstallError.signatureMismatch(signature)
        }

        // Elevated install through the standard administrator prompt.
        let installerCommand = "installer -pkg '\(temporary.path)' -target /"
        let osaArgs = ["-e", "do shell script \"\(installerCommand)\" with administrator privileges"]
        let (osaOut, osaCode) = try run("/usr/bin/osascript", osaArgs, timeout: 20 * 60)
        if osaCode != 0 {
            let detail = String(decoding: osaOut, as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            // A cancelled authorization dialog is not an install failure.
            if detail.contains("User canceled") || detail.contains("-128") {
                throw InstallError.notAuthorized
            }
            throw InstallError.installerFailed(detail.isEmpty ? "exit \(osaCode)" : detail)
        }

        // Verify: the app bundle exists and its CLI works.
        guard FileManager.default.fileExists(atPath: appExecutable) else {
            throw InstallError.verificationFailed("Tailscale.app was not installed")
        }
        var status = Status()
        status.install = .installed
        status.detail = "Approve the Tailscale system extension in System Settings to finish setup."
        if let (out, code) = try? run(appExecutable, ["version"], timeout: 10), code == 0 {
            status.version = String(decoding: out, as: UTF8.self)
                .split(whereSeparator: { $0 == "\n" || $0 == "\r" || $0 == " " || $0 == "\t" })
                .first.map(String.init) ?? ""
        }
        if status.version.isEmpty {
            throw InstallError.verificationFailed("the Tailscale CLI did not respond")
        }
        // A freshly installed device is never authenticated yet.
        status.auth = .needed
        status.detail = "Tailscale needs sign-in"
        return status
    }

    /// Open the documented browser sign-in flow.
    static func openLogin() {
        if let url = URL(string: "https://login.tailscale.com") {
            NSWorkspace.shared.open(url)
        }
    }

    // MARK: Subprocess

    /// Run argv[] directly (no shell) with a deadline; returns stdout and the exit code.
    private static func run(
        _ executable: String, _ arguments: [String], timeout: TimeInterval
    ) throws -> (Data, Int32) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        var environment = ProcessInfo.processInfo.environment
        // Tailscale.app uses TERM to select its CLI when invoked by a GUI app.
        environment["TERM"] = "dumb"
        process.environment = environment
        process.standardInput = FileHandle.nullDevice
        let pipe = Pipe()
        let errors = Pipe()
        process.standardOutput = pipe
        process.standardError = errors
        try process.run()
        let deadline = Date().addingTimeInterval(timeout)
        while process.isRunning && Date() < deadline {
            usleep(20_000)
        }
        if process.isRunning {
            process.terminate()
        }
        let out = pipe.fileHandleForReading.readDataToEndOfFile()
        _ = errors.fileHandleForReading.readDataToEndOfFile()
        return (out, process.terminationStatus)
    }

    /// The SHA-256 the package server publishes at <url>.sha256.
    private static func publishedChecksum() async throws -> String {
        let (data, response): (Data, URLResponse)
        do {
            (data, response) = try await URLSession.shared.data(from: checksumURL)
        } catch {
            throw InstallError.downloadFailed("checksum")
        }
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            throw InstallError.downloadFailed("checksum")
        }
        let text = String(decoding: data.prefix(128), as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .split(separator: " ").first.map(String.init) ?? ""
        guard text.count == 64, text.allSatisfy({ $0.isHexDigit }) else {
            throw InstallError.checksumMismatch
        }
        return text.lowercased()
    }

    private static func download(_ url: URL, to destination: URL) async throws {
        let (data, response) = try await URLSession.shared.data(from: url)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            throw InstallError.downloadFailed("HTTP \((response as? HTTPURLResponse)?.statusCode ?? 0)")
        }
        try data.write(to: destination)
    }

    private static func sha256(of url: URL) -> String? {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? handle.close() }
        var ctx = CC_SHA256_CTX()
        CC_SHA256_Init(&ctx)
        while autoreleasepool(invoking: {
            let chunk = (try? handle.read(upToCount: 256 * 1024)) ?? Data()
            if chunk.isEmpty { return false }
            chunk.withUnsafeBytes { ptr in
                if let base = ptr.baseAddress {
                    _ = CC_SHA256_Update(&ctx, base, CC_LONG(ptr.count))
                }
            }
            return true
        }) {}
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        CC_SHA256_Final(&digest, &ctx)
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}