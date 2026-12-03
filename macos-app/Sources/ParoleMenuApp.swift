import AppKit
import Darwin
import Foundation
import SwiftUI

// MARK: - Models matching `parole-core` JSON schemas

struct WiretapEventModel: Codable, Identifiable {
    let id = UUID()
    let timestamp: String
    let verdict: String
    let method: String
    let host: String
    let path: String
    let status_code: UInt16
    let latency_ms: UInt64
    let secrets_used: [String]
    let sigv4_signed: Bool
    let response_scrubbed: Bool
    let reason: String
    let lease_id: String?

    enum CodingKeys: String, CodingKey {
        case timestamp, verdict, method, host, path, status_code, latency_ms
        case secrets_used, sigv4_signed, response_scrubbed, reason, lease_id
    }

    var isBlocked: Bool {
        verdict == "blocked_exfil" || verdict == "blocked_policy" || verdict == "denied_touch_id"
    }

    var isTouchId: Bool {
        verdict == "approved_touch_id" || verdict == "denied_touch_id" || verdict == "allowed_lease"
    }
}

struct CapabilityLeaseModel: Codable, Identifiable {
    let id: String
    let scope_key: String
    let summary: String
    let created_at: String
    let expires_at: String
    let revoked: Bool

    var secondsRemaining: Int {
        let fmt = ISO8601DateFormatter()
        fmt.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let exp = fmt.date(from: expires_at) ?? ISO8601DateFormatter().date(from: expires_at) ?? Date()
        return max(0, Int(exp.timeIntervalSinceNow.rounded()))
    }
}

struct VaultSecretSummary: Codable, Identifiable {
    var id: String { name }
    let name: String
    let provider: String
    let phantom_token: String
    let allowed_hosts: [String]
}

struct SavedProLicense: Codable {
    let token: String
    let claims: LicenseClaimsModel
}

struct LicenseClaimsModel: Codable {
    let license_id: String
    let email: String
    let tier: String
    let issued_at: String
}

// MARK: - POSIX Unix Domain Socket Client for `~/.parole/run/control.sock`

enum UnixSocketRPC {
    static var paroleHome: String {
        if let env = ProcessInfo.processInfo.environment["PAROLE_HOME"], !env.isEmpty {
            return env
        }
        return (NSHomeDirectory() as NSString).appendingPathComponent(".parole")
    }

    static var controlSockPath: String {
        (paroleHome as NSString).appendingPathComponent("run/control.sock")
    }

    static func connectSocket() -> Int32? {
        let path = controlSockPath
        guard path.utf8.count < 104 else { return nil }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            let raw = UnsafeMutableRawPointer(ptr).assumingMemoryBound(to: CChar.self)
            _ = path.withCString { src in
                strncpy(raw, src, 103)
            }
        }

        let len = socklen_t(MemoryLayout<sockaddr_un>.size)
        let res = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, len)
            }
        }
        if res != 0 {
            Darwin.close(fd)
            return nil
        }
        return fd
    }

    static func sendOneShot(_ jsonLine: String) -> [String: Any]? {
        guard let fd = connectSocket() else { return nil }
        defer { Darwin.close(fd) }

        let payload = jsonLine + "\n"
        let written = payload.withCString { ptr in
            Darwin.write(fd, ptr, strlen(ptr))
        }
        guard written > 0 else { return nil }

        var buffer = [UInt8](repeating: 0, count: 65536)
        var data = Data()
        while true {
            let n = Darwin.read(fd, &buffer, buffer.count)
            if n <= 0 { break }
            data.append(buffer, count: n)
            if data.contains(0x0A) { break }
        }
        guard let firstLine = String(data: data, encoding: .utf8)?.components(separatedBy: "\n").first,
              let lineData = firstLine.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: lineData) as? [String: Any]
        else {
            return nil
        }
        return obj
    }
}

// MARK: - ViewModel

@MainActor
final class ParoleMonitorViewModel: ObservableObject {
    @Published var isRunning = false
    @Published var daemonPid: Int = 0
    @Published var proxyAddr: String = "127.0.0.1:47110"
    @Published var cryptoSuite: String = "CNSA-2.0-HYBRID-ML-KEM-1024"
    @Published var events: [WiretapEventModel] = []
    @Published var activeLeases: [CapabilityLeaseModel] = []
    @Published var secrets: [VaultSecretSummary] = []
    @Published var blockedCount: Int = 0
    @Published var auditStatusText: String = "Not checked yet"
    @Published var auditVerifiedOk: Bool = true
    @Published var savedLicense: SavedProLicense? = nil
    @Published var licenseInput: String = ""
    @Published var statusBanner: String? = nil

    private var pollTimer: Timer?
    private var streamTask: Task<Void, Never>?

    init() {
        loadLicenseFromDisk()
        refreshAll()
        startPolling()
        startEventStream()
    }

    var bundledParoleBin: String {
        let bundleMacOS = (Bundle.main.bundlePath as NSString).appendingPathComponent("Contents/MacOS/parole")
        if FileManager.default.isExecutableFile(atPath: bundleMacOS) {
            return bundleMacOS
        }
        let cargoBin = (NSHomeDirectory() as NSString).appendingPathComponent(".cargo/bin/parole")
        if FileManager.default.isExecutableFile(atPath: cargoBin) {
            return cargoBin
        }
        return "/usr/local/bin/parole"
    }

    func startPolling() {
        weak var weakSelf = self
        pollTimer = Timer.scheduledTimer(withTimeInterval: 1.5, repeats: true) { _ in
            Task { @MainActor in
                weakSelf?.pollStatusAndLeases()
            }
        }
    }

    func refreshAll() {
        pollStatusAndLeases()
        reloadVaultList()
    }

    func pollStatusAndLeases() {
        Task.detached { [weak self] in
            let pong = UnixSocketRPC.sendOneShot("{\"cmd\":\"ping\"}")
            let leasesResp = UnixSocketRPC.sendOneShot("{\"cmd\":\"list_leases\"}")

            let finalLeases: [CapabilityLeaseModel] = {
                if let leasesArr = leasesResp?["leases"],
                   let raw = try? JSONSerialization.data(withJSONObject: leasesArr),
                   let parsed = try? JSONDecoder().decode([CapabilityLeaseModel].self, from: raw)
                {
                    return parsed
                }
                return []
            }()

            let running = (pong?["type"] as? String) == "pong"
            let pid = pong?["pid"] as? Int ?? 0
            let addr = pong?["proxy_addr"] as? String ?? "127.0.0.1:47110"
            let suite = pong?["crypto_suite"] as? String ?? "CNSA-2.0"

            await MainActor.run { [weak self] in
                guard let self = self else { return }
                self.isRunning = running
                if running {
                    self.daemonPid = pid
                    self.proxyAddr = addr
                    self.cryptoSuite = suite
                }
                self.activeLeases = finalLeases
            }
        }
    }

    func reloadVaultList() {
        let bin = bundledParoleBin
        Task.detached {
            let out = Self.runCLI(bin, args: ["list", "--json"])
            if let data = out.stdout.data(using: .utf8),
               let parsed = try? JSONDecoder().decode([VaultSecretSummary].self, from: data)
            {
                await MainActor.run {
                    self.secrets = parsed
                }
            }
        }
    }

    func verifyAuditChain() {
        let bin = bundledParoleBin
        Task.detached {
            let res = Self.runCLI(bin, args: ["audit", "verify"])
            await MainActor.run {
                self.auditVerifiedOk = (res.exitCode == 0)
                let clean = res.stdout
                    .replacingOccurrences(of: "\u{001B}\\[[0-9;]*m", with: "", options: .regularExpression)
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                self.auditStatusText = clean.isEmpty ? res.stderr : clean
            }
        }
    }

    func startDaemon() {
        let bin = bundledParoleBin
        Task.detached {
            _ = Self.runCLI(bin, args: ["status"]) // status or watch/run; spawn daemon directly:
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: bin)
            proc.arguments = ["daemon"]
            proc.standardOutput = FileHandle.nullDevice
            proc.standardError = FileHandle.nullDevice
            try? proc.run()
            try? await Task.sleep(nanoseconds: 350_000_000)
            await MainActor.run {
                self.pollStatusAndLeases()
                self.restartStream()
            }
        }
    }

    func stopDaemon() {
        Task.detached {
            _ = UnixSocketRPC.sendOneShot("{\"cmd\":\"shutdown\"}")
            try? await Task.sleep(nanoseconds: 200_000_000)
            await MainActor.run {
                self.isRunning = false
                self.activeLeases = []
            }
        }
    }

    func revokeAllLeases() {
        Task.detached {
            _ = UnixSocketRPC.sendOneShot("{\"cmd\":\"revoke_all_leases\"}")
            await MainActor.run {
                self.pollStatusAndLeases()
                self.statusBanner = "Revoked all active capability leases."
            }
        }
    }

    func revokeLease(_ id: String) {
        Task.detached {
            _ = UnixSocketRPC.sendOneShot("{\"cmd\":\"revoke_lease\",\"id\":\"\(id)\"}")
            await MainActor.run {
                self.pollStatusAndLeases()
            }
        }
    }

    func importDotenvViaPanel() {
        let panel = NSOpenPanel()
        panel.title = "Select .env file to vault with Parole (CNSA 2.0)"
        panel.showsHiddenFiles = true
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let url = panel.url {
            let bin = bundledParoleBin
            Task.detached {
                let res = Self.runCLI(bin, args: ["init", "--env", url.path])
                await MainActor.run {
                    self.reloadVaultList()
                    self.statusBanner = res.exitCode == 0
                        ? "Migrated \(url.lastPathComponent) into CNSA 2.0 vault."
                        : "Import failed: \(res.stderr)"
                }
            }
        }
    }

    func loadLicenseFromDisk() {
        let path = (UnixSocketRPC.paroleHome as NSString).appendingPathComponent("pro_license.json")
        if let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
           let parsed = try? JSONDecoder().decode(SavedProLicense.self, from: data)
        {
            savedLicense = parsed
        }
    }

    func activateLicense(vendorPublicKey: String) {
        let bin = bundledParoleBin
        let tok = licenseInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !tok.isEmpty else { return }
        Task.detached {
            let res = Self.runCLI(bin, args: ["license", "activate", "--public-key", vendorPublicKey, tok])
            await MainActor.run {
                if res.exitCode == 0 {
                    self.loadLicenseFromDisk()
                    self.licenseInput = ""
                    self.statusBanner = "Parole Pro lifetime license activated (ML-DSA-87 verified)."
                } else {
                    self.statusBanner = "Invalid license: \(res.stderr.trimmingCharacters(in: .whitespacesAndNewlines))"
                }
            }
        }
    }

    func restartStream() {
        streamTask?.cancel()
        startEventStream()
    }

    func startEventStream() {
        streamTask = Task.detached { [weak self] in
            while !Task.isCancelled {
                guard let fd = UnixSocketRPC.connectSocket() else {
                    try? await Task.sleep(nanoseconds: 1_500_000_000)
                    continue
                }
                let sub = "{\"cmd\":\"subscribe_events\"}\n"
                _ = sub.withCString { ptr in Darwin.write(fd, ptr, strlen(ptr)) }

                var readBuf = [UInt8](repeating: 0, count: 8192)
                var pending = Data()

                while !Task.isCancelled {
                    let n = Darwin.read(fd, &readBuf, readBuf.count)
                    if n <= 0 { break }
                    pending.append(readBuf, count: n)

                    while let nlIndex = pending.firstIndex(of: 0x0A) {
                        let lineData = pending.subdata(in: 0..<nlIndex)
                        pending.removeSubrange(0...nlIndex)
                        if let wrapper = try? JSONSerialization.jsonObject(with: lineData) as? [String: Any],
                           (wrapper["type"] as? String) == "event",
                           let evDict = wrapper["event"],
                           let evData = try? JSONSerialization.data(withJSONObject: evDict),
                           let ev = try? JSONDecoder().decode(WiretapEventModel.self, from: evData)
                        {
                            await MainActor.run { [weak self] in
                                guard let strong = self else { return }
                                strong.events.insert(ev, at: 0)
                                if strong.events.count > 250 {
                                    strong.events.removeLast()
                                }
                                if ev.isBlocked {
                                    strong.blockedCount += 1
                                }
                            }
                        }
                    }
                }
                Darwin.close(fd)
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
        }
    }

    nonisolated private static func runCLI(_ bin: String, args: [String]) -> (exitCode: Int32, stdout: String, stderr: String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: bin)
        p.arguments = args
        let outPipe = Pipe()
        let errPipe = Pipe()
        p.standardOutput = outPipe
        p.standardError = errPipe
        do {
            try p.run()
            p.waitUntilExit()
            let outStr = String(data: outPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            let errStr = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            return (p.terminationStatus, outStr, errStr)
        } catch {
            return (-1, "", error.localizedDescription)
        }
    }
}

// MARK: - SwiftUI Menu Bar Interface

enum AppTab: String, CaseIterable {
    case wiretap = "Wiretap"
    case leases = "Leases"
    case vault = "Vault"
    case pro = "Pro"
}

@main
struct ParoleMenuApp: App {
    @StateObject private var vm = ParoleMonitorViewModel()
    @State private var selectedTab: AppTab = .wiretap
    @State private var filterBlockedOnly = false

    // Default vendor ML-DSA-87 public key (overrideable via PAROLE_VENDOR_PUBLIC_KEY env)
    private var vendorPubKey: String {
        ProcessInfo.processInfo.environment["PAROLE_VENDOR_PUBLIC_KEY"] ?? ""
    }

    var body: some Scene {
        MenuBarExtra {
            VStack(spacing: 0) {
                headerBar
                Divider()
                tabPicker
                Divider()

                Group {
                    switch selectedTab {
                    case .wiretap:
                        wiretapView
                    case .leases:
                        leasesView
                    case .vault:
                        vaultView
                    case .pro:
                        proLicenseView
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)

                if let banner = vm.statusBanner {
                    Divider()
                    HStack {
                        Image(systemName: "info.circle.fill")
                            .foregroundColor(.cyan)
                        Text(banner)
                            .font(.caption)
                            .lineLimit(2)
                        Spacer()
                        Button("Dismiss") { vm.statusBanner = nil }
                            .buttonStyle(.borderless)
                            .font(.caption2)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(Color.black.opacity(0.2))
                }

                Divider()
                footerBar
            }
            .frame(width: 450, height: 560)
        } label: {
            HStack(spacing: 4) {
                Image(systemName: vm.isRunning
                    ? (vm.blockedCount > 0 ? "exclamationmark.shield.fill" : "lock.shield.fill")
                    : "shield.slash")
                if vm.blockedCount > 0 {
                    Text("\(vm.blockedCount)")
                }
            }
        }
        .menuBarExtraStyle(.window)
    }

    private var headerBar: some View {
        HStack(spacing: 10) {
            Circle()
                .fill(vm.isRunning ? Color.green : Color.red)
                .frame(width: 9, height: 9)
            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 6) {
                    Text("parole")
                        .font(.system(size: 15, weight: .bold, design: .monospaced))
                    Text("CNSA 2.0 PQ")
                        .font(.system(size: 9, weight: .semibold, design: .monospaced))
                        .padding(.horizontal, 5)
                        .padding(.vertical, 2)
                        .background(Color.cyan.opacity(0.18))
                        .foregroundColor(.cyan)
                        .cornerRadius(4)
                }
                Text(vm.isRunning
                    ? "Armed on \(vm.proxyAddr) (PID \(vm.daemonPid))"
                    : "Broker stopped — raw sockets unguarded")
                    .font(.caption2)
                    .foregroundColor(.secondary)
            }
            Spacer()
            if vm.isRunning {
                Button("Stop") { vm.stopDaemon() }
                    .controlSize(.small)
            } else {
                Button("Start Broker") { vm.startDaemon() }
                    .buttonStyle(.borderedProminent)
                    .tint(.green)
                    .controlSize(.small)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    private var tabPicker: some View {
        Picker("", selection: $selectedTab) {
            Text("Wiretap (\(vm.events.count))").tag(AppTab.wiretap)
            Text("Leases (\(vm.activeLeases.count))").tag(AppTab.leases)
            Text("Vault (\(vm.secrets.count))").tag(AppTab.vault)
            Text(vm.savedLicense != nil ? "Pro ✓" : "Pro").tag(AppTab.pro)
        }
        .pickerStyle(.segmented)
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }

    private var wiretapView: some View {
        VStack(spacing: 0) {
            HStack {
                Toggle("Blocked / Exfil only", isOn: $filterBlockedOnly)
                    .toggleStyle(.checkbox)
                    .font(.caption)
                Spacer()
                if !vm.events.isEmpty {
                    Button("Clear") {
                        vm.events.removeAll()
                        vm.blockedCount = 0
                    }
                    .buttonStyle(.borderless)
                    .font(.caption)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)

            let filtered = filterBlockedOnly ? vm.events.filter { $0.isBlocked } : vm.events
            if filtered.isEmpty {
                VStack(spacing: 8) {
                    Spacer()
                    Image(systemName: "waveform.path.ecg.rectangle")
                        .font(.system(size: 28))
                        .foregroundColor(.secondary)
                    Text("Listening for agent API & MCP calls...")
                        .font(.callout)
                        .foregroundColor(.secondary)
                    Text("Run `parole claude` in your terminal")
                        .font(.system(.caption, design: .monospaced))
                        .foregroundColor(.secondary)
                    Spacer()
                }
            } else {
                List(filtered) { ev in
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 6) {
                            verdictBadge(ev.verdict)
                            Text(ev.method)
                                .font(.system(size: 11, weight: .bold, design: .monospaced))
                            Text("\(ev.host)\(ev.path)")
                                .font(.system(size: 11, design: .monospaced))
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Spacer()
                            Text("\(ev.status_code) · \(ev.latency_ms)ms")
                                .font(.caption2)
                                .foregroundColor(.secondary)
                        }
                        HStack(spacing: 6) {
                            if ev.sigv4_signed {
                                tagPill("AWS SigV4", color: .orange)
                            }
                            if ev.response_scrubbed {
                                tagPill("Scrubbed", color: .purple)
                            }
                            ForEach(ev.secrets_used, id: \.self) { k in
                                tagPill(k, color: .blue)
                            }
                            Text(ev.reason)
                                .font(.caption2)
                                .foregroundColor(.secondary)
                                .lineLimit(1)
                        }
                    }
                    .padding(.vertical, 3)
                }
                .listStyle(.plain)
            }
        }
    }

    private var leasesView: some View {
        VStack(spacing: 10) {
            HStack {
                Text("Active 60s TouchID Capability Leases")
                    .font(.caption)
                    .foregroundColor(.secondary)
                Spacer()
                Button(role: .destructive) {
                    vm.revokeAllLeases()
                } label: {
                    Label("PANIC: Revoke All", systemImage: "bolt.slash.fill")
                }
                .buttonStyle(.borderedProminent)
                .tint(.red)
                .controlSize(.small)
                .disabled(vm.activeLeases.isEmpty)
            }
            .padding(.horizontal, 12)
            .padding(.top, 10)

            if vm.activeLeases.isEmpty {
                Spacer()
                Image(systemName: "touchid")
                    .font(.system(size: 30))
                    .foregroundColor(.secondary)
                Text("Zero active TouchID leases")
                    .font(.callout)
                    .foregroundColor(.secondary)
                Text("High-risk actions (DELETE, refunds, merges) pause for TouchID.")
                    .font(.caption2)
                    .foregroundColor(.secondary)
                Spacer()
            } else {
                List(vm.activeLeases) { lease in
                    HStack {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(lease.summary)
                                .font(.system(size: 12, weight: .semibold))
                            Text("#\(lease.id) · \(lease.scope_key)")
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundColor(.secondary)
                        }
                        Spacer()
                        Text("\(lease.secondsRemaining)s")
                            .font(.system(size: 12, weight: .bold, design: .monospaced))
                            .foregroundColor(.orange)
                        Button("Revoke") {
                            vm.revokeLease(lease.id)
                        }
                        .controlSize(.mini)
                    }
                }
                .listStyle(.plain)
            }
        }
    }

    private var vaultView: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("ML-KEM-1024 + AES-256-GCM Vault")
                        .font(.caption.bold())
                    Text("Audit chain signed with NIST FIPS 204 ML-DSA-87 + SHA-384")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                }
                Spacer()
                Button("Import .env…") {
                    vm.importDotenvViaPanel()
                }
                .controlSize(.small)
                Button("Verify Audit") {
                    vm.verifyAuditChain()
                }
                .controlSize(.small)
            }
            .padding(.horizontal, 12)
            .padding(.top, 10)

            if vm.auditStatusText != "Not checked yet" {
                Text(vm.auditStatusText)
                    .font(.system(size: 10, design: .monospaced))
                    .foregroundColor(vm.auditVerifiedOk ? .green : .red)
                    .padding(.horizontal, 12)
                    .lineLimit(3)
            }

            if vm.secrets.isEmpty {
                Spacer()
                HStack {
                    Spacer()
                    VStack(spacing: 6) {
                        Image(systemName: "key.radiowaves.forward.fill")
                            .font(.title2)
                            .foregroundColor(.secondary)
                        Text("No secrets vaulted yet")
                            .font(.callout)
                            .foregroundColor(.secondary)
                        Button("Select a project .env to protect…") {
                            vm.importDotenvViaPanel()
                        }
                        .buttonStyle(.borderedProminent)
                        .controlSize(.small)
                    }
                    Spacer()
                }
                Spacer()
            } else {
                List(vm.secrets) { sec in
                    VStack(alignment: .leading, spacing: 3) {
                        HStack {
                            Text(sec.name)
                                .font(.system(size: 12, weight: .bold, design: .monospaced))
                            tagPill(sec.provider, color: .cyan)
                            Spacer()
                            Button("Copy Phantom") {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString("\(sec.name)=\(sec.phantom_token)", forType: .string)
                                vm.statusBanner = "Copied phantom assignment for \(sec.name)"
                            }
                            .controlSize(.mini)
                        }
                        Text(sec.phantom_token)
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundColor(.secondary)
                        Text("Pinned: \(sec.allowed_hosts.joined(separator: ", "))")
                            .font(.caption2)
                            .foregroundColor(.secondary)
                    }
                    .padding(.vertical, 2)
                }
                .listStyle(.plain)
            }
        }
    }

    private var proLicenseView: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let lic = vm.savedLicense {
                VStack(alignment: .leading, spacing: 6) {
                    Label("Parole Pro Activated (Lifetime)", systemImage: "checkmark.seal.fill")
                        .font(.headline)
                        .foregroundColor(.green)
                    Text("Licensed to: \(lic.claims.email)")
                        .font(.caption)
                    Text("License ID: \(lic.claims.license_id) · Verified offline via ML-DSA-87")
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundColor(.secondary)
                }
                .padding()
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.green.opacity(0.1))
                .cornerRadius(8)
            } else {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Parole.app for macOS — $49 One-Time")
                        .font(.headline)
                    Text("No subscriptions. Zero cloud telemetry. Offline post-quantum ML-DSA-87 license key.")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    Button("Buy Lifetime License ($49) →") {
                        if let url = URL(string: "https://parole.sh/#buy") {
                            NSWorkspace.shared.open(url)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }

                Divider()

                Text("Already purchased? Paste your `PAROLE1....` license key:")
                    .font(.caption)
                TextEditor(text: $vm.licenseInput)
                    .font(.system(size: 10, design: .monospaced))
                    .frame(height: 90)
                    .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.gray.opacity(0.3)))

                Button("Verify & Activate Offline") {
                    vm.activateLicense(vendorPublicKey: vendorPubKey)
                }
                .controlSize(.small)
                .disabled(vm.licenseInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
            Spacer()
        }
        .padding(14)
    }

    private var footerBar: some View {
        HStack {
            Button("Refresh") { vm.refreshAll() }
                .buttonStyle(.borderless)
                .font(.caption)
            Spacer()
            Text("Zero raw secrets in agent memory")
                .font(.caption2)
                .foregroundColor(.secondary)
            Spacer()
            Button("Quit") { NSApplication.shared.terminate(nil) }
                .buttonStyle(.borderless)
                .font(.caption)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
    }

    private func verdictBadge(_ verdict: String) -> some View {
        let (label, bg, fg): (String, Color, Color) = {
            switch verdict {
            case "blocked_exfil": return ("EXFIL!", .red, .white)
            case "blocked_policy": return ("BLOCKED", .red.opacity(0.22), .red)
            case "denied_touch_id": return ("DENIED", .orange.opacity(0.25), .orange)
            case "approved_touch_id": return ("TOUCHID", .purple.opacity(0.25), .purple)
            case "allowed_lease": return ("LEASE", .cyan.opacity(0.22), .cyan)
            case "allowed": return ("ALLOW", .green.opacity(0.22), .green)
            default: return ("PASS", .gray.opacity(0.2), .secondary)
            }
        }()
        return Text(label)
            .font(.system(size: 9, weight: .bold, design: .monospaced))
            .padding(.horizontal, 5)
            .padding(.vertical, 2)
            .background(bg)
            .foregroundColor(fg)
            .cornerRadius(4)
    }

    private func tagPill(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.system(size: 9, weight: .medium, design: .monospaced))
            .padding(.horizontal, 4)
            .padding(.vertical, 1)
            .background(color.opacity(0.16))
            .foregroundColor(color)
            .cornerRadius(3)
    }
}
