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
    let upstream_kx: String?

    enum CodingKeys: String, CodingKey {
        case timestamp, verdict, method, host, path, status_code, latency_ms
        case secrets_used, sigv4_signed, response_scrubbed, reason, lease_id, upstream_kx
    }

    var isBlocked: Bool {
        verdict == "blocked_exfil"
            || verdict == "blocked_policy"
            || verdict == "denied_touch_id"
            || verdict == "pq_downgrade"
            || verdict == "tripwire"
            || verdict == "config_changed"
    }

    var isPostQuantumKx: Bool? {
        guard let kx = upstream_kx, !kx.isEmpty else { return nil }
        return kx.uppercased().contains("MLKEM")
    }

    var cleanHost: String {
        host.components(separatedBy: ":").first ?? host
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

    static func sendCommand(_ payload: [String: Any]) -> [String: Any]? {
        guard let data = try? JSONSerialization.data(withJSONObject: payload),
              let str = String(data: data, encoding: .utf8)
        else {
            return nil
        }
        return sendOneShot(str)
    }
}

// MARK: - ViewModel

@MainActor
final class ParoleMonitorViewModel: ObservableObject {
    @Published var isRunning = false
    @Published var daemonPid: Int = 0
    @Published var proxyAddr: String = "127.0.0.1:47110"
    @Published var egressMode: String = "open"
    @Published var events: [WiretapEventModel] = []
    @Published var activeLeases: [CapabilityLeaseModel] = []
    @Published var secrets: [VaultSecretSummary] = []
    @Published var blockedCount: Int = 0
    @Published var soundOnExfil: Bool = true
    @Published var auditStatusText: String = "Not checked yet"
    @Published var auditVerifiedOk: Bool = true
    @Published var savedLicense: SavedProLicense? = nil
    @Published var licenseInput: String = ""
    @Published var statusBanner: String? = nil
    @Published var trialStartedAt: Date = Date()

    /// Free trial length before the app's views need a licence. Protection itself (the CLI and broker) never stops.
    static let trialLength: TimeInterval = 48 * 3600

    var trialSecondsLeft: TimeInterval {
        max(0, trialStartedAt.addingTimeInterval(Self.trialLength).timeIntervalSinceNow)
    }

    /// True once the trial has run out and no licence is activated.
    var trialLocked: Bool { savedLicense == nil && trialSecondsLeft <= 0 }

    var trialLabel: String {
        let h = Int(ceil(trialSecondsLeft / 3600))
        return h >= 1 ? "Trial: \(h) hour\(h == 1 ? "" : "s") left" : "Trial ended"
    }

    /// First launch is recorded both in the app's defaults and in ~/.parole; the earliest wins.
    private func loadTrialStart() {
        let key = "trialStartedAt"
        let path = (UnixSocketRPC.paroleHome as NSString).appendingPathComponent(".trial_started")
        var candidates: [Date] = []
        if let d = UserDefaults.standard.object(forKey: key) as? Date { candidates.append(d) }
        if let txt = try? String(contentsOfFile: path, encoding: .utf8),
           let secs = TimeInterval(txt.trimmingCharacters(in: .whitespacesAndNewlines)) {
            candidates.append(Date(timeIntervalSince1970: secs))
        }
        let start = candidates.min() ?? Date()
        trialStartedAt = start
        UserDefaults.standard.set(start, forKey: key)
        try? FileManager.default.createDirectory(atPath: UnixSocketRPC.paroleHome, withIntermediateDirectories: true)
        try? String(Int(start.timeIntervalSince1970)).write(toFile: path, atomically: true, encoding: .utf8)
    }

    private var pollTimer: Timer?
    private var streamTask: Task<Void, Never>?

    init() {
        loadTrialStart()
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
        let brewArm = "/opt/homebrew/bin/parole"
        if FileManager.default.isExecutableFile(atPath: brewArm) {
            return brewArm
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
            let mode = pong?["egress_mode"] as? String ?? "open"

            await MainActor.run { [weak self] in
                guard let self = self else { return }
                self.isRunning = running
                if running {
                    self.daemonPid = pid
                    self.proxyAddr = addr
                    self.egressMode = mode
                }
                self.activeLeases = finalLeases
            }
        }
    }

    func setEgressMode(_ mode: String) {
        self.egressMode = mode
        Task.detached { [weak self] in
            _ = UnixSocketRPC.sendCommand(["cmd": "set_egress_mode", "mode": mode])
            await MainActor.run { [weak self] in
                self?.statusBanner = "Egress firewall set to \(mode)"
            }
        }
    }

    func allowHost(_ host: String) {
        let clean = host.trimmingCharacters(in: .whitespacesAndNewlines)
        Task.detached { [weak self] in
            _ = UnixSocketRPC.sendCommand(["cmd": "allow_host", "host": clean])
            await MainActor.run { [weak self] in
                self?.statusBanner = "Allowed outbound host: \(clean)"
            }
        }
    }

    func blockHost(_ host: String) {
        let clean = host.trimmingCharacters(in: .whitespacesAndNewlines)
        Task.detached { [weak self] in
            _ = UnixSocketRPC.sendCommand(["cmd": "block_host", "host": clean])
            await MainActor.run { [weak self] in
                self?.statusBanner = "Blocked outbound host: \(clean)"
            }
        }
    }

    func reloadVaultList() {
        let bin = bundledParoleBin
        Task.detached { [weak self] in
            let out = Self.runCLI(bin, args: ["list", "--json"])
            if let data = out.stdout.data(using: .utf8),
               let parsed = try? JSONDecoder().decode([VaultSecretSummary].self, from: data)
            {
                await MainActor.run { [weak self] in
                    self?.secrets = parsed
                }
            }
        }
    }

    func verifyAuditChain() {
        let bin = bundledParoleBin
        Task.detached { [weak self] in
            let res = Self.runCLI(bin, args: ["audit", "verify"])
            await MainActor.run { [weak self] in
                guard let self = self else { return }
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
        Task.detached { [weak self] in
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: bin)
            proc.arguments = ["daemon"]
            proc.standardOutput = FileHandle.nullDevice
            proc.standardError = FileHandle.nullDevice
            try? proc.run()
            try? await Task.sleep(nanoseconds: 350_000_000)
            await MainActor.run { [weak self] in
                self?.pollStatusAndLeases()
                self?.restartStream()
            }
        }
    }

    func stopDaemon() {
        Task.detached { [weak self] in
            _ = UnixSocketRPC.sendOneShot("{\"cmd\":\"shutdown\"}")
            try? await Task.sleep(nanoseconds: 200_000_000)
            await MainActor.run { [weak self] in
                self?.isRunning = false
                self?.activeLeases = []
            }
        }
    }

    func revokeAllLeases() {
        Task.detached { [weak self] in
            _ = UnixSocketRPC.sendOneShot("{\"cmd\":\"revoke_all_leases\"}")
            await MainActor.run { [weak self] in
                self?.pollStatusAndLeases()
                self?.statusBanner = "Revoked all active Touch ID leases."
            }
        }
    }

    func revokeLease(_ id: String) {
        Task.detached { [weak self] in
            _ = UnixSocketRPC.sendCommand(["cmd": "revoke_lease", "id": id])
            await MainActor.run { [weak self] in
                self?.pollStatusAndLeases()
            }
        }
    }

    func importDotenvViaPanel() {
        let panel = NSOpenPanel()
        panel.title = "Select .env file to vault with Parole"
        panel.showsHiddenFiles = true
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let url = panel.url {
            let bin = bundledParoleBin
            Task.detached { [weak self] in
                let res = Self.runCLI(bin, args: ["init", "--env", url.path])
                await MainActor.run { [weak self] in
                    self?.reloadVaultList()
                    self?.statusBanner = res.exitCode == 0
                        ? "Vaulted secrets from \(url.lastPathComponent)."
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
        Task.detached { [weak self] in
            let res = Self.runCLI(bin, args: ["license", "activate", "--public-key", vendorPublicKey, tok])
            await MainActor.run { [weak self] in
                guard let self = self else { return }
                if res.exitCode == 0 {
                    self.loadLicenseFromDisk()
                    self.licenseInput = ""
                    self.statusBanner = "Parole Pro lifetime license activated."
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
                                    if strong.soundOnExfil && ev.verdict == "blocked_exfil" {
                                        NSSound.beep()
                                    }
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
    case setup = "Setup"
    case pro = "Pro"
}

@main
struct ParoleMenuApp: App {
    @StateObject private var vm = ParoleMonitorViewModel()
    @State private var selectedTab: AppTab = .wiretap
    @State private var filterBlockedOnly = false
    @State private var searchQuery = ""

    private static let defaultVendorPubKey = "Jh_nAMIDyr4GthMtKP7aJZ-3ALeSVF45WaQNSxqo5iwvu9EMkN3hxWpWhc_rMf2FxOh7jUoc2DEld8xsT28s7U4DiOoOo2l9jl_69ShLpmJ9X4tapKLiW8DIPj9hGjuePa_NjZVlHo4_RVrgiT8Pz9uZBw42PnUWkqUgjFt1gOcKs8MxERYetiyL08ej7pwk7FIlwVm-xuqYhQobDG7tV6mffB6H5BzHbQ6aIMSJhYvp3Hk9ve-P68JUXHhC255zPz7rlxzthCBpdVWBYaVgmc9HHwD4ghoNG0H3sBYCR-xw0vVgVszudnJqmh2iHhDsMHGOuTjdgWSGz34QUXlWqD4g-ZEtRYu9egbIWwVCTQA1aKdbLVkk7rtFm9X58HYuoYykeYZu_FkciPsKzQzEfIdZiuHpiFuOt9Z21S6pCoq8-mgq-g6y42kQccvVpwhUXS4Z1QlwvSXeoQ9Gd7RqzLW0LJM02mMdAL1dFXiy5JebNGeKZZziSfQIG0TQZ7R8pJUMyoUyLv4vnMmYPkIWl6p13dotcDY6dhn0cwXL0YSaMokbRAj9wsFkepVJHKwHLsWd4RN4g-2f0hg5IM_WDXbwYjCVtDkItqFuPS41b9qJf4TM7YXD0bZVSmaEAWQhpcbnM-375bSRNhDJBf-Q49DtbXu8OxYCPIqP1DSQHKF8JYv2MBR-k47LON6avKxMgZRiSXyI_B0QyECmcT_hOikw28WxMB5RlajCJCkv3JKeywgz2DciFO0fYK53sh7ul-Fl5lZ8Fo-7p7F7tBKmEVJOLtXvh_J7R3bImwUW62li5ioRw_KjWrxGxEOQXvnWJvfDPeCu_hgR9deQnkXKmbgA9qqPV9eTTmOTeNXwx5BOTvGSF8NweWeD08qAwivgU0ANdR9ElCnYU9Srt1MNJL60OTxfu14zi1RL4d2O3AbM9fF-MTtk83QL-_wkKak7DYR2UpHv0B4wx2E985eQCNZE2qbh5NjiNUWspxmiTleiGq3M-0Aj0BvpvtipGclSIk0sM1UjV7RgkvUu3m1cDCuYE0DfvMIpWkE1xUQTfJwrBjqDtXO_r-zsvU669tKlnlLd1UWy9beiTzk0Ar5yGb0V6YWLYFQHEiCyBy56UlrMCb01XJ9S3jkArpWNIbC0IFTsWGh15vx1-TskmbTvP2HuReD2thjGechIz7XmNgnHknpQfkxi9FL8OvFIQO3sVsPaCc6-P5XipXOBdW8x4jMM6LEhENQHCYYiunc764SjW5H1CYeezYHcGOjvcwzNWEVLi1Man-N6oLJC0a5l3wVb-bmEArQ64q3WJUuUVxfSlMMJ0J-Wq1rhpRyf4QAYFLPZ4-Ag3hZWbHuKKwb2JgJEii5qOuvsNqtGxig_Plhf7NVPG1Rt0pv5Vrk10ZLpEJTulY-BDjqVAwEOrVIcQXOEvi9noE8R4CvXtBBe9VxsLagBCkrRtQQNtBG01Q6beQ4LwMeG6SRQJepPfHVHvwvIiUEBN7925wZUcCLqicCjiMesLyrIO1RffOwAg0Vc9zsjRyHS8naM9dMaQOWuaABsAvTmg5XlxGJl2dMGID5t34Pyy9TREyhGSlo26b2pq15SmLpsjvsEl0UqYu1fmUkC0M77-dkZuKbcqE1AUpWeMnAIP9MgDLnXoRhtE2VfpRmKim15gdkvU9miDQ4WWEa0oXq3EMLCBylBjKduJIHZCqvCpo1EW-PF7bCMzUpPoFTK7D4WbW6B-l3VV5GVYgX5G9zag8Gvgdfju0-kqwLrBRVaPnXOAiWZeZsYVoDANlobLWgg5VFGJTViXmA0obeRUcx3uUMjPvoXkAl204bWJKrMDT-VbwYb_k7VUqAqXE3I_Bl2Nmqirzluu69AxQfSPIKOXLLPYzwyEor9HZEhbkJbm120HnlAh4FoX_CRKOyTCG1nZd7GRKv7b4-qsWUb4nJs7QQnK4o1hF_CpOPGGWo9k3REvEwlkGbfaoN4iOrJOP7vtlaTqD-89fnREOfTh486lDgJRrP7-MQwaxXARg04vC_nFG6mxfTMuFAJcMhXONbII9fmAd9Q-2mLd09-zrF5Bq7SFqaYtXOPiaiq4K6-7hfgA1ofYapN9qYT928XGXCEVliXYC3_uGA89IeLoQaXYGFLZ1wR-hD9NjLYExxeMS7xs0PvXiT6LSZ1fRrNWG16XGGOZMT1Uugw6y1UarIQ5mM1qtgrmKBC4rKfdWg9g_FRqzWA7g_muspbM32Io9rIktP4JZyQ8IagSiKnODop2tMB7S5rAQ3-8peclB_QWCfHJwtWrIbvDjplRqfkn4VNgMzG-FlM8opIg5CcUmvai1_oqsduvPQNbHZOr1qiYnjt3uXB9PbU-dglR9nS110URNH517hDdD4cbBfsz0AuvwEyLuxkTfRrHAHyoh4GcGIm2vkfvkgdJUcTj3Felc16fN-3kLR1qrlF-by8Mae0ZUNnbccvFEzl1TTO9mDqkacTl0_tnSlDdUx8SgaRZ-jLqDsurEGM5Zy1TDhE5oAWW4oYYBrbBnLbhEtsJb6LNjgteTlJ6RwpCniw8XTD9PG1W8g7gLQGJ91xfau_wl_Mj8zUSMd8C_f-a_TMIBg4yETAkCe08btQKJceouiK-_QFFIuqGqN9MAm-JbM5Ro3uiXQB4qeEz0ZiVApaFJ2NO-NzfzAPir-sRPtLwqOq2bB39jTXzb0NYOaG2Io6OYUjt-AK2qwYVmH7VahikUUSPU754pQ1Dhlt8GwH_pzdRhIXxJz0u32EGcO8AIceiX-rS3LgNlURIlqvrYfDhtRYJ91zLuF3bWPcMHxDQszgcSMuGvoaikOBQCO3OkQEbcUpKxPXoZ15hotchwVb79DBB1_Kq_bCY7lYBRpE57OwBreDwfsOb_cLfBR9id5RVbyfCjGxorxmWljMh8vEdtz9cwrp1FYLiY0lsmmtJMhH_y6ybXW0z6eZH_plGmavsQkiAbP1s7inZUvGahYHr6UrkFXxmOPIUqGlF2F83kq0xrhr8wTHlXF0nwofl4C4txQOgbymSlGy5E1taRmR54pCRCYKP9EB6HjktnDBT7MTFu74XoDasBWU_v7EREMpcAziu8miHLMcJi_Zkyu6Sq_0LhDByXuohhELfmzai5sL0nUGo3syh-4vhnLrgPFaPR9odFKLkrY08S21uaAo2pIezyw-psq9WwV6FWdAvyr56LJShCvpBnOWv7YcOMQb5cqHswOw4mvlcUjRR5p9wHTXP3KLUNcsHdIK5nIxu3KDk8ITWQtX5QE4_I-y7zV6bJkVwy7uVMgpqDYZD0iNDARnEVSOTJa03li-XRP-aLVL4xWZGuM6qkkK_aiZgHbUBDOT8RezQEsAQ4wg7A_mmF702yQ6mWjj-gtMPRJTVrMA1wlKhSALmH7-qOWvUlhkV8iD5TB_ISAsToo6ek4BNfanvJNnUULRg_Z5gjhp"

    private var vendorPubKey: String {
        if let env = ProcessInfo.processInfo.environment["PAROLE_VENDOR_PUBLIC_KEY"], !env.isEmpty {
            return env
        }
        return Self.defaultVendorPubKey
    }

    static let menuBarIcon: NSImage = {
        let img = Bundle.main.image(forResource: "MenuBarIcon")
            ?? NSImage(systemSymbolName: "lock.shield.fill", accessibilityDescription: "Parole")!
        img.size = NSSize(width: 18, height: 18)
        img.isTemplate = true
        return img
    }()

    private var storefrontURL: String {
        if let env = ProcessInfo.processInfo.environment["PAROLE_STORE_URL"], !env.isEmpty {
            return env
        }
        return "https://parole.sh/#pricing"
    }

    var body: some Scene {
        MenuBarExtra {
            VStack(spacing: 0) {
                headerBar
                egressBar
                Divider()
                tabPicker
                Divider()

                Group {
                    if vm.trialLocked && selectedTab != .pro && selectedTab != .setup {
                        trialEndedView
                    } else {
                    switch selectedTab {
                    case .wiretap:
                        wiretapView
                    case .leases:
                        leasesView
                    case .vault:
                        vaultView
                    case .setup:
                        setupView
                    case .pro:
                        proLicenseView
                    }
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
            .frame(width: 470, height: 590)
        } label: {
            HStack(spacing: 4) {
                // The Parole mark (an agent behind bars) as a template image, so macOS tints it for the menu bar.
                // Dimmed while the broker is stopped.
                Image(nsImage: Self.menuBarIcon)
                    .opacity(vm.isRunning ? 1 : 0.45)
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
                    Text(vm.savedLicense != nil ? "Licensed" : vm.trialLabel)
                        .font(.system(size: 9, weight: .semibold, design: .monospaced))
                        .padding(.horizontal, 5)
                        .padding(.vertical, 2)
                        .background(Color.cyan.opacity(0.18))
                        .foregroundColor(.cyan)
                        .cornerRadius(4)
                }
                Text(vm.isRunning
                    ? "Armed on \(vm.proxyAddr) (PID \(vm.daemonPid))"
                    : "Broker stopped — start broker before launching agents")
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
        .padding(.top, 10)
        .padding(.bottom, 6)
    }

    private var egressBar: some View {
        HStack(spacing: 8) {
            Text("Egress:")
                .font(.caption2.bold())
                .foregroundColor(.secondary)
            Picker("", selection: Binding(
                get: { vm.egressMode },
                set: { vm.setEgressMode($0) }
            )) {
                Text("Keys Only").tag("open")
                Text("Ask First").tag("touchid_unknown")
                Text("Strict Allowlist").tag("allowlist")
            }
            .pickerStyle(.segmented)
            .controlSize(.small)
            .disabled(!vm.isRunning || vm.trialLocked)
        }
        .padding(.horizontal, 14)
        .padding(.bottom, 8)
    }

    private var tabPicker: some View {
        Picker("", selection: $selectedTab) {
            Text("Wiretap (\(vm.events.count))").tag(AppTab.wiretap)
            Text("Leases (\(vm.activeLeases.count))").tag(AppTab.leases)
            Text("Vault (\(vm.secrets.count))").tag(AppTab.vault)
            Text("Setup").tag(AppTab.setup)
            Text(vm.savedLicense != nil ? "Licence ✓" : "Licence").tag(AppTab.pro)
        }
        .pickerStyle(.segmented)
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }

    private var wiretapView: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                TextField("Filter host or path…", text: $searchQuery)
                    .textFieldStyle(.roundedBorder)
                    .controlSize(.small)
                Toggle("Blocked", isOn: $filterBlockedOnly)
                    .toggleStyle(.checkbox)
                    .font(.caption)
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

            let filtered = vm.events.filter { ev in
                if filterBlockedOnly && !ev.isBlocked { return false }
                if !searchQuery.isEmpty {
                    let q = searchQuery.lowercased()
                    return ev.host.lowercased().contains(q)
                        || ev.path.lowercased().contains(q)
                        || ev.reason.lowercased().contains(q)
                }
                return true
            }

            if filtered.isEmpty {
                VStack(spacing: 8) {
                    Spacer()
                    Image(systemName: "waveform.path.ecg.rectangle")
                        .font(.system(size: 28))
                        .foregroundColor(.secondary)
                    Text("Listening for agent HTTP & MCP calls…")
                        .font(.callout)
                        .foregroundColor(.secondary)
                    Text("Run `parole claude` or `parole codex` in your terminal")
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
                            if let pq = ev.isPostQuantumKx {
                                tagPill(pq ? "PQ" : "Classical", color: pq ? .green : .yellow)
                            }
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
                            Spacer()
                            if !ev.host.hasPrefix("mcp://") {
                                Menu("Host") {
                                    Button("Allow \(ev.cleanHost)") {
                                        vm.allowHost(ev.cleanHost)
                                    }
                                    Button("Block \(ev.cleanHost)", role: .destructive) {
                                        vm.blockHost(ev.cleanHost)
                                    }
                                }
                                .menuStyle(.borderlessButton)
                                .fixedSize()
                                .font(.caption2)
                            }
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
                Text("Active 60s Touch ID Capability Leases")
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
                Text("No active approvals")
                    .font(.callout)
                    .foregroundColor(.secondary)
                Text("Refunds, deletes, PR merges, SQL DROP & unknown hosts wait for Touch ID, your Apple Watch or your Mac password.")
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
                    Text("Encrypted Local Secret Vault")
                        .font(.caption.bold())
                    Text("Sandboxed from agents · Signed tamper-evident audit log")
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

    private var setupView: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                snippetCard(
                    title: "1. Wrap Claude Code & Codex in .zshrc",
                    subtitle: "Runs agents inside Seatbelt with phantom keys & Touch ID gates:",
                    code: "alias claude=\"parole claude\"\nalias codex=\"parole codex\""
                )
                snippetCard(
                    title: "2. Protect Local MCP Servers (.cursor/mcp.json)",
                    subtitle: "Gates destructive MCP tools & scrubs leaked tokens from stdout:",
                    code: "{\n  \"mcpServers\": {\n    \"github\": {\n      \"command\": \"parole\",\n      \"args\": [\"mcp\", \"--\", \"npx\", \"-y\", \"@modelcontextprotocol/server-github\"]\n    }\n  }\n}"
                )
                Toggle("Beep on blocked exfiltration attempt", isOn: $vm.soundOnExfil)
                    .font(.caption)
            }
            .padding(14)
        }
    }

    private func snippetCard(title: String, subtitle: String, code: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(title).font(.caption.bold())
                Spacer()
                Button("Copy") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(code, forType: .string)
                    vm.statusBanner = "Copied snippet to clipboard."
                }
                .controlSize(.mini)
            }
            Text(subtitle)
                .font(.caption2)
                .foregroundColor(.secondary)
            Text(code)
                .font(.system(size: 10, design: .monospaced))
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.black.opacity(0.25))
                .cornerRadius(6)
        }
    }

    private var trialEndedView: some View {
        VStack(spacing: 12) {
            Spacer()
            Image(systemName: "lock.fill")
                .font(.system(size: 28))
                .foregroundColor(.secondary)
            Text("Your 48-hour trial has ended")
                .font(.headline)
            Text("Your keys are still protected: the broker keeps running, and every parole command still works in the terminal. A licence unlocks the live view, allow and block, and modes.")
                .font(.caption)
                .foregroundColor(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 360)
            HStack {
                Button("Buy a licence ($19.99)") {
                    if let url = URL(string: storefrontURL) { NSWorkspace.shared.open(url) }
                }
                .buttonStyle(.borderedProminent)
                Button("I have a key") { selectedTab = .pro }
            }
            .controlSize(.small)
            Spacer()
        }
        .padding(14)
    }

    private var proLicenseView: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let lic = vm.savedLicense {
                VStack(alignment: .leading, spacing: 6) {
                    Label("Licensed for life", systemImage: "checkmark.seal.fill")
                        .font(.headline)
                        .foregroundColor(.green)
                    Text("Licensed to: \(lic.claims.email)")
                        .font(.caption)
                    Text("Licence \(lic.claims.license_id) · checked on this Mac, offline")
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundColor(.secondary)
                }
                .padding()
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.green.opacity(0.1))
                .cornerRadius(8)
            } else {
                VStack(alignment: .leading, spacing: 6) {
                    Text(vm.trialLocked ? "Your free trial has ended" : "Parole for Mac: $19.99 once")
                        .font(.headline)
                    Text(vm.trialLocked
                        ? "Buy a licence to keep using the app. Your keys stay protected either way: the broker and CLI keep running."
                        : "\(vm.trialLabel). One payment, no subscription, 14-day refund. The licence is checked offline.")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    Button("Buy a licence ($19.99) →") {
                        if let url = URL(string: storefrontURL) {
                            NSWorkspace.shared.open(url)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                }

                Divider()

                Text("Already bought one? Paste the key from your receipt page:")
                    .font(.caption)
                TextEditor(text: $vm.licenseInput)
                    .font(.system(size: 10, design: .monospaced))
                    .frame(height: 90)
                    .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.gray.opacity(0.3)))

                Button("Activate") {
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
            case "approval_pending": return ("PENDING", .yellow.opacity(0.25), .yellow)
            case "pq_downgrade": return ("PQ-DOWN", .yellow.opacity(0.3), .yellow)
            case "tripwire": return ("TRIPWIRE", .red, .white)
            case "config_changed": return ("CONFIG!", .red, .white)
            case "secret_minted": return ("MINTED", .purple.opacity(0.25), .purple)
            case "tainted": return ("TAINTED", .orange.opacity(0.25), .orange)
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
