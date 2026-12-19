import Combine
import Foundation
import SwiftUI
import UIKit

/// A user-picked IPA copied into the app container so the background install
/// task keeps file access after the document picker's security scope ends.
struct SelectedIPA: Equatable, Sendable {
    let fileURL: URL
    let originalName: String
    let byteCount: Int64
}

/// UI state for the installer: pairing record, loopback tunnel, wireless
/// pairing, the running install job and the session log.
@MainActor
final class InstallViewModel: ObservableObject {
    // MARK: - Pairing

    @Published private(set) var pairingKind: PairingKind?
    @Published private(set) var pairingName: String?
    @Published private(set) var pairingByteCount: Int = 0
    @Published var importError: String?
    @Published private(set) var pairingFeedbackCount = 0

    // MARK: - Source selection

    @Published private(set) var selectedIPA: SelectedIPA?
    @Published var selectionError: String?

    // MARK: - Install job

    @Published private(set) var isInstalling = false
    @Published private(set) var activeSource: InstallSource?
    @Published private(set) var activeStage: InstallStage?
    @Published private(set) var stageMessage = ""
    @Published private(set) var stageNotes: [Int: String] = [:]
    @Published private(set) var progress: Double = 0
    @Published private(set) var report: InstallReport?
    @Published private(set) var installError: String?
    @Published private(set) var cancelRequested = false
    @Published private(set) var successFeedbackCount = 0
    @Published private(set) var failureFeedbackCount = 0
    @Published private(set) var authorizationDate: Date?
    @Published private(set) var authorizedUDID: String?

    // MARK: - Log

    @Published private(set) var logLines: [String] = []

    // MARK: - Collaborators

    let loopback: LoopbackTunnel
    let wireless: WirelessPairing

    // MARK: - Private state

    private struct RunConfiguration {
        let peerIP: String
        let lockdownPort: UInt16
        let remotePairingPort: UInt16
    }

    private var pairingData: Data?
    private let pairingURL: URL
    /// Pairing records are tiny plists; anything larger is a mis-picked file.
    private let maxPairingBytes = 256 * 1024
    private var currentCancel: CancelToken?
    private var activeRunID = 0
    private var receivedFinished = false
    private var lastRunConfig: RunConfiguration?
    private var loopbackSubscription: AnyCancellable?
    private var wirelessSubscription: AnyCancellable?

    // MARK: - Init

    init() {
        loopback = LoopbackTunnel()
        wireless = WirelessPairing()
        let documents = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        pairingURL = documents.appendingPathComponent("pairing.plist")
        if let storedDate = UserDefaults.standard.object(forKey: "lastAuthorizedAt") as? Date {
            authorizationDate = storedDate
        }
        authorizedUDID = UserDefaults.standard.string(forKey: "lastAuthorizedUDID")
        loadStoredPairing()

        // Forward nested ObservableObject changes so views observing this model
        // refresh when the tunnel or wireless pairing state changes.
        loopbackSubscription = loopback.objectWillChange.sink { [weak self] _ in
            DispatchQueue.main.async { self?.objectWillChange.send() }
        }
        wirelessSubscription = wireless.objectWillChange.sink { [weak self] _ in
            DispatchQueue.main.async { self?.objectWillChange.send() }
        }
        wireless.onPaired = { [weak self] data in
            _ = Task { @MainActor in self?.adoptWirelessPairing(data) }
        }
        wireless.log = { [weak self] line in
            _ = Task { @MainActor in self?.appendLog(line) }
        }
    }

    // MARK: - Derived state

    var hasPairing: Bool { pairingKind != nil && pairingData != nil }
    /// The full install flow needs an rppairing record; legacy lockdown records are read-only.
    var requiresRemotePairing: Bool { pairingKind?.rawValue == PairingKind.lockdown.rawValue }
    var isCancelling: Bool { isInstalling && cancelRequested }
    var progressPercent: Int { Int((min(max(progress, 0), 1) * 100).rounded()) }

    var pairingDetail: String {
        guard let kind = pairingKind else { return "未配对" }
        let name = pairingName ?? "配对记录"
        return "\(kind.rawValue) · \(name) · \(byteCountText(Int64(pairingByteCount)))"
    }

    var appVersionText: String {
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1.0.0"
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "1"
        return "\(version)(\(build))"
    }

    var appDisplayName: String {
        (Bundle.main.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String) ?? "3uFPSync-iOS"
    }

    // MARK: - Pairing storage

    private func loadStoredPairing() {
        guard let data = try? Data(contentsOf: pairingURL),
              let kind = PairingRecord.detectKind(data: data) else { return }
        pairingData = data
        pairingKind = kind
        pairingName = "已保存的配对文件"
        pairingByteCount = data.count
        excludePairingFromBackup()
        appendLog("已载入本机保存的配对记录（\(kind.rawValue)，\(data.count) 字节）")
    }

    /// Write the pairing record with file protection and keep it out of backups.
    private func savePairing(_ data: Data) throws {
        try data.write(to: pairingURL, options: [.atomic, .completeFileProtection])
        excludePairingFromBackup()
    }

    private func excludePairingFromBackup() {
        var url = pairingURL
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? url.setResourceValues(values)
    }

    func importPairing(from url: URL) {
        let didAccess = url.startAccessingSecurityScopedResource()
        defer { if didAccess { url.stopAccessingSecurityScopedResource() } }
        do {
            let values = try url.resourceValues(forKeys: [.fileSizeKey])
            if let size = values.fileSize, size > maxPairingBytes {
                importError = "文件太大（\(size) 字节），不是有效的配对文件。"
                appendLog("导入失败：文件过大（\(size) 字节）")
                return
            }
            let data = try Data(contentsOf: url)
            guard data.count <= maxPairingBytes else {
                importError = "文件太大（\(data.count) 字节），不是有效的配对文件。"
                appendLog("导入失败：文件过大（\(data.count) 字节）")
                return
            }
            guard let kind = PairingRecord.detectKind(data: data) else {
                importError = "这个文件不是配对文件：缺少远程配对或传统配对所需的字段。"
                appendLog("导入失败：无法识别的配对文件 \(url.lastPathComponent)")
                return
            }
            try savePairing(data)
            pairingData = data
            pairingKind = kind
            pairingName = url.lastPathComponent
            pairingByteCount = data.count
            importError = nil
            pairingFeedbackCount += 1
            appendLog("已导入配对文件 \(url.lastPathComponent)，类型=\(kind.rawValue)，大小=\(data.count) 字节")
        } catch {
            importError = "读取失败：\(error.localizedDescription)"
            appendLog("导入失败：\(error.localizedDescription)")
        }
    }

    /// Adopt a record produced by wireless self-pairing: same validation,
    /// same storage, same detection chain as an imported pairing file.
    func adoptWirelessPairing(_ data: Data) {
        guard data.count <= maxPairingBytes else {
            importError = "无线配对返回的记录过大（\(data.count) 字节），已拒绝保存。"
            appendLog("无线配对记录被拒绝：\(data.count) 字节")
            return
        }
        guard let kind = PairingRecord.detectKind(data: data) else {
            importError = "无线配对返回的记录无法识别，请重试或改用导入配对文件。"
            appendLog("无线配对记录被拒绝：无法识别，\(data.count) 字节")
            return
        }
        do {
            try savePairing(data)
        } catch {
            importError = "配对记录保存失败：\(error.localizedDescription)"
            appendLog("无线配对记录保存失败：\(error.localizedDescription)")
            return
        }
        pairingData = data
        pairingKind = kind
        pairingName = "无线配对记录"
        pairingByteCount = data.count
        importError = nil
        pairingFeedbackCount += 1
        appendLog("已保存无线配对记录，类型=\(kind.rawValue)，大小=\(data.count) 字节")
    }

    func clearPairing() {
        try? FileManager.default.removeItem(at: pairingURL)
        pairingData = nil
        pairingKind = nil
        pairingName = nil
        pairingByteCount = 0
        appendLog("已清除配对记录")
    }

    // MARK: - IPA selection

    func selectIPA(from url: URL) {
        guard !isInstalling else { return }
        selectionError = nil
        let originalName = url.lastPathComponent
        Task { @MainActor in
            do {
                let copied = try await Self.copyIPA(from: url, originalName: originalName)
                guard !self.isInstalling else {
                    try? FileManager.default.removeItem(at: copied.fileURL)
                    return
                }
                if let previous = self.selectedIPA {
                    try? FileManager.default.removeItem(at: previous.fileURL)
                }
                self.selectedIPA = copied
                self.appendLog("已选择 IPA：\(copied.originalName)，大小 \(byteCountText(copied.byteCount))")
            } catch {
                self.selectionError = "无法读取所选文件：\(error.localizedDescription)"
            }
        }
    }

    nonisolated private static func copyIPA(from url: URL, originalName: String) async throws -> SelectedIPA {
        try await Task.detached(priority: .userInitiated) {
            let didAccess = url.startAccessingSecurityScopedResource()
            defer { if didAccess { url.stopAccessingSecurityScopedResource() } }
            let directory = FileManager.default.temporaryDirectory
                .appendingPathComponent("SelectedIPA", isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            let ext = url.pathExtension.isEmpty ? "ipa" : url.pathExtension
            let destination = directory.appendingPathComponent("payload-\(UUID().uuidString).\(ext)")
            try FileManager.default.copyItem(at: url, to: destination)
            let values = try? destination.resourceValues(forKeys: [.fileSizeKey])
            let size = Int64(values?.fileSize ?? 0)
            return SelectedIPA(fileURL: destination, originalName: originalName, byteCount: size)
        }.value
    }

    // MARK: - Install

    func run(source: InstallSource) {
        guard !isInstalling else { return }
        guard let configuration = makeConfiguration() else {
            installError = "尚未配对。请先在“设置”里完成无线配对或导入配对文件。"
            failureFeedbackCount += 1
            appendLog("无法开始安装：缺少配对记录")
            return
        }
        if case .ipaFile(let url) = source, !FileManager.default.fileExists(atPath: url.path) {
            installError = "所选 IPA 文件已不可用，请重新选择。"
            failureFeedbackCount += 1
            appendLog("无法开始安装：IPA 文件不存在")
            return
        }

        activeRunID += 1
        let runID = activeRunID
        receivedFinished = false
        cancelRequested = false
        report = nil
        installError = nil
        activeStage = nil
        stageNotes = [:]
        stageMessage = "正在准备安装…"
        progress = 0
        isInstalling = true
        activeSource = source
        let token = CancelToken()
        currentCancel = token
        lastRunConfig = RunConfiguration(peerIP: configuration.peerIP,
                                         lockdownPort: configuration.lockdownPort,
                                         remotePairingPort: configuration.remotePairingPort)

        appendLog("=== 开始安装 \(source.displayName) ===")
        appendLog("对端 \(configuration.peerIP)，lockdown 端口 \(configuration.lockdownPort)，"
            + "远程配对端口 \(configuration.remotePairingPort)，配对方式=\(configuration.pairingKind.rawValue)")

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            InstallEngine.run(configuration: configuration, source: source, cancelToken: token) { event in
                _ = Task { @MainActor in
                    self?.handle(event, runID: runID)
                }
            }
            _ = Task { @MainActor in
                self?.finishRun(runID: runID, token: token)
            }
        }
    }

    /// Re-run only the AirFair authorization sync (no IPA install).
    func reauthorize() {
        guard !isInstalling else { return }
        run(source: .reauthorize)
    }

    /// Stages shown in the progress view; reauthorization skips IPA stages.
    var displayedStages: [InstallStage] {
        if activeSource == .reauthorize {
            return [.prepare, .authorize, .finished]
        }
        return InstallStage.allCases
    }

    // MARK: - Device authorization status

    var isReauthorizing: Bool {
        isInstalling && activeSource == .reauthorize
    }

    var authorizationStatusTitle: String {
        if isReauthorizing { return "授权中…" }
        return authorizationDate == nil ? "未授权" : "已授权"
    }

    var authorizationStatusSymbol: String {
        if isReauthorizing { return "arrow.triangle.2.circlepath" }
        return authorizationDate == nil ? "circle" : "checkmark.circle.fill"
    }

    var authorizationStatusTint: Color {
        if isReauthorizing { return Theme.warning }
        return authorizationDate == nil ? Color.secondary : Theme.accent
    }

    var authorizationDetail: String? {
        guard let authorizationDate else { return nil }
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .short
        return "上次授权：\(formatter.string(from: authorizationDate))"
    }

    func cancelInstall() {
        guard isInstalling, !cancelRequested else { return }
        cancelRequested = true
        stageMessage = "正在取消安装…"
        currentCancel?.cancel()
        appendLog("已请求取消安装")
    }

    func retryLastInstall() {
        guard !isInstalling, let source = activeSource else { return }
        run(source: source)
    }

    /// Clear the success card or the failure state and return to the actions.
    func dismissOutcome() {
        guard !isInstalling else { return }
        report = nil
        installError = nil
        activeStage = nil
        stageNotes = [:]
        stageMessage = ""
        progress = 0
        activeSource = nil
    }

    private func handle(_ event: InstallEvent, runID: Int) {
        guard runID == activeRunID else { return }
        switch event {
        case .stage(let stage, let message):
            if stage.rawValue == InstallStage.finished.rawValue {
                if let previous = activeStage, previous != .finished {
                    stageNotes[previous.rawValue] = completionText(for: previous)
                }
                activeStage = .finished
                stageNotes[stage.rawValue] = message
                stageMessage = message
                progress = 1
            } else {
                if let previous = activeStage, previous != stage {
                    stageNotes[previous.rawValue] = completionText(for: previous)
                }
                activeStage = stage
                stageMessage = message
                stageNotes[stage.rawValue] = message
                progress = max(progress, stageRange(for: stage).lowerBound)
            }
        case .progress(let value):
            // Engine progress is stage-local (0...1); map it into one continuous
            // 0...1 span from 连接设备 to 完成 and never move backwards.
            let sub = min(max(value, 0), 1)
            let range = stageRange(for: activeStage ?? .prepare)
            let mapped = range.lowerBound + (range.upperBound - range.lowerBound) * sub
            progress = max(progress, min(1, mapped))
        case .log(let line):
            appendLog(line)
        case .authorized(let udid):
            let now = Date()
            authorizationDate = now
            authorizedUDID = udid
            UserDefaults.standard.set(now, forKey: "lastAuthorizedAt")
            UserDefaults.standard.set(udid, forKey: "lastAuthorizedUDID")
        case .finished(let report):
            receivedFinished = true
            self.report = report
            isInstalling = false
            currentCancel = nil
            if report.installed {
                activeStage = .finished
                progress = 1
                stageMessage = report.message
                installError = nil
                successFeedbackCount += 1
                let doneLabel = activeSource == .reauthorize ? "授权完成" : "安装完成"
                appendLog("=== \(doneLabel)：\(report.appName) ===")
            } else {
                let trimmed = report.message.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed == "已取消" || (cancelRequested && trimmed.isEmpty) {
                    installError = "已取消安装"
                } else {
                    installError = trimmed.isEmpty ? "安装未完成，请查看日志了解详情。" : trimmed
                }
                failureFeedbackCount += 1
                let failLabel = activeSource == .reauthorize ? "授权未完成" : "安装未完成"
                appendLog("=== \(failLabel)：\(installError ?? "") ===")
            }
        }
    }

    /// Global 0...1 span owned by each stage, so the progress bar runs
    /// continuously from 连接设备 to 完成 instead of restarting per stage.
    private func stageRange(for stage: InstallStage) -> ClosedRange<Double> {
        if activeSource == .reauthorize {
            switch stage {
            case .prepare: return 0.0...0.35
            case .authorize: return 0.35...1.0
            default: return 1.0...1.0
            }
        }
        switch stage {
        case .prepare: return 0.0...0.12
        case .authorize: return 0.12...0.40
        case .repackage: return 0.40...0.50
        case .upload: return 0.50...0.80
        case .install: return 0.80...1.0
        case .finished: return 1.0...1.0
        }
    }

    /// Text shown under a completed stage (never the last "正在…" message).
    private func completionText(for stage: InstallStage) -> String {
        switch stage {
        case .prepare: return "设备连接完成"
        case .authorize: return "授权同步完成"
        case .repackage: return "IPA 已准备"
        case .upload: return "上传完成"
        case .install: return "安装完成"
        case .finished: return "完成"
        }
    }

    /// Safety net for an engine return without a final `.finished` event.
    private func finishRun(runID: Int, token: CancelToken) {
        guard runID == activeRunID, isInstalling, !receivedFinished else { return }
        isInstalling = false
        currentCancel = nil
        if token.isCancelled || cancelRequested {
            installError = "已取消安装"
        } else {
            installError = "安装未完成，请查看日志了解详情。"
        }
        failureFeedbackCount += 1
        appendLog("=== 安装结束：\(installError ?? "") ===")
    }

    private func makeConfiguration() -> InstallEngine.Configuration? {
        guard let data = pairingData, let kind = pairingKind else { return nil }
        let defaults = UserDefaults.standard
        let rawIP = (defaults.string(forKey: "peerIP") ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let rawLockdown = (defaults.string(forKey: "lockdownPort") ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let rawRemote = (defaults.string(forKey: "remotePairingPort") ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let rawCredential = (defaults.string(forKey: "ipaSourceCredential") ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return InstallEngine.Configuration(
            pairingData: data,
            pairingKind: kind,
            peerIP: rawIP.isEmpty ? "10.7.0.1" : rawIP,
            lockdownPort: UInt16(rawLockdown) ?? 62078,
            remotePairingPort: UInt16(rawRemote) ?? 49152,
            ipaCredentialHex: rawCredential.isEmpty ? nil : rawCredential
        )
    }

    // MARK: - Log

    func appendLog(_ line: String) {
        let stamp = DateFormatter.localizedString(from: Date(), dateStyle: .none, timeStyle: .medium)
        logLines.append("[\(stamp)] \(line)")
    }

    var logText: String { logLines.joined(separator: "\n") }

    /// Plain-text export with a header so a pasted log is self-describing.
    func exportLogText() -> String {
        let device = UIDevice.current
        var header: [String] = []
        header.append("\(appDisplayName) 安装日志")
        header.append("App 版本: \(appDisplayName) \(appVersionText)")
        header.append("系统: \(device.systemName) \(device.systemVersion) "
            + "(\(ProcessInfo.processInfo.operatingSystemVersionString))")
        header.append("设备: \(device.model)")
        header.append("配对方式: \(pairingKind?.rawValue ?? "未配对")"
            + (pairingName.map { "（\($0)）" } ?? ""))
        if let config = lastRunConfig {
            header.append("隧道: 对端 \(config.peerIP)，lockdown 端口 \(config.lockdownPort)，"
                + "远程配对端口 \(config.remotePairingPort)")
        } else {
            let defaults = UserDefaults.standard
            let rawIP = (defaults.string(forKey: "peerIP") ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let lockdown = (defaults.string(forKey: "lockdownPort") ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            let remote = (defaults.string(forKey: "remotePairingPort") ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            header.append("隧道: 对端 \(rawIP.isEmpty ? "10.7.0.1" : rawIP)，"
                + "lockdown 端口 \(lockdown.isEmpty ? "62078" : lockdown)，"
                + "远程配对端口 \(remote.isEmpty ? "49152" : remote)")
        }
        header.append("内置回环: \(loopback.isAvailable ? loopback.statusTitle : "不可用")")
        header.append("导出时间: \(DateFormatter.localizedString(from: Date(), dateStyle: .medium, timeStyle: .medium))")
        header.append(String(repeating: "-", count: 36))
        return (header + [logText]).joined(separator: "\n")
    }

    func copyLog() {
        UIPasteboard.general.string = exportLogText()
    }

    /// Write the export as a .txt file (stable path, replaced on each call).
    func exportLogFileURL() -> URL? {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("3uFPSync-iOS-log.txt")
        do {
            try exportLogText().write(to: url, atomically: true, encoding: .utf8)
            return url
        } catch {
            return nil
        }
    }
}
