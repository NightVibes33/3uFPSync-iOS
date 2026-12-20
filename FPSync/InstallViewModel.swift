import Combine
import Darwin
import Foundation
import SwiftUI
import UIKit

enum SharePasteboard {
    static let type = "com.sociart.fpsync.ipa"
    static let nameType = "com.sociart.fpsync.ipa.name"
}

/// A user-imported IPA stored in the shared library so the background install
/// task keeps file access after the document picker's security scope ends.
struct SelectedIPA: Identifiable, Equatable, Sendable {
    let id: UUID
    let fileURL: URL
    let originalName: String
    let byteCount: Int64

    init(id: UUID, fileURL: URL, originalName: String, byteCount: Int64) {
        self.id = id
        self.fileURL = fileURL
        self.originalName = originalName
        self.byteCount = byteCount
    }

    init(record: ImportedIPARecord) {
        self.init(id: record.id, fileURL: record.fileURL,
                  originalName: record.originalName, byteCount: record.byteCount)
    }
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

    // MARK: - Imported IPA library

    @Published private(set) var importedIPAs: [SelectedIPA] = []
    @Published private(set) var selectedIPAIDs: Set<UUID> = []
    @Published var selectionError: String?
    @Published private(set) var batchReports: [InstallReport] = []
    @Published private(set) var batchTotal = 0
    @Published private(set) var batchIndex = 0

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
    private var batchContinuation: CheckedContinuation<Void, Never>?
    private var itemProgress: Double = 0
    private var lastBatchItems: [SelectedIPA] = []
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
        loadImportedIPAs()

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
        guard let kind = pairingKind else { return L("未配对") }
        let name = pairingName ?? L("配对记录")
        return "\(kind.rawValue) · \(name) · \(byteCountText(Int64(pairingByteCount)))"
    }

    var selectedIPAs: [SelectedIPA] {
        importedIPAs.filter { selectedIPAIDs.contains($0.id) }
    }

    var hasStoredAuthorization: Bool {
        authorizationDate != nil && authorizedUDID != nil
    }

    var isBatchResult: Bool {
        batchTotal > 1 && !batchReports.isEmpty && !isInstalling
    }

    var batchSucceededCount: Int {
        batchReports.filter { $0.installed }.count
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
        pairingName = L("已保存的配对文件")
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
                importError = String(format: L("文件太大（%d 字节），不是有效的配对文件。"), size)
                appendLog("导入失败：文件过大（\(size) 字节）")
                return
            }
            let data = try Data(contentsOf: url)
            guard data.count <= maxPairingBytes else {
                importError = String(format: L("文件太大（%d 字节），不是有效的配对文件。"), data.count)
                appendLog("导入失败：文件过大（\(data.count) 字节）")
                return
            }
            guard let kind = PairingRecord.detectKind(data: data) else {
                importError = L("这个文件不是配对文件：缺少远程配对或传统配对所需的字段。")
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
            importError = String(format: L("读取失败：%@"), error.localizedDescription)
            appendLog("导入失败：\(error.localizedDescription)")
        }
    }

    /// Adopt a record produced by wireless self-pairing: same validation,
    /// same storage, same detection chain as an imported pairing file.
    func adoptWirelessPairing(_ data: Data) {
        guard data.count <= maxPairingBytes else {
            importError = String(format: L("无线配对返回的记录过大（%d 字节），已拒绝保存。"), data.count)
            appendLog("无线配对记录被拒绝：\(data.count) 字节")
            return
        }
        guard let kind = PairingRecord.detectKind(data: data) else {
            importError = L("无线配对返回的记录无法识别，请重试或改用导入配对文件。")
            appendLog("无线配对记录被拒绝：无法识别，\(data.count) 字节")
            return
        }
        do {
            try savePairing(data)
        } catch {
            importError = String(format: L("配对记录保存失败：%@"), error.localizedDescription)
            appendLog("无线配对记录保存失败：\(error.localizedDescription)")
            return
        }
        pairingData = data
        pairingKind = kind
        pairingName = L("无线配对记录")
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

    // MARK: - Imported IPA library

    private func loadImportedIPAs() {
        let records = ImportedIPAStore.loadRecords()
        importedIPAs = records.map(SelectedIPA.init(record:))
        let valid = Set(importedIPAs.map(\.id))
        if let stored = UserDefaults.standard.stringArray(forKey: "selectedIPAIDs") {
            selectedIPAIDs = Set(stored.compactMap(UUID.init(uuidString:))).intersection(valid)
        } else {
            selectedIPAIDs = valid
        }
        persistSelection()
    }

    /// Reload the shared library (e.g. after returning from the share extension).
    func reloadImportedIPAs() {
        let records = ImportedIPAStore.loadRecords()
        let previous = Set(importedIPAs.map(\.id))
        importedIPAs = records.map(SelectedIPA.init(record:))
        selectedIPAIDs = selectedIPAIDs.intersection(Set(importedIPAs.map(\.id)))
        persistSelection()
        let added = importedIPAs.filter { !previous.contains($0.id) }
        if !added.isEmpty {
            selectedIPAIDs.formUnion(added.map(\.id))
            persistSelection()
            for item in added {
                appendLog("已导入 IPA：\(item.originalName)，大小 \(byteCountText(item.byteCount))")
            }
        }
    }

    private func persistSelection() {
        UserDefaults.standard.set(selectedIPAIDs.map(\.uuidString), forKey: "selectedIPAIDs")
    }

    /// Import one or more IPAs from the document picker or an external app.
    func importIPAs(from urls: [URL]) {
        guard !urls.isEmpty, !isInstalling else { return }
        selectionError = nil
        let ipaURLs = urls.filter { $0.pathExtension.lowercased() == "ipa" }
        guard !ipaURLs.isEmpty else {
            selectionError = L("只能导入 .ipa 文件")
            return
        }
        Task { @MainActor in
            let outcomes: [(ImportedIPARecord?, String?)] = await Task.detached(priority: .userInitiated) {
                ipaURLs.map { url -> (ImportedIPARecord?, String?) in
                    do { return (try ImportedIPAStore.importFile(from: url), nil) }
                    catch { return (nil, error.localizedDescription) }
                }
            }.value
            self.reloadImportedIPAs()
            var newIDs = Set<UUID>()
            var failures: [String] = []
            for (record, error) in outcomes {
                if let record {
                    newIDs.insert(record.id)
                    self.appendLog("已导入 IPA：\(record.originalName)，大小 \(byteCountText(record.byteCount))")
                } else if let error {
                    failures.append(error)
                }
            }
            self.selectedIPAIDs.formUnion(newIDs)
            self.persistSelection()
            if !failures.isEmpty {
                self.selectionError = String(format: L("部分 IPA 导入失败：%@"), failures[0])
            }
        }
    }

    /// Receives IPAs streamed over loopback from the share extension
    /// (`3ufpsync://receive?port=...`) when App Group is unavailable.
    func importFromLocalTransfer(port: UInt16) {
        guard !isInstalling else { return }
        selectionError = nil
        Task { @MainActor in
            let urls = await Task.detached(priority: .userInitiated) {
                Self.receiveSharedIPAs(port: port)
            }.value
            guard !urls.isEmpty else {
                self.selectionError = L("只能导入 .ipa 文件")
                return
            }
            self.importIPAs(from: urls)
        }
    }

    nonisolated private static func receiveSharedIPAs(port: UInt16) -> [URL] {
        var fd: Int32 = -1
        for _ in 0..<50 {
            let candidate = socket(AF_INET, SOCK_STREAM, 0)
            if candidate < 0 { return [] }
            var addr = sockaddr_in()
            addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = port.bigEndian
            addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
            let result = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sock in
                    connect(candidate, sock, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if result == 0 {
                fd = candidate
                break
            }
            close(candidate)
            usleep(100_000)
        }
        guard fd >= 0 else { return [] }
        defer { close(fd) }
        var timeout = timeval(tv_sec: 15, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("SharedTransfer-\(UUID().uuidString)", isDirectory: true)
        return ShareTransfer.receive(fd: fd, into: directory)
    }

    /// Fallback handoff for share extensions that could not use the App Group:
    /// the extension puts IPA bytes on UIPasteboard and opens
    /// `3ufpsync://pasteboard`; the app turns them into normal imported files.
    func importFromPasteboard() {
        guard !isInstalling else { return }
        let items = UIPasteboard.general.items
        var urls: [URL] = []
        for item in items {
            guard let data = item[SharePasteboard.type] as? Data else { continue }
            let rawName = item[SharePasteboard.nameType] as? String ?? "shared.ipa"
            let name = rawName.lowercased().hasSuffix(".ipa") ? rawName : rawName + ".ipa"
            let tmp = FileManager.default.temporaryDirectory
                .appendingPathComponent("pb-\(UUID().uuidString).ipa")
            do {
                try data.write(to: tmp, options: .atomic)
                urls.append(tmp)
            } catch {
                continue
            }
        }
        if urls.isEmpty {
            selectionError = L("只能导入 .ipa 文件")
            return
        }
        UIPasteboard.general.items = []
        importIPAs(from: urls)
    }

    func toggleSelection(for ipa: SelectedIPA) {
        if selectedIPAIDs.contains(ipa.id) {
            selectedIPAIDs.remove(ipa.id)
        } else {
            selectedIPAIDs.insert(ipa.id)
        }
        persistSelection()
    }

    func selectAllImportedIPAs() {
        selectedIPAIDs = Set(importedIPAs.map(\.id))
        persistSelection()
    }

    func clearImportedSelection() {
        selectedIPAIDs.removeAll()
        persistSelection()
    }

    func removeImportedIPA(_ ipa: SelectedIPA) {
        guard !isInstalling else { return }
        ImportedIPAStore.delete(ImportedIPARecord(id: ipa.id,
                                                   storedName: ipa.fileURL.lastPathComponent,
                                                   originalName: ipa.originalName,
                                                   byteCount: ipa.byteCount,
                                                   addedAt: Date()))
        importedIPAs.removeAll { $0.id == ipa.id }
        selectedIPAIDs.remove(ipa.id)
        persistSelection()
    }

    // MARK: - Install

    func run(source: InstallSource) {
        guard !isInstalling else { return }
        let skipAuthorization = source != .reauthorize && hasStoredAuthorization
        guard let configuration = makeConfiguration(skipAuthorization: skipAuthorization) else {
            installError = L("尚未配对。请先在“设置”里完成无线配对或导入配对文件。")
            failureFeedbackCount += 1
            appendLog("无法开始安装：缺少配对记录")
            return
        }
        if case .ipaFile(let url) = source, !FileManager.default.fileExists(atPath: url.path) {
            installError = L("所选 IPA 文件已不可用，请重新选择。")
            failureFeedbackCount += 1
            appendLog("无法开始安装：IPA 文件不存在")
            return
        }

        activeRunID += 1
        let runID = activeRunID
        receivedFinished = false
        cancelRequested = false
        report = nil
        batchReports = []
        batchTotal = 0
        batchIndex = 0
        lastBatchItems = []
        installError = nil
        activeStage = nil
        stageNotes = [:]
        stageMessage = L("正在准备安装…")
        progress = 0
        itemProgress = 0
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

    /// Install all currently selected IPAs. A single selection runs the normal
    /// flow; multiple selections run sequentially as one batch.
    func installSelectedIPAs() {
        guard !isInstalling else { return }
        let items = selectedIPAs
        guard !items.isEmpty else {
            selectionError = L("请选择要安装的 IPA")
            return
        }
        if items.count == 1 {
            run(source: .ipaFile(items[0].fileURL))
            return
        }
        startBatch(items)
    }

    private func startBatch(_ items: [SelectedIPA]) {
        guard !isInstalling else { return }
        for item in items where !FileManager.default.fileExists(atPath: item.fileURL.path) {
            installError = L("所选 IPA 文件已不可用，请重新选择。")
            failureFeedbackCount += 1
            appendLog("无法开始批量安装：IPA 文件不存在 \(item.originalName)")
            return
        }
        guard let configuration = makeConfiguration(skipAuthorization: hasStoredAuthorization) else {
            installError = L("尚未配对。请先在“设置”里完成无线配对或导入配对文件。")
            failureFeedbackCount += 1
            appendLog("无法开始安装：缺少配对记录")
            return
        }

        activeRunID += 1
        let runID = activeRunID
        receivedFinished = false
        cancelRequested = false
        report = nil
        batchReports = []
        batchTotal = items.count
        batchIndex = 0
        lastBatchItems = items
        installError = nil
        activeStage = nil
        stageNotes = [:]
        stageMessage = L("正在准备安装…")
        progress = 0
        itemProgress = 0
        isInstalling = true
        activeSource = .ipaFile(items[0].fileURL)
        let token = CancelToken()
        currentCancel = token
        lastRunConfig = RunConfiguration(peerIP: configuration.peerIP,
                                         lockdownPort: configuration.lockdownPort,
                                         remotePairingPort: configuration.remotePairingPort)
        appendLog("=== 开始批量安装 \(items.count) 个 IPA ===")
        appendLog("对端 \(configuration.peerIP)，lockdown 端口 \(configuration.lockdownPort)，"
            + "远程配对端口 \(configuration.remotePairingPort)，配对方式=\(configuration.pairingKind.rawValue)")

        Task { @MainActor [weak self] in
            guard let self else { return }
            for (index, item) in items.enumerated() {
                if token.isCancelled { break }
                self.beginBatchItem(index: index, total: items.count, source: .ipaFile(item.fileURL))
                await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                    self.batchContinuation = continuation
                    DispatchQueue.global(qos: .userInitiated).async {
                        InstallEngine.run(configuration: configuration,
                                          source: .ipaFile(item.fileURL),
                                          cancelToken: token) { event in
                            Task { @MainActor [weak self] in
                                self?.handle(event, runID: runID)
                            }
                        }
                    }
                }
            }
            self.finishBatch(runID: runID, token: token)
        }
    }

    private func beginBatchItem(index: Int, total: Int, source: InstallSource) {
        batchIndex = index
        batchTotal = total
        activeSource = source
        activeStage = nil
        stageNotes = [:]
        stageMessage = L("正在准备安装…")
        itemProgress = 0
        receivedFinished = false
        progress = Double(index) / Double(max(1, total))
        appendLog("=== 开始安装 \(source.displayName)（\(index + 1)/\(total)） ===")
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
        if isReauthorizing { return L("授权中…") }
        return authorizationDate == nil ? L("未授权") : L("已授权")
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
        formatter.locale = L10n.locale
        return String(format: L("上次授权：%@"), formatter.string(from: authorizationDate))
    }

    func cancelInstall() {
        guard isInstalling, !cancelRequested else { return }
        cancelRequested = true
        stageMessage = L("正在取消安装…")
        currentCancel?.cancel()
        appendLog("已请求取消安装")
    }

    func retryLastInstall() {
        guard !isInstalling else { return }
        if batchTotal > 1 && !lastBatchItems.isEmpty {
            installSelectedIPAs()
            return
        }
        guard let source = activeSource else { return }
        run(source: source)
    }

    /// Clear the success card or the failure state and return to the actions.
    func dismissOutcome() {
        guard !isInstalling else { return }
        report = nil
        batchReports = []
        batchTotal = 0
        batchIndex = 0
        lastBatchItems = []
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
                updateItemProgress(1)
            } else {
                if let previous = activeStage, previous != stage {
                    stageNotes[previous.rawValue] = completionText(for: previous)
                }
                activeStage = stage
                stageMessage = message
                stageNotes[stage.rawValue] = message
                updateItemProgress(stageRange(for: stage).lowerBound)
            }
        case .progress(let value):
            // Engine progress is stage-local (0...1); map it into one continuous
            // 0...1 span from 连接设备 to 完成 and never move backwards.
            let sub = min(max(value, 0), 1)
            let range = stageRange(for: activeStage ?? .prepare)
            let mapped = range.lowerBound + (range.upperBound - range.lowerBound) * sub
            updateItemProgress(mapped)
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
            if batchTotal > 1 {
                self.batchReports.append(report)
                activeStage = .finished
                stageMessage = report.message
                updateItemProgress(1)
                if report.installed {
                    appendLog("=== 安装完成：\(report.appName) ===")
                } else {
                    appendLog("=== 安装未完成：\(report.appName)：\(report.message) ===")
                }
                if let continuation = batchContinuation {
                    batchContinuation = nil
                    continuation.resume()
                }
                return
            }
            self.report = report
            isInstalling = false
            currentCancel = nil
            if report.installed {
                activeStage = .finished
                updateItemProgress(1)
                stageMessage = report.message
                installError = nil
                successFeedbackCount += 1
                let doneLabel = activeSource == .reauthorize ? L("授权完成") : L("安装完成")
                appendLog("=== \(doneLabel)：\(report.appName) ===")
            } else {
                let trimmed = report.message.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed == "已取消" || (cancelRequested && trimmed.isEmpty) {
                    installError = L("已取消安装")
                } else {
                    installError = trimmed.isEmpty ? L("安装未完成，请查看日志了解详情。") : trimmed
                }
                failureFeedbackCount += 1
                let failLabel = activeSource == .reauthorize ? L("授权未完成") : L("安装未完成")
                appendLog("=== \(failLabel)：\(installError ?? "") ===")
            }
        }
    }

    private func updateItemProgress(_ value: Double) {
        itemProgress = max(itemProgress, min(1, value))
        if batchTotal > 1 {
            progress = min(1, (Double(batchIndex) + itemProgress) / Double(batchTotal))
        } else {
            progress = itemProgress
        }
    }

    private func finishBatch(runID: Int, token: CancelToken) {
        guard runID == activeRunID else { return }
        batchContinuation = nil
        isInstalling = false
        currentCancel = nil
        if batchReports.isEmpty {
            installError = (token.isCancelled || cancelRequested)
                ? L("已取消安装") : L("安装未完成，请查看日志了解详情。")
            failureFeedbackCount += 1
            appendLog("=== 批量安装结束：\(installError ?? "") ===")
            return
        }
        let successCount = batchReports.filter { $0.installed }.count
        let failedCount = batchReports.count - successCount
        installError = nil
        report = nil
        activeStage = .finished
        progress = 1
        if failedCount == 0 {
            stageMessage = L("全部成功")
            successFeedbackCount += 1
        } else {
            stageMessage = String(format: L("%d 个成功 · %d 个失败"), successCount, failedCount)
            failureFeedbackCount += 1
        }
        if token.isCancelled || cancelRequested {
            appendLog("批量安装已取消，剩余项目未安装")
        }
        appendLog("=== 批量安装完成：成功 \(successCount) 个，失败 \(failedCount) 个 ===")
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
        case .prepare: return L("设备连接完成")
        case .authorize: return L("授权同步完成")
        case .repackage: return L("IPA 已准备")
        case .upload: return L("上传完成")
        case .install: return L("安装完成")
        case .finished: return L("完成")
        }
    }

    /// Safety net for an engine return without a final `.finished` event.
    private func finishRun(runID: Int, token: CancelToken) {
        guard runID == activeRunID, isInstalling, !receivedFinished else { return }
        if batchTotal > 1 {
            if let continuation = batchContinuation {
                batchContinuation = nil
                continuation.resume()
            }
            return
        }
        isInstalling = false
        currentCancel = nil
        if token.isCancelled || cancelRequested {
            installError = L("已取消安装")
        } else {
            installError = L("安装未完成，请查看日志了解详情。")
        }
        failureFeedbackCount += 1
        appendLog("=== 安装结束：\(installError ?? "") ===")
    }

    private func makeConfiguration(skipAuthorization: Bool = false) -> InstallEngine.Configuration? {
        guard let data = pairingData, let kind = pairingKind else { return nil }
        let defaults = UserDefaults.standard
        let rawIP = (defaults.string(forKey: "peerIP") ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let rawLockdown = (defaults.string(forKey: "lockdownPort") ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let rawRemote = (defaults.string(forKey: "remotePairingPort") ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let rawSourceCredential = (defaults.string(forKey: "sourceFairPlayCredential") ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return InstallEngine.Configuration(
            pairingData: data,
            pairingKind: kind,
            peerIP: rawIP.isEmpty ? "10.7.0.1" : rawIP,
            lockdownPort: UInt16(rawLockdown) ?? 62078,
            remotePairingPort: UInt16(rawRemote) ?? 49152,
            skipAuthorization: skipAuthorization,
            sourceCredentialHex: rawSourceCredential.isEmpty ? nil : rawSourceCredential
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
