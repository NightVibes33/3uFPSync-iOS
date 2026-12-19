import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// Cross-thread cancellation flag shared between the UI and ProbeEngine.
final class CancelToken {
    private let lock = NSLock()
    private var cancelled = false
    func cancel() {
        lock.lock()
        cancelled = true
        lock.unlock()
    }
    var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelled
    }
}

@MainActor
final class ProbeModel: ObservableObject {
    struct RunConfig {
        let peerIP: String
        let lockdownPort: UInt16
        let remotePairingPort: UInt16
    }

    @Published var steps: [StepID: StepState] = [:]
    @Published var logLines: [String] = []
    @Published var isRunning = false
    @Published var pairingName: String?
    @Published var pairingKind: PairingKind?
    @Published var importError: String?

    private var pairingData: Data?
    private var lastRunConfig: RunConfig?
    private var currentCancel: CancelToken?
    private let pairingURL = FileManager.default
        .urls(for: .documentDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("pairing.plist")
    /// Pairing records are tiny plists; anything larger is a mis-picked file.
    private let maxPairingBytes = 256 * 1024

    init() {
        if let data = try? Data(contentsOf: pairingURL),
           let kind = ProbeEngine.detectKind(data: data) {
            pairingData = data
            pairingKind = kind
            pairingName = "已保存的配对文件"
            excludePairingFromBackup()
        }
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

    var verdict: (title: String, detail: String, symbol: String, color: Color) {
        if isRunning {
            return ("正在检测", "隧道 → 设备信息 → 3u step2 → ATC 原始流 → AFC 只读",
                    "arrow.triangle.2.circlepath", Theme.accent)
        }
        if case .passed = steps[.atc] {
            return ("ATC 原始流通了", "已读启动消息并收到 ReadyForSync，AFC 只读结果见步骤",
                    "checkmark.seal.fill", Theme.accent)
        }
        if steps.values.contains(where: { if case .failed = $0 { return true }; return false }) {
            return ("还没通", "看下面哪一步停住，日志里有确切原因",
                    "exclamationmark.triangle.fill", Theme.amber)
        }
        return ("探针版", "5 步只读验证 ATC / 3u step2 / AFC，不写授权、不装 App",
                "key.fill", Theme.accent)
    }

    var passedCount: Int {
        steps.values.filter { if case .passed = $0 { return true }; return false }.count
    }

    var atcPassed: Bool {
        if case .passed = steps[.atc] { return true }
        return false
    }

    func importPairing(from url: URL) {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        do {
            let values = try url.resourceValues(forKeys: [.fileSizeKey])
            if let size = values.fileSize, size > maxPairingBytes {
                importError = "文件太大（\(size) 字节），不像配对文件"
                return
            }
            let data = try Data(contentsOf: url)
            guard data.count <= maxPairingBytes else {
                importError = "文件太大（\(data.count) 字节），不像配对文件"
                return
            }
            guard let kind = ProbeEngine.detectKind(data: data) else {
                importError = "这个文件不是配对文件（远程配对和传统配对的字段都没有）"
                return
            }
            try savePairing(data)
            pairingData = data
            pairingKind = kind
            pairingName = url.lastPathComponent
            importError = nil
            steps = [:]
            appendLog("imported pairing file \(url.lastPathComponent) kind=\(kind) bytes=\(data.count)")
        } catch {
            importError = "读取失败：\(error.localizedDescription)"
        }
    }

    /// Adopt a record produced by wireless self-pairing: same validation,
    /// same file, same detection chain as an imported pairing file.
    func adoptWirelessPairing(_ data: Data) {
        guard let kind = ProbeEngine.detectKind(data: data) else {
            importError = "无线配对拿到的记录不是可识别的配对文件"
            appendLog("wireless pairing record rejected: unrecognized shape, \(data.count) bytes")
            return
        }
        do {
            try savePairing(data)
        } catch {
            importError = "配对记录保存失败：\(error.localizedDescription)"
            return
        }
        pairingData = data
        pairingKind = kind
        pairingName = "无线配对记录"
        importError = nil
        steps = [:]
        appendLog("wireless pairing record adopted kind=\(kind) bytes=\(data.count)")
    }

    func clearPairing() {
        try? FileManager.default.removeItem(at: pairingURL)
        pairingData = nil
        pairingKind = nil
        pairingName = nil
        steps = [:]
        appendLog("pairing record cleared")
    }

    func run(peerIP: String, lockdownPort: UInt16, remotePairingPort: UInt16) {
        guard let pairingData, let pairingKind, !isRunning else { return }
        isRunning = true
        steps = [:]
        let token = CancelToken()
        currentCancel = token
        lastRunConfig = RunConfig(peerIP: peerIP, lockdownPort: lockdownPort,
                                  remotePairingPort: remotePairingPort)
        appendLog("=== probe start \(kindLabel) peer=\(peerIP):\(lockdownPort) "
            + "remotePairingPort=\(remotePairingPort) ===")
        DispatchQueue.global(qos: .userInitiated).async {
            ProbeEngine.run(pairingData: pairingData, kind: pairingKind, peerIP: peerIP,
                            lockdownPort: lockdownPort, remotePairingPort: remotePairingPort,
                            shouldCancel: { token.isCancelled },
                            emit: { event in
                                Task { @MainActor in self.steps[event.step] = event.state }
                            },
                            log: { line in
                                Task { @MainActor in self.appendLog(line) }
                            })
            Task { @MainActor in
                self.isRunning = false
                self.currentCancel = nil
                self.appendLog("=== probe finished ===")
            }
        }
    }

    func cancel() {
        guard isRunning else { return }
        currentCancel?.cancel()
        appendLog("=== cancel requested ===")
    }

    func appendLog(_ line: String) {
        let stamp = DateFormatter.localizedString(from: Date(), dateStyle: .none, timeStyle: .medium)
        logLines.append("[\(stamp)] \(line)")
    }

    var logText: String { logLines.joined(separator: "\n") }

    // MARK: - Log export (txt with version / system / pairing header)

    private var kindLabel: String {
        if let pairingKind { return "配对方式=\(pairingKind.rawValue)" }
        return "配对方式=未配对"
    }

    private var appVersionText: String {
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?"
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"
        return "\(version)(\(build))"
    }

    /// Plain-text export with a header so a pasted log is self-describing.
    func exportLogText() -> String {
        let device = UIDevice.current
        var header: [String] = []
        header.append("3uFPSync-iOS 探针日志")
        header.append("App 版本: \(appVersionText)")
        header.append("系统: \(device.systemName) \(device.systemVersion) "
            + "(\(ProcessInfo.processInfo.operatingSystemVersionString))")
        header.append("设备: \(device.model)")
        header.append("配对方式: \(pairingKind?.rawValue ?? "未配对")"
            + (pairingName.map { "（\($0)）" } ?? ""))
        if let config = lastRunConfig {
            header.append("隧道: 对端 \(config.peerIP)，lockdown 端口 \(config.lockdownPort)，"
                + "远程配对端口 \(config.remotePairingPort)")
        }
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

struct ContentView: View {
    @StateObject private var model = ProbeModel()
    @StateObject private var wireless = WirelessPairing()
    @StateObject private var loopback = LoopbackTunnel()
    @AppStorage("peerIP") private var peerIP = "10.7.0.1"
    @AppStorage("lockdownPort") private var lockdownPort = "62078"
    @AppStorage("remotePairingPort") private var remotePairingPort = "49152"
    @State private var showImporter = false
    @State private var showLog = false
    @State private var logFileURL: URL?
    @State private var copiedTip = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var versionText: String {
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1.0.0"
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "1"
        return "\(version)(\(build))"
    }

    private var loopbackTint: Color {
        switch loopback.status {
        case .connected: return Theme.accent
        case .connecting, .reasserting: return Theme.amber
        case .disconnecting: return Theme.amber
        default: return loopback.lastError == nil ? Color.secondary : Theme.danger
        }
    }

    private var loopbackSubtitle: String {
        guard loopback.isAvailable else {
            return "这个构建没有内置隧道扩展，请继续用 LocalDevVPN / StikDebug 等外部回环"
        }
        if let error = loopback.lastError { return error }
        switch loopback.status {
        case .connected:
            return "10.7.0.1 已反射到本机 10.7.1.1，不用再开外部回环 App"
        case .connecting, .reasserting:
            return "正在建立隧道，首次使用需要在系统弹窗里允许 VPN 配置"
        case .disconnecting:
            return "正在关闭内置回环"
        case .disconnected:
            return "打开后由 App 自带隧道接管 10.7.0.1，无需外部回环 App"
        case .invalid:
            return "打开会创建 VPN 配置并请求允许；签名需要带 Network Extension 权限"
        @unknown default:
            return "状态未知"
        }
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    hero
                    stepsCard
                    pairingCard
                    loopbackCard
                    logCard
                    Text("3uFPSync-iOS 探针版 \(versionText) · 5 步只读验证，不写授权")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .center)
                        .padding(.top, 4)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
            }
            .scrollDismissesKeyboard(.interactively)
            .background(LabBackground())
            .navigationTitle("3uFPSync-iOS")
            .navigationBarTitleDisplayMode(.inline)
            .onAppear {
                wireless.onPaired = { data in model.adoptWirelessPairing(data) }
                wireless.log = { line in model.appendLog(line) }
                loopback.refresh()
            }
            .fileImporter(isPresented: $showImporter, allowedContentTypes: [.propertyList, .data]) { result in
                if case .success(let url) = result { model.importPairing(from: url) }
            }
            .sheet(isPresented: $showLog) { logSheet }
            .alert("导入失败", isPresented: Binding(
                get: { model.importError != nil },
                set: { if !$0 { model.importError = nil } }
            )) {
                Button("好", role: .cancel) { model.importError = nil }
                    .buttonStyle(PressableStyle())
            } message: {
                Text(model.importError ?? "")
            }
            .sensoryFeedback(.selection, trigger: loopback.isOn)
            .sensoryFeedback(.success, trigger: model.atcPassed)
        }
    }

    // MARK: - Hero

    private var hero: some View {
        let verdict = model.verdict
        return Card {
            VStack(spacing: 16) {
                HStack(spacing: 8) {
                    StatusChip(text: loopback.isAvailable ? loopback.statusTitle : "无内置回环",
                               symbol: loopback.statusSymbol,
                               tint: loopbackTint)
                    if let kind = model.pairingKind {
                        StatusChip(text: kind.rawValue, symbol: "key.fill", tint: Theme.accent)
                    }
                    Spacer(minLength: 0)
                }

                ZStack {
                    Circle()
                        .stroke(Color.primary.opacity(0.06), lineWidth: 1)
                    ForEach(0..<36, id: \.self) { tick in
                        Capsule()
                            .fill(Color.primary.opacity(tick % 3 == 0 ? 0.18 : 0.08))
                            .frame(width: 1.5, height: tick % 3 == 0 ? 7 : 4)
                            .offset(y: -70)
                            .rotationEffect(.degrees(Double(tick) * 10))
                    }
                    Circle()
                        .trim(from: 0.08, to: 0.62)
                        .stroke(Theme.amber, style: StrokeStyle(lineWidth: 9, lineCap: .round))
                        .rotationEffect(.degrees(-90))
                    Circle()
                        .trim(from: 0.58, to: 1.08)
                        .stroke(Theme.accent, style: StrokeStyle(lineWidth: 9, lineCap: .round))
                        .rotationEffect(.degrees(-90))
                    Image(systemName: verdict.symbol)
                        .font(.system(size: 42, weight: .semibold))
                        .foregroundStyle(verdict.color)
                        .contentTransition(.symbolEffect(.replace))
                }
                .frame(width: 152, height: 152)
                .accessibilityHidden(true)

                VStack(spacing: 4) {
                    Text(verdict.title)
                        .font(.title2.weight(.semibold))
                        .multilineTextAlignment(.center)
                    Text(verdict.detail)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }

                primaryButton
            }
            .frame(maxWidth: .infinity)
        }
    }

    @ViewBuilder
    private var primaryButton: some View {
        let running = model.isRunning
        let tint = running ? Theme.danger : Theme.accent
        let label = Label(running ? "停止检测" : "开始检测",
                          systemImage: running ? "stop.fill" : "play.fill")
            .font(.headline)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 6)
            .contentShape(Rectangle())
        let disabled = !running && model.pairingKind == nil
        let dimmed = !running && model.pairingKind == nil
        if #available(iOS 26.0, *) {
            Button {
                if running { model.cancel() } else { startProbe() }
            } label: { label }
                .buttonStyle(.glassProminent)
                .tint(tint)
                .disabled(disabled)
                .opacity(dimmed ? 0.5 : 1)
        } else {
            Button {
                if running { model.cancel() } else { startProbe() }
            } label: { label }
                .buttonStyle(PressableStyle())
                .foregroundStyle(.white)
                .background(tint,
                            in: RoundedRectangle(cornerRadius: Theme.rowRadius, style: .continuous))
                .disabled(disabled)
                .opacity(dimmed ? 0.5 : 1)
        }
    }

    private func startProbe() {
        model.run(peerIP: peerIP.trimmingCharacters(in: .whitespaces),
                  lockdownPort: UInt16(lockdownPort) ?? 62078,
                  remotePairingPort: UInt16(remotePairingPort) ?? 49152)
    }

    // MARK: - Signal path (5 steps)

    private var stepsCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    SectionLabel(text: "检测路径")
                    Spacer()
                    Text("\(model.passedCount)/\(StepID.allCases.count)")
                        .font(.caption.weight(.semibold).monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(Array(StepID.allCases.enumerated()), id: \.element) { index, step in
                        stepRow(step, index: index, isLast: index == StepID.allCases.count - 1)
                    }
                }
            }
        }
    }

    private func stepRow(_ step: StepID, index: Int, isLast: Bool) -> some View {
        let state = model.steps[step] ?? .pending
        let tint = stateTint(state)
        return HStack(alignment: .top, spacing: 12) {
            VStack(spacing: 0) {
                stepNode(index: index, state: state)
                    .frame(width: 28, height: 28)
                if !isLast {
                    Rectangle()
                        .fill(tint.opacity(state == .pending ? 0.18 : 0.45))
                        .frame(width: 2)
                        .frame(maxHeight: .infinity)
                        .animation(reduceMotion ? nil : .easeInOut(duration: 0.3), value: state)
                }
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(step.title)
                    .font(.body.weight(.medium))
                Text(stepDetail(step, state))
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(.bottom, isLast ? 0 : 18)
            Spacer(minLength: 0)
        }
        .wholeFrameTappable()
        .accessibilityElement(children: .combine)
    }

    private func stateTint(_ state: StepState) -> Color {
        switch state {
        case .pending: return .secondary
        case .running: return Theme.accent
        case .passed: return Theme.accent
        case .failed: return Theme.danger
        case .skipped: return Theme.amber
        }
    }

    @ViewBuilder
    private func stepNode(index: Int, state: StepState) -> some View {
        let tint = stateTint(state)
        ZStack {
            Circle()
                .fill(tint.opacity(state == .pending ? 0.06 : 0.14))
            Circle()
                .strokeBorder(tint.opacity(state == .pending ? 0.25 : 0.55), lineWidth: 1)
            switch state {
            case .pending:
                Text("\(index + 1)")
                    .font(.caption.weight(.semibold).monospacedDigit())
                    .foregroundStyle(.secondary)
            case .running:
                ProgressView()
                    .controlSize(.mini)
            case .passed:
                Image(systemName: "checkmark")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(tint)
            case .failed:
                Image(systemName: "xmark")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(tint)
            case .skipped:
                Image(systemName: "minus")
                    .font(.caption.weight(.bold))
                    .foregroundStyle(tint)
            }
        }
    }

    private func stepDetail(_ step: StepID, _ state: StepState) -> String {
        switch state {
        case .pending: return step.hint
        case .running: return "进行中"
        case .passed(let detail), .failed(let detail), .skipped(let detail): return detail
        }
    }

    // MARK: - Pairing

    private var pairingCard: some View {
        Card {
            VStack(spacing: 0) {
                HStack {
                    SectionLabel(text: "配对方式")
                    Spacer()
                }
                .padding(.bottom, 12)
                wirelessRow
                Divider().padding(.vertical, 12)
                Button { showImporter = true } label: {
                    HStack(spacing: 12) {
                        IconTile(symbol: "doc.badge.key.fill")
                        VStack(alignment: .leading, spacing: 2) {
                            Text(model.pairingName ?? "导入配对文件")
                                .font(.body.weight(.medium))
                                .foregroundStyle(.primary)
                            Text(model.pairingKind.map { "\($0.rawValue)文件，点按可更换" }
                                 ?? "从文件 App 选择配对文件")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.footnote.weight(.semibold))
                            .foregroundStyle(.tertiary)
                    }
                    .wholeFrameTappable()
                }
                .buttonStyle(PressableStyle())
                if model.pairingKind != nil {
                    Divider().padding(.vertical, 12)
                    Button(role: .destructive) {
                        wireless.reset()
                        model.clearPairing()
                    } label: {
                        HStack(spacing: 12) {
                            IconTile(symbol: "trash", tint: Theme.danger)
                            Text("清除配对记录")
                                .font(.body.weight(.medium))
                            Spacer()
                        }
                        .wholeFrameTappable()
                    }
                    .buttonStyle(PressableStyle())
                }
            }
        }
    }

    @ViewBuilder
    private var wirelessRow: some View {
        if !WirelessPairing.isSupported {
            HStack(spacing: 12) {
                IconTile(symbol: "wifi.slash", tint: .secondary)
                VStack(alignment: .leading, spacing: 2) {
                    Text("无线配对")
                        .font(.body.weight(.medium))
                        .foregroundStyle(.secondary)
                    Text(WirelessPairing.unsupportedHint)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 0)
            }
            .wholeFrameTappable()
        } else if wireless.isRunning {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 12) {
                    ProgressView().frame(width: 36, height: 36)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("正在等待设备连接")
                            .font(.body.weight(.medium))
                        Text("去设置 → 隐私与安全性 → 开发者模式，点「\(WirelessPairing.displayName)」配对；配对码也会显示在灵动岛上")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 0)
                }
                .wholeFrameTappable()
                if let pin = wireless.pin {
                    HStack(spacing: 10) {
                        Image(systemName: "number")
                            .font(.body.weight(.semibold))
                            .foregroundStyle(Theme.accent)
                        Text("配对码")
                            .font(.subheadline.weight(.medium))
                        Spacer()
                        Text(pin)
                            .font(.title2.weight(.bold).monospacedDigit())
                            .contentTransition(.numericText())
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 10)
                    .background(Theme.field,
                                in: RoundedRectangle(cornerRadius: Theme.rowRadius, style: .continuous))
                }
                Button(role: .destructive) { wireless.cancel() } label: {
                    Text("取消配对")
                        .font(.subheadline.weight(.medium))
                        .wholeFrameTappable()
                }
                .buttonStyle(PressableStyle())
            }
        } else {
            Button { wireless.start() } label: {
                HStack(spacing: 12) {
                    IconTile(symbol: "wifi")
                    VStack(alignment: .leading, spacing: 2) {
                        Text(model.pairingKind == nil ? "无线配对" : "重新无线配对")
                            .font(.body.weight(.medium))
                            .foregroundStyle(.primary)
                        Text(wirelessSubtitle)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer()
                    Image(systemName: "chevron.right")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(.tertiary)
                }
                .wholeFrameTappable()
            }
            .buttonStyle(PressableStyle())
        }
    }

    private var wirelessSubtitle: String {
        switch wireless.phase {
        case .paired:
            return "无线配对完成，记录已保存，可以直接开始检测"
        case .failed(let message):
            return "上次失败：\(message)，点按重试"
        case .idle, .advertising:
            return "不用电脑、不用配对文件，手机和自己配对（iOS 27）"
        }
    }

    // MARK: - Loopback + peer config

    private var loopbackCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    SectionLabel(text: "回环链路")
                    Spacer()
                    StatusChip(text: loopback.isAvailable ? loopback.statusTitle : "扩展缺失",
                               symbol: loopback.statusSymbol,
                               tint: loopbackTint)
                }

                HStack(spacing: 12) {
                    IconTile(symbol: "dot.radiowaves.left.and.right",
                             tint: loopback.isOn ? Theme.accent : Color.secondary)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("内置回环")
                            .font(.body.weight(.medium))
                        Text(loopbackSubtitle)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 8)
                    if loopback.isBusy {
                        ProgressView()
                            .controlSize(.small)
                    }
                    Toggle("内置回环", isOn: Binding(
                        get: { loopback.isOn },
                        set: { loopback.setEnabled($0) }
                    ))
                    .labelsHidden()
                    .tint(Theme.accent)
                    .disabled(!loopback.isAvailable || loopback.isBusy)
                    .accessibilityHint("开启后由 App 自带隧道把 10.7.0.1 反射到本机")
                }

                Divider()

                VStack(alignment: .leading, spacing: 10) {
                    SectionLabel(text: "对端与端口")
                    TextField("10.7.0.1", text: $peerIP)
                        .keyboardType(.numbersAndPunctuation)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .font(.body.monospaced())
                        .padding(12)
                        .background(Theme.field,
                                    in: RoundedRectangle(cornerRadius: Theme.rowRadius, style: .continuous))
                        .wholeFrameTappable()
                    HStack(spacing: 12) {
                        portField(title: "lockdown 端口", text: $lockdownPort, placeholder: "62078")
                        portField(title: "远程配对端口", text: $remotePairingPort, placeholder: "49152")
                    }
                    Text("内置回环使用默认对端 10.7.0.1；外部回环 App（LocalDevVPN、StikDebug 等）也可以继续用。改完自动保存")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    private func portField(title: String, text: Binding<String>, placeholder: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
            TextField(placeholder, text: text)
                .keyboardType(.numberPad)
                .autocorrectionDisabled()
                .font(.body.monospaced().monospacedDigit())
                .padding(12)
                .background(Theme.field,
                            in: RoundedRectangle(cornerRadius: Theme.rowRadius, style: .continuous))
                .wholeFrameTappable()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    // MARK: - Log

    private var logCard: some View {
        Card {
            Button { showLog = true } label: {
                HStack(spacing: 12) {
                    IconTile(symbol: "text.page.fill")
                    VStack(alignment: .leading, spacing: 2) {
                        Text("检测日志")
                            .font(.body.weight(.medium))
                            .foregroundStyle(.primary)
                        Text(model.logLines.isEmpty ? "还没有日志" : "点按查看、复制或导出 txt")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    if !model.logLines.isEmpty {
                        Text("\(model.logLines.count)")
                            .font(.caption.weight(.semibold).monospacedDigit())
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(Color.primary.opacity(0.06), in: Capsule())
                    }
                    Image(systemName: "chevron.right")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(.tertiary)
                }
                .wholeFrameTappable()
            }
            .buttonStyle(PressableStyle())
        }
    }

    private var logSheet: some View {
        NavigationStack {
            ScrollView {
                if model.logLines.isEmpty {
                    ContentUnavailableView("还没有日志",
                                           systemImage: "text.page",
                                           description: Text("完成一次检测后，这里会出现完整过程"))
                        .padding(.top, 24)
                } else {
                    Text(model.logText)
                        .font(.footnote.monospaced())
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                        .padding(16)
                }
            }
            .background(LabBackground())
            .onAppear { logFileURL = model.exportLogFileURL() }
            .onChange(of: model.logLines.count) { _, _ in
                logFileURL = model.exportLogFileURL()
            }
            .navigationTitle("检测日志")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("完成") { showLog = false }
                }
                ToolbarItemGroup(placement: .bottomBar) {
                    Button {
                        model.copyLog()
                        copiedTip = true
                        Task { @MainActor in
                            try? await Task.sleep(nanoseconds: 1_500_000_000)
                            copiedTip = false
                        }
                    } label: {
                        Label(copiedTip ? "已复制" : "复制日志",
                              systemImage: copiedTip ? "checkmark" : "doc.on.doc")
                    }
                    .disabled(model.logLines.isEmpty)

                    Spacer()

                    if let logFileURL {
                        ShareLink(item: logFileURL) {
                            Label("导出 txt", systemImage: "square.and.arrow.up")
                        }
                        .disabled(model.logLines.isEmpty)
                    }
                }
            }
            .sensoryFeedback(.selection, trigger: copiedTip)
        }
        .presentationDetents([.medium, .large])
    }
}
