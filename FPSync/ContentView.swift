import SwiftUI
import UIKit
import UniformTypeIdentifiers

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
    private let pairingURL = FileManager.default
        .urls(for: .documentDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("pairing.plist")

    init() {
        if let data = try? Data(contentsOf: pairingURL),
           let kind = ProbeEngine.detectKind(data: data) {
            pairingData = data
            pairingKind = kind
            pairingName = "已保存的配对文件"
        }
    }

    var verdict: (title: String, detail: String, symbol: String, color: Color) {
        if isRunning {
            return ("正在检测", "隧道 → 设备信息 → 3u step2 → ATC 原始流 → AFC 只读", "arrow.triangle.2.circlepath", Theme.accent)
        }
        if case .passed = steps[.atc] {
            return ("ATC 原始流通了", "已读启动消息并收到 ReadyForSync，AFC 只读结果见步骤", "checkmark.seal.fill", Theme.accent)
        }
        if steps.values.contains(where: { if case .failed = $0 { return true }; return false }) {
            return ("还没通", "看下面哪一步停住，日志里有确切原因", "exclamationmark.triangle.fill", Theme.amber)
        }
        return ("探针版", "5 步只读验证 ATC / 3u step2 / AFC，不写授权、不装 App", "key.fill", Theme.accent)
    }

    func importPairing(from url: URL) {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        do {
            let data = try Data(contentsOf: url)
            guard let kind = ProbeEngine.detectKind(data: data) else {
                importError = "这个文件不是配对文件（远程配对和传统配对的字段都没有）"
                return
            }
            try data.write(to: pairingURL, options: .atomic)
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
            try data.write(to: pairingURL, options: .atomic)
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
        lastRunConfig = RunConfig(peerIP: peerIP, lockdownPort: lockdownPort,
                                  remotePairingPort: remotePairingPort)
        appendLog("=== probe start \(kindLabel) peer=\(peerIP):\(lockdownPort) "
            + "remotePairingPort=\(remotePairingPort) ===")
        DispatchQueue.global(qos: .userInitiated).async {
            ProbeEngine.run(pairingData: pairingData, kind: pairingKind, peerIP: peerIP,
                            lockdownPort: lockdownPort, remotePairingPort: remotePairingPort,
                            emit: { event in
                                Task { @MainActor in self.steps[event.step] = event.state }
                            },
                            log: { line in
                                Task { @MainActor in self.appendLog(line) }
                            })
            Task { @MainActor in
                self.isRunning = false
                self.appendLog("=== probe finished ===")
            }
        }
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
        header.append("FPSync 探针日志")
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
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("FPSync-log.txt")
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

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    hero
                    stepsCard
                    pairingCard
                    tunnelCard
                    logCard
                    Text("FPSync 探针版 \(versionText) · 5 步只读验证，不写授权")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .center)
                        .padding(.top, 4)
                }
                .padding(16)
            }
            .background(Color(.systemGroupedBackground))
            .navigationTitle("FPSync 探针")
            .onAppear {
                wireless.onPaired = { data in model.adoptWirelessPairing(data) }
                wireless.log = { line in model.appendLog(line) }
            }
            .fileImporter(isPresented: $showImporter, allowedContentTypes: [.data, .item]) { result in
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
        }
    }

    // MARK: - Hero (the one rich moment: status ring + key)

    private var hero: some View {
        let verdict = model.verdict
        return Card {
            VStack(spacing: 14) {
                ZStack {
                    Circle()
                        .trim(from: 0.08, to: 0.62)
                        .stroke(Theme.amber, style: StrokeStyle(lineWidth: 10, lineCap: .round))
                        .rotationEffect(.degrees(-90))
                    Circle()
                        .trim(from: 0.58, to: 1.08)
                        .stroke(Theme.accent, style: StrokeStyle(lineWidth: 10, lineCap: .round))
                        .rotationEffect(.degrees(-90))
                    Image(systemName: verdict.symbol)
                        .font(.system(size: 44, weight: .semibold))
                        .foregroundStyle(verdict.color)
                        .contentTransition(.symbolEffect(.replace))
                }
                .frame(width: 128, height: 128)
                .padding(.top, 8)

                VStack(spacing: 4) {
                    Text(verdict.title)
                        .font(.title2.weight(.semibold))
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
        let label = Label(model.isRunning ? "检测中" : "开始检测",
                          systemImage: model.isRunning ? "hourglass" : "play.fill")
            .font(.headline)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 6)
            .contentShape(Rectangle())
        Button {
            model.run(peerIP: peerIP.trimmingCharacters(in: .whitespaces),
                      lockdownPort: UInt16(lockdownPort) ?? 62078,
                      remotePairingPort: UInt16(remotePairingPort) ?? 49152)
        } label: { label }
            .buttonStyle(PressableStyle())
            .disabled(model.pairingKind == nil || model.isRunning)
            .opacity(model.pairingKind == nil ? 0.45 : 1)
            .background(primaryBackground)
            .foregroundStyle(.white)
            .clipShape(RoundedRectangle(cornerRadius: Theme.rowRadius, style: .continuous))
            .animation(reduceMotion ? nil : .spring(duration: 0.4, bounce: 0), value: model.isRunning)
    }

    @ViewBuilder
    private var primaryBackground: some View {
        if #available(iOS 26.0, *) {
            Color.clear.glassEffect(.regular.tint(Theme.accent).interactive(),
                                    in: RoundedRectangle(cornerRadius: Theme.rowRadius, style: .continuous))
        } else {
            Theme.accent
        }
    }

    // MARK: - Steps (signature: connected dot line)

    private var stepsCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 0) {
                Text("检测步骤")
                    .font(.headline)
                    .padding(.bottom, 12)
                ForEach(Array(StepID.allCases.enumerated()), id: \.element) { index, step in
                    stepRow(step, isLast: index == StepID.allCases.count - 1)
                }
            }
        }
    }

    private func stepRow(_ step: StepID, isLast: Bool) -> some View {
        let state = model.steps[step] ?? .pending
        return HStack(alignment: .top, spacing: 12) {
            VStack(spacing: 0) {
                stepIcon(state)
                    .frame(width: 28, height: 28)
                if !isLast {
                    Rectangle()
                        .fill(Color.secondary.opacity(0.25))
                        .frame(width: 2)
                        .frame(maxHeight: .infinity)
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
            .padding(.bottom, isLast ? 0 : 16)
            Spacer(minLength: 0)
        }
        .wholeFrameTappable()
    }

    private func stepDetail(_ step: StepID, _ state: StepState) -> String {
        switch state {
        case .pending: return step.hint
        case .running: return "进行中"
        case .passed(let detail), .failed(let detail), .skipped(let detail): return detail
        }
    }

    @ViewBuilder
    private func stepIcon(_ state: StepState) -> some View {
        switch state {
        case .pending:
            Image(systemName: "circle").foregroundStyle(.secondary)
        case .running:
            ProgressView()
        case .passed:
            Image(systemName: "checkmark.circle.fill").foregroundStyle(Theme.accent)
        case .failed:
            Image(systemName: "xmark.circle.fill").foregroundStyle(.red)
        case .skipped:
            Image(systemName: "minus.circle.fill").foregroundStyle(Theme.amber)
        }
    }

    // MARK: - Pairing / tunnel / log rows (whole frame tappable)

    private var pairingCard: some View {
        Card {
            VStack(spacing: 0) {
                wirelessRow
                Divider().padding(.vertical, 12)
                Button { showImporter = true } label: {
                    HStack(spacing: 12) {
                        Image(systemName: "doc.badge.key.fill")
                            .font(.title3)
                            .foregroundStyle(Theme.accent)
                            .frame(width: 32)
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
                            Image(systemName: "trash")
                                .font(.title3)
                                .frame(width: 32)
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
                Image(systemName: "wifi.slash")
                    .font(.title3)
                    .foregroundStyle(.secondary)
                    .frame(width: 32)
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
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 12) {
                    ProgressView().frame(width: 32)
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
                    HStack(spacing: 12) {
                        Image(systemName: "number")
                            .font(.title3)
                            .foregroundStyle(Theme.accent)
                            .frame(width: 32)
                        Text("配对码")
                            .font(.body.weight(.medium))
                        Spacer()
                        Text(pin)
                            .font(.title2.weight(.bold).monospacedDigit())
                    }
                    .wholeFrameTappable()
                }
                Button(role: .destructive) { wireless.cancel() } label: {
                    Text("取消配对")
                        .font(.body.weight(.medium))
                        .wholeFrameTappable()
                }
                .buttonStyle(PressableStyle())
            }
        } else {
            Button { wireless.start() } label: {
                HStack(spacing: 12) {
                    Image(systemName: "wifi")
                        .font(.title3)
                        .foregroundStyle(Theme.accent)
                        .frame(width: 32)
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

    private var tunnelCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 12) {
                    Image(systemName: "network")
                        .font(.title3)
                        .foregroundStyle(Theme.accent)
                        .frame(width: 32)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("回环隧道对端")
                            .font(.body.weight(.medium))
                        Text("LocalDevVPN、StikDebug 等同类回环方案都可以，只认地址端口通不通")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
                .wholeFrameTappable()
                TextField("10.7.0.1", text: $peerIP)
                    .keyboardType(.numbersAndPunctuation)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .font(.body.monospaced())
                    .padding(12)
                    .background(Color(.tertiarySystemGroupedBackground),
                                in: RoundedRectangle(cornerRadius: Theme.rowRadius, style: .continuous))
                    .wholeFrameTappable()
                HStack(spacing: 12) {
                    portField(title: "lockdown 端口", text: $lockdownPort)
                    portField(title: "远程配对端口", text: $remotePairingPort)
                }
                Text("默认对端 10.7.0.1、lockdown 端口 62078、远程配对端口 49152，改完会自动保存")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func portField(title: String, text: Binding<String>) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(.subheadline)
                .foregroundStyle(.secondary)
            TextField("62078", text: text)
                .keyboardType(.numberPad)
                .autocorrectionDisabled()
                .font(.body.monospaced())
                .padding(12)
                .background(Color(.tertiarySystemGroupedBackground),
                            in: RoundedRectangle(cornerRadius: Theme.rowRadius, style: .continuous))
                .wholeFrameTappable()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var logCard: some View {
        Card {
            Button { showLog = true } label: {
                HStack(spacing: 12) {
                    Image(systemName: "text.page.fill")
                        .font(.title3)
                        .foregroundStyle(Theme.accent)
                        .frame(width: 32)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("检测日志")
                            .font(.body.weight(.medium))
                            .foregroundStyle(.primary)
                        Text(model.logLines.isEmpty ? "还没有日志" : "\(model.logLines.count) 行，点按查看和分享")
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
        }
    }

    private var logSheet: some View {
        NavigationStack {
            ScrollView {
                if model.logLines.isEmpty {
                    Text("还没有日志")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(16)
                } else {
                    Text(model.logText)
                        .font(.footnote.monospaced())
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .textSelection(.enabled)
                        .padding(16)
                }
            }
            .safeAreaInset(edge: .bottom) {
                logActions
            }
            .navigationTitle("检测日志")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("完成") { showLog = false }
                        .buttonStyle(PressableStyle())
                }
            }
            .onAppear { logFileURL = model.exportLogFileURL() }
        }
        .presentationDetents([.medium, .large])
    }

    private var logActions: some View {
        HStack(spacing: 12) {
            Button {
                model.copyLog()
                copiedTip = true
                Task { @MainActor in
                    try? await Task.sleep(nanoseconds: 1_500_000_000)
                    copiedTip = false
                }
            } label: {
                Label(copiedTip ? "已复制" : "复制日志", systemImage: copiedTip ? "checkmark" : "doc.on.doc")
                    .font(.subheadline.weight(.medium))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 10)
            }
            .buttonStyle(PressableStyle())
            .disabled(model.logLines.isEmpty)
            .opacity(model.logLines.isEmpty ? 0.4 : 1)

            if let logFileURL {
                ShareLink(item: logFileURL) {
                    Label("导出 txt", systemImage: "square.and.arrow.up")
                        .font(.subheadline.weight(.medium))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                }
                .buttonStyle(PressableStyle())
                .disabled(model.logLines.isEmpty)
                .opacity(model.logLines.isEmpty ? 0.4 : 1)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(.bar)
        .onChange(of: model.logLines.count) { _, _ in
            logFileURL = model.exportLogFileURL()
        }
    }
}
