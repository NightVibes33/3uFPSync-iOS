import UIKit
import UniformTypeIdentifiers

/// Share-sheet target: receives shared `.ipa` files, copies them into the App
/// Group library, then opens 3uFPSync-iOS via its URL scheme so the app can
/// show and install them automatically.
final class ShareViewController: UIViewController {
    private let titleLabel = UILabel()
    private let detailLabel = UILabel()
    private let spinner = UIActivityIndicatorView(style: .medium)
    private let doneButton = UIButton(type: .system)
    private var importedCount = 0
    private var failedCount = 0
    private var didComplete = false
    private var pendingFiles: [(name: String, url: URL)] = []
    private var localServer: LocalIPAServer?

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground
        titleLabel.text = "导入到 3uFPSync-iOS"
        titleLabel.font = .preferredFont(forTextStyle: .headline)
        titleLabel.textAlignment = .center
        titleLabel.numberOfLines = 0
        detailLabel.text = "正在读取分享的 IPA…"
        detailLabel.font = .preferredFont(forTextStyle: .subheadline)
        detailLabel.textColor = .secondaryLabel
        detailLabel.textAlignment = .center
        detailLabel.numberOfLines = 0
        doneButton.setTitle("完成", for: .normal)
        doneButton.titleLabel?.font = .preferredFont(forTextStyle: .headline)
        doneButton.addTarget(self, action: #selector(finish), for: .touchUpInside)
        doneButton.isHidden = true

        let stack = UIStackView(arrangedSubviews: [titleLabel, spinner, detailLabel, doneButton])
        stack.axis = .vertical
        stack.spacing = 16
        stack.alignment = .center
        stack.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.centerYAnchor.constraint(equalTo: view.centerYAnchor),
            stack.leadingAnchor.constraint(equalTo: view.leadingAnchor, constant: 28),
            stack.trailingAnchor.constraint(equalTo: view.trailingAnchor, constant: -28),
        ])
        spinner.startAnimating()
        importAttachments()
    }

    private var fileProviders: [NSItemProvider] {
        let items = (extensionContext?.inputItems as? [NSExtensionItem]) ?? []
        return items.flatMap { $0.attachments ?? [] }
    }

    private func importAttachments() {
        let providers = fileProviders
        guard !providers.isEmpty else {
            finishImport()
            return
        }
        DispatchQueue.global(qos: .userInitiated).async {
            for provider in providers {
                let semaphore = DispatchSemaphore(value: 0)
                let typeIdentifier = Self.preferredTypeIdentifier(for: provider)
                Self.loadFileURL(for: provider, typeIdentifier: typeIdentifier) { url, suggestedName in
                    defer { semaphore.signal() }
                    guard let url else {
                        DispatchQueue.main.async { self.failedCount += 1 }
                        return
                    }
                    let name = Self.ipaName(from: suggestedName ?? url.lastPathComponent)
                    let tmp = FileManager.default.temporaryDirectory
                        .appendingPathComponent("share-\(UUID().uuidString).ipa")
                    do {
                        try FileManager.default.copyItem(at: url, to: tmp)
                        if ImportedIPAStore.containerURL != nil {
                            do {
                                _ = try ImportedIPAStore.importFile(from: tmp, originalName: name)
                                try? FileManager.default.removeItem(at: tmp)
                                DispatchQueue.main.async { self.importedCount += 1 }
                                return
                            } catch {
                                // fall through to pasteboard handoff
                            }
                        }
                        DispatchQueue.main.async {
                            self.pendingFiles.append((name: name, url: tmp))
                            self.importedCount += 1
                        }
                    } catch {
                        try? FileManager.default.removeItem(at: tmp)
                        DispatchQueue.main.async { self.failedCount += 1 }
                    }
                }
                _ = semaphore.wait(timeout: .now() + 30)
            }
            DispatchQueue.main.async {
                if !self.pendingFiles.isEmpty {
                    self.startLocalTransfer()
                } else {
                    self.finishImport()
                }
            }
        }
    }

    private static func ipaName(from name: String) -> String {
        if name.lowercased().hasSuffix(".ipa") { return name }
        return name + ".ipa"
    }

    private static func preferredTypeIdentifier(for provider: NSItemProvider) -> String {
        let identifiers = provider.registeredTypeIdentifiers
        if let ipa = UTType(filenameExtension: "ipa", conformingTo: .data),
           identifiers.contains(ipa.identifier) {
            return ipa.identifier
        }
        if identifiers.contains(UTType.data.identifier) {
            return UTType.data.identifier
        }
        if let data = identifiers.first(where: { $0 != UTType.item.identifier }) {
            return data
        }
        return identifiers.first ?? UTType.data.identifier
    }

    /// Prefer `loadItem` (returns a URL or Data for Files / third-party
    /// providers), falling back to `loadFileRepresentation` when needed.
    private static func loadFileURL(for provider: NSItemProvider,
                                    typeIdentifier: String,
                                    completion: @escaping (URL?, String?) -> Void) {
        provider.loadItem(forTypeIdentifier: typeIdentifier, options: nil) { item, _ in
            if let url = item as? URL {
                Self.copySecurityScoped(url, completion: completion, suggestedName: provider.suggestedName)
                return
            }
            if let nsURL = item as? NSURL {
                Self.copySecurityScoped(nsURL as URL, completion: completion, suggestedName: provider.suggestedName)
                return
            }
            if let data = item as? Data {
                let tmp = FileManager.default.temporaryDirectory
                    .appendingPathComponent("share-data-\(UUID().uuidString).ipa")
                do {
                    try data.write(to: tmp, options: .atomic)
                    completion(tmp, provider.suggestedName)
                } catch {
                    completion(nil, nil)
                }
                return
            }
            provider.loadFileRepresentation(forTypeIdentifier: typeIdentifier) { url, _ in
                guard let url else {
                    completion(nil, nil)
                    return
                }
                let tmp = FileManager.default.temporaryDirectory
                    .appendingPathComponent("share-file-\(UUID().uuidString).ipa")
                do {
                    try FileManager.default.copyItem(at: url, to: tmp)
                    completion(tmp, provider.suggestedName ?? url.lastPathComponent)
                } catch {
                    completion(nil, nil)
                }
            }
        }
    }

    private static func copySecurityScoped(_ url: URL,
                                          completion: @escaping (URL?, String?) -> Void,
                                          suggestedName: String?) {
        let didAccess = url.startAccessingSecurityScopedResource()
        defer { if didAccess { url.stopAccessingSecurityScopedResource() } }
        let tmp = FileManager.default.temporaryDirectory
            .appendingPathComponent("share-url-\(UUID().uuidString).ipa")
        do {
            try FileManager.default.copyItem(at: url, to: tmp)
            completion(tmp, suggestedName ?? url.lastPathComponent)
        } catch {
            completion(nil, nil)
        }
    }

    /// App Group is unavailable: serve the files on 127.0.0.1 and open the
    /// main app with `3ufpsync://receive?port=...`. The extension stays alive
    /// until the app finishes streaming the files (or the 15s timeout fires).
    private func startLocalTransfer() {
        spinner.stopAnimating()
        titleLabel.text = "正在传给 3uFPSync-iOS"
        detailLabel.text = "共 \(importedCount) 个 IPA，请稍候…"
        let server = LocalIPAServer(files: pendingFiles)
        server.onFinish = { [weak self] in
            guard let self else { return }
            for file in self.pendingFiles { try? FileManager.default.removeItem(at: file.url) }
            self.pendingFiles.removeAll()
            self.localServer = nil
            self.complete()
        }
        guard let port = server.start() else {
            titleLabel.text = "传输失败"
            detailLabel.text = "无法建立本地传输，请重试。"
            doneButton.isHidden = false
            return
        }
        localServer = server
        guard let url = URL(string: "3ufpsync://receive?port=\(port)") else {
            complete()
            return
        }
        openContainingApp(url, waitForTransfer: true)
    }

    private func finishImport() {
        spinner.stopAnimating()
        doneButton.isHidden = true
        if importedCount > 0 {
            titleLabel.text = "已导入 3uFPSync-iOS"
            detailLabel.text = "共 \(importedCount) 个 IPA，正在打开 3uFPSync-iOS…"
            openContainingApp(URL(string: "3ufpsync://import")!, waitForTransfer: false)
        } else {
            titleLabel.text = "没有可导入的 IPA"
            detailLabel.text = failedCount > 0
                ? "读取到 \(failedCount) 个附件，但无法读取为 IPA；请确认分享的是 .ipa 文件。"
                : "请选择 .ipa 文件后重试。"
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) { [weak self] in
                self?.complete()
            }
        }
    }

    /// Jump straight into the host app; the app reloads the shared IPA
    /// library on open and auto-selects the newly imported files.
    /// `NSExtensionContext.open` is preferred; Share extensions historically
    /// may decline it, so fall back to the responder-chain `openURL:` path.
    private func openContainingApp(_ url: URL, waitForTransfer: Bool) {
        guard let context = extensionContext else {
            complete()
            return
        }
        // iOS 27 blocks openURL: from Share extensions; open the host app
        // through LSApplicationWorkspace like LiveContainer/HotBox do.
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let opened = FPOpenMainApp(url)
            DispatchQueue.main.async {
                guard let self, !self.didComplete else { return }
                if opened {
                    if !waitForTransfer {
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { [weak self] in
                            self?.complete()
                        }
                    }
                    return
                }
                self.openViaExtensionContext(url, context: context, waitForTransfer: waitForTransfer)
            }
        }
    }

    private func openViaExtensionContext(_ url: URL, context: NSExtensionContext, waitForTransfer: Bool) {
        context.open(url) { [weak self] success in
            DispatchQueue.main.async {
                guard let self, !self.didComplete else { return }
                if success {
                    if !waitForTransfer { self.complete() }
                } else {
                    self.openURLViaResponderChain(url)
                    if !waitForTransfer {
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { [weak self] in
                            self?.complete()
                        }
                    }
                }
            }
        }
        if !waitForTransfer {
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) { [weak self] in
                guard let self, !self.didComplete else { return }
                self.openURLViaResponderChain(url)
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { [weak self] in
                    self?.complete()
                }
            }
        }
    }

    private func openURLViaResponderChain(_ url: URL) {
        let selector = sel_registerName("openURL:")
        var responder: UIResponder? = self
        while let current = responder {
            if current.responds(to: selector) {
                current.perform(selector, with: url)
                return
            }
            responder = current.next
        }
    }

    private func complete() {
        guard !didComplete else { return }
        didComplete = true
        extensionContext?.completeRequest(returningItems: nil)
    }

    @objc private func finish() {
        complete()
    }
}
