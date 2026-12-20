import UIKit
import UniformTypeIdentifiers

/// Share-sheet target: receives shared `.ipa` files, copies them into the App
/// Group library and lets the user open 3uFPSync-iOS to install them.
final class ShareViewController: UIViewController {
    private let titleLabel = UILabel()
    private let detailLabel = UILabel()
    private let spinner = UIActivityIndicatorView(style: .medium)
    private let doneButton = UIButton(type: .system)
    private var importedCount = 0
    private var failedCount = 0
    private var didComplete = false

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
        guard ImportedIPAStore.containerURL != nil else {
            DispatchQueue.main.async {
                self.spinner.stopAnimating()
                self.titleLabel.text = "无法导入"
                self.detailLabel.text = "分享扩展缺少 App Group 权限，请使用包含 FPSyncShare.entitlements 的签名重新安装。"
                self.doneButton.isHidden = false
            }
            return
        }
        DispatchQueue.global(qos: .userInitiated).async {
            for provider in providers {
                let semaphore = DispatchSemaphore(value: 0)
                let typeIdentifier = Self.preferredTypeIdentifier(for: provider)
                provider.loadFileRepresentation(forTypeIdentifier: typeIdentifier) { url, _ in
                    defer { semaphore.signal() }
                    guard let url else {
                        DispatchQueue.main.async { self.failedCount += 1 }
                        return
                    }
                    let name = url.lastPathComponent
                    guard name.lowercased().hasSuffix(".ipa") else {
                        DispatchQueue.main.async { self.failedCount += 1 }
                        return
                    }
                    let tmp = FileManager.default.temporaryDirectory
                        .appendingPathComponent("share-\(UUID().uuidString)-\(name)")
                    do {
                        try FileManager.default.copyItem(at: url, to: tmp)
                        _ = try ImportedIPAStore.importFile(from: tmp, originalName: name)
                        try? FileManager.default.removeItem(at: tmp)
                        DispatchQueue.main.async { self.importedCount += 1 }
                    } catch {
                        DispatchQueue.main.async { self.failedCount += 1 }
                    }
                }
                _ = semaphore.wait(timeout: .now() + 30)
            }
            DispatchQueue.main.async { self.finishImport() }
        }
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

    private func finishImport() {
        spinner.stopAnimating()
        doneButton.isHidden = true
        if importedCount > 0 {
            titleLabel.text = "已导入 3uFPSync-iOS"
            detailLabel.text = "共 \(importedCount) 个 IPA，正在打开 3uFPSync-iOS…"
            openContainingApp()
        } else {
            titleLabel.text = "没有可导入的 IPA"
            detailLabel.text = failedCount > 0 ? "只能分享 .ipa 文件。" : "请选择 .ipa 文件后重试。"
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) { [weak self] in
                self?.complete()
            }
        }
    }

    /// Jump straight into the host app; the app reloads the shared IPA
    /// library on open and auto-selects the newly imported files.
    private func openContainingApp() {
        guard let url = URL(string: "3ufpsync://import") else {
            complete()
            return
        }
        extensionContext?.open(url) { [weak self] success in
            DispatchQueue.main.async {
                guard let self else { return }
                if success {
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { [weak self] in
                        self?.complete()
                    }
                } else {
                    self.titleLabel.text = "已导入 3uFPSync-iOS"
                    self.detailLabel.text = "请打开 3uFPSync-iOS 查看并安装。"
                    self.doneButton.isHidden = false
                }
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
            guard let self, !self.didComplete else { return }
            if self.doneButton.isHidden { self.complete() }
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
