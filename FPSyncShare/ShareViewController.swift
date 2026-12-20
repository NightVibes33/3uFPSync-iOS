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
                provider.loadFileRepresentation(forTypeIdentifier: typeIdentifier) { url, _ in
                    defer { semaphore.signal() }
                    guard let url else {
                        DispatchQueue.main.async { self.failedCount += 1 }
                        return
                    }
                    let name = url.lastPathComponent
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
        if let ipa = UTType(filenameExtension: "ipa", conformingTo: .data),
           provider.hasItemConformingToTypeIdentifier(ipa.identifier) {
            return ipa.identifier
        }
        if provider.hasItemConformingToTypeIdentifier(UTType.data.identifier) {
            return UTType.data.identifier
        }
        return UTType.item.identifier
    }

    private func finishImport() {
        spinner.stopAnimating()
        doneButton.isHidden = false
        if importedCount > 0 && failedCount == 0 {
            titleLabel.text = "已导入 3uFPSync-iOS"
            detailLabel.text = "共 \(importedCount) 个 IPA。打开 3uFPSync-iOS 即可在安装页看到并安装。"
        } else if importedCount > 0 {
            titleLabel.text = "部分导入成功"
            detailLabel.text = "成功 \(importedCount) 个，失败 \(failedCount) 个。"
        } else {
            titleLabel.text = "没有可导入的 IPA"
            detailLabel.text = "请选择 .ipa 文件后重试。"
        }
    }

    @objc private func finish() {
        extensionContext?.completeRequest(returningItems: nil)
    }
}
