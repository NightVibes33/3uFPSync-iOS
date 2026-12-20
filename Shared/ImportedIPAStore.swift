import Foundation

/// An IPA imported into the app.
/// Files live in the shared App Group container when available.
struct ImportedIPARecord: Codable, Identifiable, Equatable, Sendable {
    let id: UUID
    let storedName: String
    let originalName: String
    let byteCount: Int64
    let addedAt: Date

    var fileURL: URL {
        ImportedIPAStore.directoryURL.appendingPathComponent(storedName)
    }
}

enum ImportedIPAStore {
    static let appGroupID = "group.com.sociart.fpsync"
    /// Refuse single IPAs larger than 4 GiB (ZIP64 is not supported anyway).
    static let maxImportBytes: Int64 = 4 * 1024 * 1024 * 1024
    private static let spaceMarginBytes: Int64 = 64 * 1024 * 1024

    enum ImportError: LocalizedError {
        case tooLarge(Int64)
        case notEnoughSpace(needed: Int64, available: Int64)

        var errorDescription: String? {
            switch self {
            case .tooLarge(let bytes):
                return String(format: L("IPA 过大（%lld 字节），上限为 4 GiB"), bytes)
            case .notEnoughSpace(let needed, let available):
                return String(format: L("存储空间不足：需要约 %lld MB，可用 %lld MB"),
                              needed / (1024 * 1024), available / (1024 * 1024))
            }
        }
    }

    static var containerURL: URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupID)
    }

    static var directoryURL: URL {
        let base = containerURL
            ?? FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        return base.appendingPathComponent("ImportedIPAs", isDirectory: true)
    }

    static var recordsURL: URL {
        directoryURL.appendingPathComponent("records.json")
    }

    static func ensureDirectory() throws {
        try FileManager.default.createDirectory(at: directoryURL, withIntermediateDirectories: true)
    }

    static func loadRecords() -> [ImportedIPARecord] {
        guard let data = try? Data(contentsOf: recordsURL) else { return [] }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let records = (try? decoder.decode([ImportedIPARecord].self, from: data)) ?? []
        return records
            .filter { FileManager.default.fileExists(atPath: $0.fileURL.path) }
            .sorted { $0.addedAt < $1.addedAt }
    }

    static func saveRecords(_ records: [ImportedIPARecord]) throws {
        try ensureDirectory()
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(records)
        try data.write(to: recordsURL, options: [.atomic, .completeFileProtection])
    }

    /// Copy `url` into the shared library and append a record.
    /// Duplicate name + size imports return the existing record instead of
    /// copying the IPA again. Size and free-space are checked up front.
    @discardableResult
    static func importFile(from url: URL, originalName: String? = nil) throws -> ImportedIPARecord {
        let didAccess = url.startAccessingSecurityScopedResource()
        defer { if didAccess { url.stopAccessingSecurityScopedResource() } }
        let name = originalName ?? url.lastPathComponent
        let values = try? url.resourceValues(forKeys: [.fileSizeKey])
        let size = Int64(values?.fileSize ?? 0)
        if size > maxImportBytes {
            throw ImportError.tooLarge(size)
        }
        if let existing = loadRecords().first(where: {
            $0.originalName == name && $0.byteCount == size
        }) {
            return existing
        }
        try ensureDirectory()
        if let capacity = (try? directoryURL.resourceValues(
            forKeys: [.volumeAvailableCapacityForImportantUsageKey]
        ))?.volumeAvailableCapacityForImportantUsage,
           capacity >= 0, capacity < size + spaceMarginBytes {
            throw ImportError.notEnoughSpace(needed: size + spaceMarginBytes, available: capacity)
        }
        let id = UUID()
        let storedName = "\(id.uuidString).ipa"
        let destination = directoryURL.appendingPathComponent(storedName)
        do {
            try FileManager.default.copyItem(at: url, to: destination)
        } catch {
            try? FileManager.default.removeItem(at: destination)
            throw error
        }
        let copiedValues = try? destination.resourceValues(forKeys: [.fileSizeKey])
        let copiedFileSize = copiedValues?.fileSize ?? 0
        let byteCount: Int64 = copiedFileSize > 0 ? Int64(copiedFileSize) : size
        let record = ImportedIPARecord(id: id,
                                       storedName: storedName,
                                       originalName: name,
                                       byteCount: byteCount,
                                       addedAt: Date())
        var records = loadRecords()
        records.append(record)
        do {
            try saveRecords(records)
        } catch {
            try? FileManager.default.removeItem(at: destination)
            throw error
        }
        return record
    }

    static func delete(_ record: ImportedIPARecord) {
        var records = loadRecords()
        records.removeAll { $0.id == record.id }
        try? saveRecords(records)
        try? FileManager.default.removeItem(at: record.fileURL)
    }
}
