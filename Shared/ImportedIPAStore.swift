import Foundation

/// An IPA imported into the app (or handed over by the share extension).
/// Files live in the shared App Group container so both the app and the
/// `FPSyncShare` extension can add to the same library.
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
    @discardableResult
    static func importFile(from url: URL, originalName: String? = nil) throws -> ImportedIPARecord {
        try ensureDirectory()
        let didAccess = url.startAccessingSecurityScopedResource()
        defer { if didAccess { url.stopAccessingSecurityScopedResource() } }
        let name = originalName ?? url.lastPathComponent
        let id = UUID()
        let storedName = "\(id.uuidString).ipa"
        let destination = directoryURL.appendingPathComponent(storedName)
        try FileManager.default.copyItem(at: url, to: destination)
        let values = try? destination.resourceValues(forKeys: [.fileSizeKey])
        let record = ImportedIPARecord(id: id,
                                       storedName: storedName,
                                       originalName: name,
                                       byteCount: Int64(values?.fileSize ?? 0),
                                       addedAt: Date())
        var records = loadRecords()
        records.append(record)
        try saveRecords(records)
        return record
    }

    static func delete(_ record: ImportedIPARecord) {
        var records = loadRecords()
        records.removeAll { $0.id == record.id }
        try? saveRecords(records)
        try? FileManager.default.removeItem(at: record.fileURL)
    }
}
