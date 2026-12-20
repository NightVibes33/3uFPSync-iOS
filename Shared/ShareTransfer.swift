import Darwin
import Foundation

/// Loopback TCP transfer used when the share extension cannot use an App Group:
/// the extension serves the shared IPAs on 127.0.0.1 and opens the app with
/// `3ufpsync://receive?port=...`; the app connects, streams the files into its
/// own temp directory and imports them. No large pasteboard payload, no shared
/// container required.
enum ShareTransfer {
    static func be32(_ value: UInt32) -> Data {
        var v = value.bigEndian
        return Data(bytes: &v, count: 4)
    }

    static func be64(_ value: UInt64) -> Data {
        var v = value.bigEndian
        return Data(bytes: &v, count: 8)
    }

    static func writeAll(fd: Int32, data: Data) -> Bool {
        guard !data.isEmpty else { return true }
        return data.withUnsafeBytes { raw -> Bool in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return false }
            var offset = 0
            while offset < data.count {
                let n = Darwin.send(fd, base + offset, data.count - offset, 0)
                if n <= 0 {
                    if errno == EINTR { continue }
                    return false
                }
                offset += n
            }
            return true
        }
    }

    static func readExact(fd: Int32, count: Int) -> Data? {
        guard count >= 0 else { return nil }
        if count == 0 { return Data() }
        var data = Data()
        data.reserveCapacity(count)
        var remaining = count
        var buffer = [UInt8](repeating: 0, count: min(count, 256 * 1024))
        while remaining > 0 {
            let want = min(remaining, buffer.count)
            let n = buffer.withUnsafeMutableBytes { Darwin.recv(fd, $0.baseAddress, want, 0) }
            if n <= 0 {
                if n < 0 && errno == EINTR { continue }
                return nil
            }
            data.append(contentsOf: buffer[0..<n])
            remaining -= n
        }
        return data
    }

    static func readUInt32(fd: Int32) -> UInt32? {
        guard let data = readExact(fd: fd, count: 4) else { return nil }
        return data.withUnsafeBytes { $0.load(as: UInt32.self).bigEndian }
    }

    static func readUInt64(fd: Int32) -> UInt64? {
        guard let data = readExact(fd: fd, count: 8) else { return nil }
        return data.withUnsafeBytes { $0.load(as: UInt64.self).bigEndian }
    }

    /// Sends: count(4) then per file: nameLen(4) name fileLen(8) fileBytes.
    static func send(files: [(name: String, url: URL)], to fd: Int32) -> Bool {
        guard files.count <= 64 else { return false }
        guard writeAll(fd: fd, data: be32(UInt32(files.count))) else { return false }
        for file in files {
            let nameData = Data(file.name.utf8)
            guard nameData.count <= 4096 else { return false }
            let size = (try? file.url.resourceValues(forKeys: [.fileSizeKey]).fileSize).map(UInt64.init) ?? 0
            guard writeAll(fd: fd, data: be32(UInt32(nameData.count))),
                  writeAll(fd: fd, data: nameData),
                  writeAll(fd: fd, data: be64(size)) else { return false }
            guard let handle = try? FileHandle(forReadingFrom: file.url) else { return false }
            defer { try? handle.close() }
            var remaining = size
            while remaining > 0 {
                let chunk = (try? handle.read(upToCount: Int(min(remaining, 256 * 1024)))) ?? Data()
                if chunk.isEmpty { return false }
                guard writeAll(fd: fd, data: chunk) else { return false }
                remaining -= UInt64(chunk.count)
            }
        }
        return true
    }

    /// Receives files sent by `send(files:to:)` into `directory`.
    static func receive(fd: Int32, into directory: URL) -> [URL] {
        guard let count = readUInt32(fd: fd), count > 0, count <= 64 else { return [] }
        var urls: [URL] = []
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        for _ in 0..<count {
            guard let nameLength = readUInt32(fd: fd), nameLength > 0, nameLength <= 4096,
                  let nameData = readExact(fd: fd, count: Int(nameLength)),
                  let rawName = String(data: nameData, encoding: .utf8),
                  let fileSize = readUInt64(fd: fd) else { break }
            let safeName = (rawName as NSString).lastPathComponent
            let displayName = safeName.lowercased().hasSuffix(".ipa") ? safeName : safeName + ".ipa"
            let destination = directory.appendingPathComponent("xfer-\(UUID().uuidString).ipa")
            FileManager.default.createFile(atPath: destination.path, contents: nil)
            guard let handle = try? FileHandle(forWritingTo: destination) else { break }
            var remaining = fileSize
            var failed = false
            while remaining > 0 {
                guard let chunk = readExact(fd: fd, count: Int(min(remaining, 256 * 1024))) else {
                    failed = true
                    break
                }
                do { try handle.write(contentsOf: chunk) } catch { failed = true; break }
                remaining -= UInt64(chunk.count)
            }
            try? handle.close()
            if failed {
                try? FileManager.default.removeItem(at: destination)
                break
            }
            // Preserve the original file name via a sidecar-free rename.
            let named = directory.appendingPathComponent("\(UUID().uuidString)-\(displayName)")
            try? FileManager.default.moveItem(at: destination, to: named)
            urls.append(FileManager.default.fileExists(atPath: named.path) ? named : destination)
        }
        return urls
    }
}
