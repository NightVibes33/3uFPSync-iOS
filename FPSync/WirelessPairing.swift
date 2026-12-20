import ActivityKit
import Darwin
import Foundation
import IDevice
import SwiftUI
import UIKit
import UserNotifications

/// On-device wireless self-pairing (iOS 27 RemotePairing).
///
/// Adapted from Drift's `WirelessPairing` (Grace's wallpaper-flasher): the app
/// publishes the `_remotepairing-pairable-host._tcp` Bonjour service, the
/// device's RemotePairing daemon discovers it, and the phone pairs with
/// itself — no computer, no pairing file to import first.
///
/// Drift drives AirliftFFI's `al_pairing_run_host` for this. The probe's
/// vendored idevice FFI already exports the same split as
/// `pairable_host_prepare` / `pairable_host_accept_fd` (Rust generates the
/// host identity and the full TXT records; the app binds the listener and
/// publishes with `NetService`, which goes through mDNSResponder and needs
/// no multicast entitlement), so this uses that instead of vendoring a
/// second 61 MB framework. The service shape — phases, background task,
/// generation guard against superseded runs, PIN surfacing — follows
/// Drift's.
///
/// The PIN also rides a Live Activity (Dynamic Island / Lock Screen),
/// because the user confirms the pair in Settings while this app is in
/// the background.
@MainActor
final class WirelessPairing: NSObject, ObservableObject, NetServiceDelegate {
    enum Phase: Equatable {
        case idle
        case advertising
        case paired
        case failed(String)
    }

    @Published private(set) var phase: Phase = .idle
    @Published private(set) var pin: String?
    @Published private(set) var serviceName: String?

    /// Called on the main actor with the generated rppairing record bytes.
    var onPaired: ((Data) -> Void)?
    /// Log sink, wired to the probe log by the page.
    var log: ((String) -> Void)?

    /// The name the device lists in Settings → Privacy & Security →
    /// Developer Mode, where the user taps the pairable host to pair.
    static let displayName = "3uFPSync-iOS"

    /// Wireless self-pairing needs the iOS 27 RemotePairing mechanism
    /// (Drift's 2026-12-01 rule: only major version 27 counts, beta
    /// included; anything else is told to import a pairing file).
    static var isSupported: Bool {
        ProcessInfo.processInfo.operatingSystemVersion.majorVersion == 27
    }

    static var systemVersionText: String {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        return "iOS \(v.majorVersion).\(v.minorVersion)"
    }

    static var unsupportedHint: String {
        "无线配对只支持 iOS 27 系统，当前系统是 \(systemVersionText)，请改用导入配对文件"
    }

    var isRunning: Bool { phase == .advertising }

    private var netService: NetService?
    private var generation = 0
    /// Set while a background host run (prepare → accept → handshake) is alive.
    /// The FFI handshake cannot be interrupted, so a new run is refused until
    /// the old thread finally returns.
    private var hostBusy = false
    private var backgroundTask: UIBackgroundTaskIdentifier = .invalid
    private var activity: Activity<PairingActivityAttributes>?
    /// Set from the main actor, polled by the accept loop.
    private let cancelFlag = CancelFlag()

    private final class CancelFlag {
        private let lock = NSLock()
        private var value = false
        func set(_ newValue: Bool) { lock.lock(); value = newValue; lock.unlock() }
        func get() -> Bool { lock.lock(); defer { lock.unlock() }; return value }
    }

    // MARK: - Run

    func start() {
        guard !isRunning else { return }
        guard !hostBusy else {
            phase = .failed("上一次配对还在收尾，请稍后再试")
            log?("wireless pair refused: previous run is still finishing")
            return
        }
        // First gate, before anything is advertised (Drift's rule): a
        // non-iOS 27 device has no mechanism to pair with, so say so
        // instead of advertising into the void.
        guard Self.isSupported else {
            phase = .failed(Self.unsupportedHint)
            log?("wireless pair refused: \(Self.systemVersionText) is not iOS 27")
            return
        }
        hostBusy = true
        phase = .advertising
        pin = nil
        serviceName = nil
        generation += 1
        let runGeneration = generation
        cancelFlag.set(false)
        beginBackgroundTask()
        startActivity()
        preparePairingNotifications()
        log?("wireless pair: advertising as \(Self.displayName), waiting for the device")

        // Blocking socket + FFI work stays off the cooperative pool.
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            let result = Self.runHost(
                cancelFlag: self.cancelFlag,
                onReady: { serviceID, txt, port in
                    Task { @MainActor in
                        self.advertise(serviceID: serviceID, txt: txt, port: port,
                                       generation: runGeneration)
                    }
                },
                onPin: { pin in
                    Task { @MainActor in
                        guard runGeneration == self.generation else { return }
                        self.pin = pin
                        self.updateActivity(pin: pin,
                                            status: "在设置 → 隐私与安全性 → 开发者模式里确认配对")
                        self.postPairingPINNotification(pin: pin)
                        self.log?("wireless pair: PIN shown in app, Live Activity and notification")
                    }
                }
            )
            Task { @MainActor in
                self.hostBusy = false
                self.finish(result, generation: runGeneration)
            }
        }
    }

    func cancel() {
        generation += 1
        cancelFlag.set(true)
        stopAdvertising()
        endBackgroundTask()
        endActivity(status: "已取消")
        clearPairingPINNotification()
        phase = .idle
        pin = nil
        serviceName = nil
        log?("wireless pair: cancelled")
    }

    /// Forget a terminal state so the row is live again. Also invalidates any
    /// still-running host task, so a later pairing completion cannot resurrect
    /// a record the user just cleared.
    func reset() {
        generation += 1
        cancelFlag.set(true)
        stopAdvertising()
        endBackgroundTask()
        endActivity(status: "已结束")
        clearPairingPINNotification()
        phase = .idle
        pin = nil
        serviceName = nil
    }

    private func finish(_ result: Result<Data, Error>, generation runGeneration: Int) {
        guard runGeneration == generation else { return }
        stopAdvertising()
        endBackgroundTask()
        switch result {
        case .success(let record):
            phase = .paired
            endActivity(status: "配对完成")
            clearPairingPINNotification()
            log?("wireless pair: completed, record \(record.count) bytes")
            onPaired?(record)
        case .failure(let error):
            if cancelFlag.get() {
                phase = .idle
            } else {
                phase = .failed(error.localizedDescription)
                endActivity(status: "配对失败")
                log?("wireless pair failed: \(error.localizedDescription)")
            }
        }
    }

    // MARK: - Bonjour advertisement (main actor)

    private func advertise(serviceID: String, txt: [String: String], port: UInt16,
                           generation runGeneration: Int) {
        guard runGeneration == generation else { return }
        serviceName = serviceID
        stopAdvertising()
        let service = NetService(domain: "",
                                 type: "_remotepairing-pairable-host._tcp.",
                                 name: serviceID,
                                 port: Int32(port))
        var txtData: [String: Data] = [:]
        for (key, value) in txt { txtData[key] = Data(value.utf8) }
        service.setTXTRecord(NetService.data(fromTXTRecord: txtData))
        service.delegate = self
        service.publish()
        netService = service
        log?("wireless pair: published \(serviceID) on port \(port) "
             + "TXT keys [\(txt.keys.sorted().joined(separator: ", "))]")
    }

    private func stopAdvertising() {
        netService?.stop()
        netService = nil
    }

    func netServiceDidPublish(_ sender: NetService) {
        log?("wireless pair: Bonjour accepted \(sender.name) on port \(sender.port)")
    }

    func netService(_ sender: NetService, didNotPublish errorDict: [String: NSNumber]) {
        log?("wireless pair: Bonjour refused \(sender.name) — \(errorDict)")
    }

    // MARK: - Background task (Drift's shape: Settings trip must not suspend us)

    private func beginBackgroundTask() {
        endBackgroundTask()
        backgroundTask = UIApplication.shared.beginBackgroundTask(withName: "FPSync.WirelessPairing") { [weak self] in
            Task { @MainActor in
                self?.log?("wireless pair: background time expired before the device connected")
                self?.cancel()
            }
        }
    }

    private func endBackgroundTask() {
        guard backgroundTask != .invalid else { return }
        UIApplication.shared.endBackgroundTask(backgroundTask)
        backgroundTask = .invalid
    }

    // MARK: - Instant notification (PIN in Notification Center / banner)

    private func preparePairingNotifications() {
        let center = UNUserNotificationCenter.current()
        center.getNotificationSettings { settings in
            guard settings.authorizationStatus == .notDetermined else { return }
            center.requestAuthorization(options: [.alert, .sound]) { _, _ in }
        }
    }

    private func postPairingPINNotification(pin: String) {
        let center = UNUserNotificationCenter.current()
        center.getNotificationSettings { [weak self] settings in
            let deliver = {
                let content = UNMutableNotificationContent()
                content.title = L("3uFPSync-iOS 配对")
                content.body = String(format: L("配对码：%@"), pin) + "\n"
                    + L("到 设置 → 隐私与安全性 → 开发者模式 里确认配对")
                content.sound = .default
                content.threadIdentifier = "fpsync.pairing"
                let request = UNNotificationRequest(identifier: "fpsync.pairing.pin",
                                                    content: content, trigger: nil)
                center.removeDeliveredNotifications(withIdentifiers: ["fpsync.pairing.pin"])
                center.add(request)
            }
            if settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional {
                deliver()
            } else if settings.authorizationStatus == .notDetermined {
                center.requestAuthorization(options: [.alert, .sound]) { granted, _ in
                    if granted { deliver() }
                }
            } else {
                Task { @MainActor in
                    self?.log?("wireless pair: notifications denied, PIN shows in app and Live Activity only")
                }
            }
        }
    }

    private func clearPairingPINNotification() {
        let center = UNUserNotificationCenter.current()
        center.removePendingNotificationRequests(withIdentifiers: ["fpsync.pairing.pin"])
        center.removeDeliveredNotifications(withIdentifiers: ["fpsync.pairing.pin"])
    }

    // MARK: - Live Activity (PIN on the Dynamic Island)

    private func startActivity() {
        guard ActivityAuthorizationInfo().areActivitiesEnabled else {
            log?("wireless pair: Live Activities disabled, PIN shows in app only")
            return
        }
        let attributes = PairingActivityAttributes(hostName: Self.displayName)
        let state = PairingActivityAttributes.ContentState(
            pin: nil,
            status: "去设置 → 隐私与安全性 → 开发者模式，点 \(Self.displayName) 配对")
        do {
            activity = try Activity.request(
                attributes: attributes,
                content: ActivityContent(state: state, staleDate: nil))
        } catch {
            log?("wireless pair: Live Activity start failed: \(error.localizedDescription)")
        }
    }

    private func updateActivity(pin: String, status: String) {
        guard let activity else { return }
        let state = PairingActivityAttributes.ContentState(pin: pin, status: status)
        Task { await activity.update(ActivityContent(state: state, staleDate: nil)) }
    }

    private func endActivity(status: String) {
        guard let activity else { return }
        self.activity = nil
        let state = PairingActivityAttributes.ContentState(pin: pin, status: status)
        Task {
            await activity.end(ActivityContent(state: state, staleDate: nil),
                               dismissalPolicy: .after(Date().addingTimeInterval(10)))
        }
    }

    // MARK: - Blocking host run (background queue)

    private struct Failure: LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    private final class PinBox {
        let onPin: (String) -> Void
        init(_ onPin: @escaping (String) -> Void) { self.onPin = onPin }
    }

    private static func ffiError(_ err: UnsafeMutablePointer<IdeviceFfiError>) -> Failure {
        let message = err.pointee.message.map { String(cString: $0) }
            ?? "idevice error \(err.pointee.code)/\(err.pointee.sub_code)"
        idevice_error_free(err)
        return Failure(message: message)
    }

    /// prepare → bind listener → advertise (via callback) → accept →
    /// accept_fd handshake → serialized rppairing record.
    private static func runHost(
        cancelFlag: CancelFlag,
        onReady: @escaping (String, [String: String], UInt16) -> Void,
        onPin: @escaping (String) -> Void
    ) -> Result<Data, Error> {
        var handle: OpaquePointer?
        var serviceIDPtr: UnsafeMutablePointer<CChar>?
        var txtPtr: UnsafeMutablePointer<UInt8>?
        var txtLen: UInt = 0
        let prepareErr = displayName.withCString { name in
            "Mac17,7".withCString { model in
                pairable_host_prepare(name, model, false,
                                      &handle, &serviceIDPtr, &txtPtr, &txtLen, nil)
            }
        }
        if let prepareErr { return .failure(ffiError(prepareErr)) }
        guard let handle, let serviceIDPtr, let txtPtr else {
            return .failure(Failure(message: "无线配对准备失败：底层库没有返回服务信息"))
        }
        defer { pairable_host_free(handle) }
        let serviceID = String(cString: serviceIDPtr)
        idevice_string_free(serviceIDPtr)
        let txtData = Data(bytes: txtPtr, count: Int(txtLen))
        idevice_data_free(txtPtr, txtLen)
        var txt: [String: String] = [:]
        if let dict = (try? PropertyListSerialization.propertyList(
            from: txtData, options: [], format: nil)) as? [String: Any] {
            for (key, value) in dict {
                if let string = value as? String { txt[key] = string }
                else if let data = value as? Data { txt[key] = String(decoding: data, as: UTF8.self) }
            }
        }
        // Listener the daemon will connect to once it sees the Bonjour row.
        let listenFd = socket(AF_INET, SOCK_STREAM, 0)
        guard listenFd >= 0 else {
            return .failure(Failure(message: "无线配对监听失败：\(String(cString: strerror(errno)))"))
        }
        defer { close(listenFd) }
        var reuse: Int32 = 1
        setsockopt(listenFd, SOL_SOCKET, SO_REUSEADDR, &reuse,
                   socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: INADDR_ANY.bigEndian)
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(listenFd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, listen(listenFd, 1) == 0 else {
            return .failure(Failure(message: "无线配对监听失败：\(String(cString: strerror(errno)))"))
        }
        var boundAddr = sockaddr_in()
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        withUnsafeMutablePointer(to: &boundAddr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                _ = getsockname(listenFd, $0, &boundLen)
            }
        }
        let port = UInt16(bigEndian: boundAddr.sin_port)
        onReady(serviceID, txt, port)

        // Accept with a poll loop so cancel and a 4-minute ceiling both work;
        // the FFI handshake itself has no cancel token.
        let deadline = ProcessInfo.processInfo.systemUptime + 240
        var connFd: Int32 = -1
        while connFd < 0 {
            if cancelFlag.get() {
                return .failure(Failure(message: "已取消"))
            }
            if ProcessInfo.processInfo.systemUptime > deadline {
                return .failure(Failure(message: "等了 4 分钟设备还没连上，请确认已在设置 → 隐私与安全性 → 开发者模式里点了 \(displayName)"))
            }
            var pfd = pollfd(fd: listenFd, events: Int16(POLLIN), revents: 0)
            let ready = poll(&pfd, 1, 1000)
            if ready > 0, pfd.revents & Int16(POLLIN) != 0 {
                connFd = accept(listenFd, nil, nil)
            } else if ready < 0, errno != EINTR {
                return .failure(Failure(message: "无线配对等待连接失败：\(String(cString: strerror(errno)))"))
            }
        }
        defer { close(connFd) }

        let pinBox = PinBox(onPin)
        let pinCtx = Unmanaged.passRetained(pinBox).toOpaque()
        defer { Unmanaged<PinBox>.fromOpaque(pinCtx).release() }
        let pinCb: PairableHostPinCb = { pin, ctx in
            guard let pin, let ctx else { return }
            Unmanaged<PinBox>.fromOpaque(ctx).takeUnretainedValue()
                .onPin(String(cString: pin))
        }
        var pairingFile: OpaquePointer?
        if let err = pairable_host_accept_fd(handle, connFd, pinCb, pinCtx, nil, &pairingFile) {
            return .failure(ffiError(err))
        }
        guard let pairingFile else {
            return .failure(Failure(message: "无线配对完成但没有拿到配对记录"))
        }
        defer { rp_pairing_file_free(pairingFile) }
        var recordPtr: UnsafeMutablePointer<UInt8>?
        var recordLen: UInt = 0
        if let err = rp_pairing_file_to_bytes(pairingFile, &recordPtr, &recordLen) {
            return .failure(ffiError(err))
        }
        guard let recordPtr else {
            return .failure(Failure(message: "配对记录序列化失败"))
        }
        let record = Data(bytes: recordPtr, count: Int(recordLen))
        idevice_data_free(recordPtr, recordLen)
        return .success(record)
    }
}
