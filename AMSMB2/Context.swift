//
//  Context.swift
//  AMSMB2
//
//  Created by Amir Abbas on 5/20/18.
//  Copyright © 2018 Mousavian. Distributed under MIT license.
//  All rights reserved.
//

import Foundation
import SMB2
#if canImport(System)
import System
#else
import SystemPackage
#endif

extension FileDescriptor {
    static var invalid: FileDescriptor { .init(rawValue: -1) }
    var isValidSocket: Bool { rawValue > 0 }
}

/// The thread-local C `errno`. At file scope the global is not shadowed by
/// `SMB2Client.errno`, which reports the last SMB NT status instead.
private var systemErrno: Errno {
    Errno(rawValue: errno)
}

/// Provides synchronous operation on SMB2
final class SMB2Client: CustomDebugStringConvertible, CustomReflectable, @unchecked Sendable {
    var context: UnsafeMutablePointer<smb2_context>?
    private var _context_lock = NSRecursiveLock()
    /// Guards publication of `context` and `_timeout`. The context lock is held
    /// for as long as a request is in flight, so properties read from other
    /// threads use this short-lived lock instead. Always taken after the
    /// context lock, never before it.
    private let _state_lock = NSLock()
    private var _timeout: TimeInterval = 0
    
    init() throws {
        self.context = try smb2_init_context().unwrap()
    }

    deinit {
        guard context != nil else { return }
        if isActive {
            try? self.disconnect()
        }
        try? withThreadSafeContext { _ in
            destroyContext()
        }
    }

    func withThreadSafeContext<R>(_ handler: (UnsafeMutablePointer<smb2_context>) throws -> R)
        throws -> R
    {
        _context_lock.lock()
        defer {
            _context_lock.unlock()
        }
        guard let context else {
            throw POSIXError(.socketNotConnected, description: "SMB2 server not connected.")
        }
        return try handler(context)
    }

    /// Reads from the context without waiting for an in-flight request, while
    /// keeping it from being destroyed. `body` must not block or call back
    /// into this client.
    private func peekContext<R>(_ body: (UnsafeMutablePointer<smb2_context>) -> R?) -> R? {
        _state_lock.lock()
        defer { _state_lock.unlock() }
        return context.flatMap(body)
    }

    /// Must be called with the context lock held. The context is unpublished
    /// first, so no reader can reach it while or after it is freed. This also
    /// frees every file and directory handle opened on it.
    private func destroyContext() {
        _state_lock.lock()
        let context = self.context
        self.context = nil
        _state_lock.unlock()
        smb2_destroy_context(context)
    }

    public var debugDescription: String {
        customMirror.children
            .map { "\($0.label ?? ""): \($0.value)" }
            .joined(separator: " ")
    }

    public var customMirror: Mirror {
        var c: [(label: String?, value: Any)] = []
        if context != nil {
            server.map { c.append((label: "server", value: $0)) }
            c.append((label: "securityMode", value: securityMode))
            c.append((label: "authentication", value: authentication))
            clientGuid.map { c.append((label: "clientGuid", value: $0)) }
            c.append((label: "user", value: user))
            c.append((label: "version", value: version))
        }
        c.append((label: "isConnected", value: isActive))
        c.append((label: "timeout", value: timeout))

        let m = Mirror(self, children: c, displayStyle: .class)
        return m
    }
}

// MARK: Setting manipulation

extension SMB2Client {
    var opaque: UnsafeMutableRawPointer? {
        get {
            try? smb2_get_opaque(context.unwrap())
        }
        set {
            try? withThreadSafeContext { context in
                smb2_set_opaque(context, newValue)
            }
        }
    }
    
    /// A client context is usable as long as it exists and has a socket.
    ///
    /// Don't use `smb2_context_active()` here: since libsmb2 7.0.0 it only knows
    /// contexts accepted by a libsmb2 *server* and is always 0 for a client.
    var isActive: Bool {
        fileDescriptor.isValidSocket
    }
    
    var timeout: TimeInterval {
        get {
            _state_lock.lock()
            defer { _state_lock.unlock() }
            return _timeout
        }
        set {
            _state_lock.lock()
            _timeout = newValue
            _state_lock.unlock()
            try? withThreadSafeContext { context in
                smb2_set_timeout(context, Self.wholeSeconds(newValue))
            }
        }
    }

    /// libsmb2 counts whole seconds, where 0 disables its own expiry. Round up,
    /// so it never expires a request before `wait_for_reply` does, and leave
    /// intervals beyond a year (including infinity) entirely to the latter.
    static func wholeSeconds(_ timeout: TimeInterval) -> Int32 {
        guard timeout > 0, timeout < 31_536_000 else { return 0 }
        return Int32(timeout.rounded(.up))
    }
    
    var workstation: String {
        get {
            smb2_get_workstation(context).map(String.init(cString:)) ?? ""
        }
        set {
            try? withThreadSafeContext { context in
                smb2_set_workstation(context, newValue)
            }
        }
    }
    
    var domain: String {
        get {
            smb2_get_domain(context).map(String.init(cString:)) ?? ""
        }
        set {
            try? withThreadSafeContext { context in
                smb2_set_domain(context, newValue)
            }
        }
    }
    
    var user: String {
        get {
            smb2_get_user(context).map(String.init(cString:)) ?? ""
        }
        set {
            try? withThreadSafeContext { context in
                smb2_set_user(context, newValue)
            }
        }
    }
    
    var password: String {
        get {
            (context?.pointee.password).map(String.init(cString:)) ?? ""
        }
        set {
            try? withThreadSafeContext { context in
                smb2_set_password(context, newValue != "" ? newValue : nil)
            }
        }
    }

    var securityMode: NegotiateSigning {
        get {
            (context?.pointee.security_mode).flatMap(NegotiateSigning.init(rawValue:)) ?? []
        }
        set {
            try? withThreadSafeContext { context in
                smb2_set_security_mode(context, newValue.rawValue)
            }
        }
    }

    /// Whether traffic is encrypted. Setting it to `true` makes encryption mandatory.
    ///
    /// `false` means "not required", not "never": `smb2_set_seal(context, 0)` would
    /// make libsmb2 7 refuse encryption even to servers and shares that insist on it,
    /// so the default (use it when the server asks for it) is restored instead.
    var seal: Bool {
        get {
            peekContext { $0.pointee.seal != 0 } ?? false
        }
        set {
            try? withThreadSafeContext { context in
                if newValue {
                    smb2_set_seal(context, 1)
                } else {
                    context.pointee.seal = 0
                    context.pointee.seal_requested = Int8(SMB2_SEAL_MAYBE)
                }
            }
        }
    }

    /// Whether encryption was demanded by `seal = true`.
    var isSealRequired: Bool {
        context?.pointee.seal_requested == Int8(SMB2_SEAL_MUST)
    }

    var authentication: Security {
        get {
            context?.pointee.sec ?? .undefined
        }
        set {
            try? withThreadSafeContext { context in
                smb2_set_authentication(context, .init(bitPattern: newValue.rawValue))
            }
        }
    }

    var clientGuid: UUID? {
        guard let guid = try? smb2_get_client_guid(context.unwrap()) else {
            return nil
        }
        let uuid = UnsafeRawPointer(guid).assumingMemoryBound(to: uuid_t.self).pointee
        return UUID(uuid: uuid)
    }

    var server: String? {
        peekContext { $0.pointee.server.map(String.init(cString:)) }
    }

    var share: String? {
        peekContext { $0.pointee.share.map(String.init(cString:)) }
    }

    var version: Version {
        (try? smb2_get_dialect(context.unwrap())).map { Version(rawValue: UInt32($0)) } ?? .any
    }
    
    var passthrough: Bool {
        get {
            var result: CInt = 0
            smb2_get_passthrough(context, &result)
            return result != 0
        }
        set {
            smb2_set_passthrough(context, newValue ? 1 : 0)
        }
    }
    
    var fileDescriptor: FileDescriptor {
        peekContext { FileDescriptor(rawValue: smb2_get_fd($0)) } ?? .invalid
    }

    var errorString: String? {
        smb2_get_error(context).map(String.init(cString:))
    }
    
    var ntError: NTStatus {
        .init(rawValue: smb2_get_nterror(context))
    }
    
    var errno: Errno {
        ntError.errno
    }
    
    var maximumTransactionSize: Int {
        (context?.pointee.max_transact_size).map(Int.init) ?? 65535
    }

    func whichEvents() throws -> Int16 {
        try Int16(truncatingIfNeeded: smb2_which_events(context.unwrap()))
    }

    private func service(revents: Int32, for cb: CBData) throws {
        guard smb2_service(context, revents) < 0 else { return }
        // The connection is unusable. `smb2_service` only ever reports -1, so
        // prefer the request's own failure (e.g. connection refused) when it
        // has one. Read it and the error text first: destroying the context
        // completes every pending request with a shutdown status.
        let description = errorString
        let requestResult = cb.isFinished ? cb.result : 0
        destroyContext()
        if requestResult != Self.shutdownResult {
            try Self.throwIfFailed(requestResult, description: description)
        }
        throw POSIXError(.connectionReset, description: description)
    }

    /// `SMB2_STATUS_SHUTDOWN` as delivered to callbacks.
    private static let shutdownResult: Int32 = -1

    /// Callbacks report either a negated errno or a raw NT status, whose error
    /// codes are far below any errno when read as a signed integer.
    static func throwIfFailed(_ result: Int32, description: String?) throws {
        if result < -4095 {
            let status = NTStatus(rawValue: result)
            throw POSIXError(status.errno, description: status.description)
        }
        try POSIXError.throwIfError(result, description: description)
    }
}

// MARK: Connectivity

extension SMB2Client {
    func connect(server: String, share: String, user: String) throws {
        try async_await { context, cbPtr -> Int32 in
            smb2_connect_share_async(
                context, server, share, user, SMB2Client.generic_handler, cbPtr
            )
        }
        if isSealRequired {
            try verifySealed()
        }
    }

    /// Makes sure a connection that must be encrypted really is.
    ///
    /// libsmb2 no longer rejects a server for lacking the encryption capability; it
    /// relies on the encrypted tree connect failing instead. That leaves sessions
    /// without a secret (anonymous logon), whose keys anybody can derive.
    private func verifySealed() throws {
        let isSealed = try withThreadSafeContext { context -> Bool in
            let smb2 = context.pointee
            guard smb2.seal != 0, smb2.enc_keys_ready != 0,
                  smb2.dialect >= UInt16(SMB2_VERSION_0300.rawValue),
                  let key = smb2.session_key, smb2.session_key_size > 0
            else { return false }
            return UnsafeBufferPointer(start: key, count: Int(smb2.session_key_size))
                .contains { $0 != 0 }
        }
        guard isSealed else {
            try? disconnect()
            throw POSIXError(
                .permissionDenied, description: "Encryption is required but not available."
            )
        }
    }

    func disconnect() throws {
        _=try? async_await { context, cbPtr -> Int32 in
            smb2_disconnect_share_async(context, SMB2Client.generic_handler, cbPtr)
        }
    }

    func echo() throws {
        if !isActive {
            throw POSIXError(.socketNotConnected, description: nil)
        }
        try async_await { context, cbPtr -> Int32 in
            smb2_echo_async(context, SMB2Client.generic_handler, cbPtr)
        }
    }
}

// MARK: DCE-RPC

extension SMB2Client {
    func shareEnum() throws -> [SMB2Share] {
        let (status, shares) = try async_await(dataHandler: [SMB2Share].init) { context, cbPtr -> Int32 in
            smb2_share_enum_async(context, SMB2_SHARE_INFO_1, SMB2Client.generic_handler, cbPtr)
        }
        // A positive status is the WERROR of a request the server refused.
        if status > 0, shares.isEmpty {
            throw POSIXError(
                status == 5 ? .permissionDenied : .ioError,
                description: "Listing shares failed with WERROR \(status)."
            )
        }
        return shares
    }

    func shareEnumSwift() throws -> [SMB2Share] {
        // Connection to server service.
        let srvsvc = try SMB2FileHandle(path: "srvsvc", desiredAccess: [.read, .write], createDisposition: .open, on: self)
        // Bind command
        _ = try srvsvc.write(data: MSRPC.SrvsvcBindData())
        let recvBindData = try srvsvc.read(toAbsoluteOffset: 0, length: Int(Int16.max))
        try MSRPC.validateBindData(recvBindData)

        // NetShareEnum request, Level 1 mean we need share name and remark.
        _ = try srvsvc.write(toAbsoluteOffset: 0, data: MSRPC.NetShareEnumAllRequest(serverName: server!))
        let recvData = try srvsvc.read(toAbsoluteOffset: 0)
        return try MSRPC.NetShareEnumAllLevel1(data: recvData).shares
    }
}

// MARK: File information

extension SMB2Client {
    func stat(_ path: String) throws -> smb2_stat_64 {
        // libsmb2 writes through this pointer when the reply arrives; heap
        // storage pinned via keepAlive survives an abandoned (timed-out) wait,
        // where a stack out-parameter would dangle.
        let st = CAllocation(smb2_stat_64())
        try async_await(keepAlive: [st]) { context, cbPtr -> Int32 in
            smb2_stat_async(context, path.trimmedPath, st.pointer, SMB2Client.generic_handler, cbPtr)
        }
        return st.pointer.pointee
    }

    func statvfs(_ path: String) throws -> smb2_statvfs {
        let st = CAllocation(smb2_statvfs())
        try async_await(keepAlive: [st]) { context, cbPtr -> Int32 in
            smb2_statvfs_async(context, path.trimmedPath, st.pointer, SMB2Client.generic_handler, cbPtr)
        }
        return st.pointer.pointee
    }

    func readlink(_ path: String) throws -> String {
        try async_await(dataHandler: String.init) { context, cbPtr -> Int32 in
            smb2_readlink_async(context, path.trimmedPath, SMB2Client.generic_handler, cbPtr)
        }.data
    }
    
    func symlink(_ path: String, to destination: String) throws {
        let file = try SMB2FileHandle(path: path, .readWrite, options: [.create, .symlink, .sync], on: self)
        let reparse = IOCtl.SymbolicLinkReparse(path: destination, isRelative: true)
        try file.fcntl(command: .setReparsePoint, args: reparse)
    }
}

// MARK: File operation

extension SMB2Client {
    func mkdir(_ path: String) throws {
        try async_await { context, cbPtr -> Int32 in
            smb2_mkdir_async(context, path.trimmedPath, SMB2Client.generic_handler, cbPtr)
        }
    }

    func rmdir(_ path: String) throws {
        try async_await { context, cbPtr -> Int32 in
            smb2_rmdir_async(context, path.trimmedPath, SMB2Client.generic_handler, cbPtr)
        }
    }
    
    func unlink(_ path: String, type: smb2_stat_64.ResourceType = .file) throws {
        switch type {
        case .directory:
            throw POSIXError(.invalidArgument, description: "Use rmdir() to delete a directory.")
        case .link:
            let file = try SMB2FileHandle(path: path, .readWrite, options: [.symlink], on: self)
            try file.setInfo(smb2_file_disposition_info(delete_pending: 1), infoClass: .disposition)
        default:
            // Regular files, and the special files WSL stores as reparse points.
            try async_await { context, cbPtr -> Int32 in
                smb2_unlink_async(context, path.trimmedPath, SMB2Client.generic_handler, cbPtr)
            }
        }
    }

    func rename(_ path: String, to newPath: String) throws {
        try async_await { context, cbPtr -> Int32 in
            smb2_rename_async(
                context, path.trimmedPath, newPath.trimmedPath, SMB2Client.generic_handler, cbPtr
            )
        }
    }

    func resize(_ path: String, to newSize: UInt64) throws {
        try async_await { context, cbPtr -> Int32 in
            smb2_truncate_async(
                context, path.trimmedPath, newSize, SMB2Client.generic_handler, cbPtr
            )
        }
    }
}

// MARK: Async operation handler

/// Heap storage for a C out-parameter whose pointer libsmb2 retains until the
/// request completes; tie its lifetime to the request via `keepAlive` so a
/// late reply can never write through a dangling pointer.
final class CAllocation<T> {
    let pointer: UnsafeMutablePointer<T>

    init(_ value: T) {
        self.pointer = .allocate(capacity: 1)
        self.pointer.initialize(to: value)
    }

    deinit {
        pointer.deinitialize(count: 1)
        pointer.deallocate()
    }
}

/// Malloc-backed IO buffer whose lifetime is tied to a request via
/// `keepAlive`; on success, ownership of the bytes can be transferred into
/// `Data` without copying.
final class CRawBuffer {
    private(set) var base: UnsafeMutableRawPointer?
    let count: Int

    init?(count: Int) {
        guard count > 0, let base = malloc(count) else { return nil }
        self.base = base
        self.count = count
    }

    /// Transfers ownership of the allocation to the caller.
    func take() -> UnsafeMutableRawPointer? {
        defer { base = nil }
        return base
    }

    deinit {
        if let base {
            free(base)
        }
    }
}

extension SMB2Client {
    /// Callback state passed to libsmb2 as a +1-retained opaque pointer.
    /// `generic_handler` consumes (releases) it exactly once when the callback
    /// fires — including the STATUS_SHUTDOWN callbacks `smb2_destroy_context`
    /// delivers for every pending request — so the box and everything in
    /// `keepAlive` stay valid no matter how late the reply arrives.
    private class CBData {
        var result: Int32 = .init(NTStatus.success.rawValue)
        var isFinished: Bool = false
        /// Set (under the context lock) when the waiting operation gave up —
        /// timeout or poll failure — and its results are no longer wanted; a
        /// late callback must only release the box.
        var isAbandoned: Bool = false
        var dataHandler: ((UnsafeMutableRawPointer?) -> Void)?
        /// Owners of buffers libsmb2 holds raw pointers into until the request
        /// completes (out-structs, read targets, write/ioctl payloads).
        var keepAlive: [AnyObject] = []
        var status: NTStatus {
            NTStatus(rawValue: result)
        }
    }

    /// - Parameter whileIdle: replaces the timeout. Called whenever about a
    ///   second passed without network activity; ends the wait by throwing.
    private func wait_for_reply(_ cb: CBData, whileIdle: (() throws -> Void)? = nil) throws {
        let startDate = Date()
        while !cb.isFinished {
            var pfd = pollfd()
            pfd.fd = fileDescriptor.rawValue
            pfd.events = try whichEvents()
            guard pfd.fd >= 0 else {
                throw POSIXError(.socketNotConnected, description: errorString)
            }
            let timeout = whileIdle == nil ? timeout : 0
            // Wake up every second, or sooner if the deadline comes first.
            var pollInterval = 1.0
            if timeout > 0 {
                let remaining = timeout - Date().timeIntervalSince(startDate)
                pollInterval = min(max(remaining, 0.001), 1)
            }
            if poll(&pfd, 1, Int32((pollInterval * 1000).rounded(.up))) < 0 {
                // Unqualified `errno` here resolves to the NT-status-derived
                // instance property; the C errno set by poll() must be read
                // explicitly, and transient interruptions must be retried.
                let pollError = systemErrno
                switch pollError {
                case .interrupted, .resourceTemporarilyUnavailable:
                    break
                default:
                    throw POSIXError(pollError, description: errorString)
                }
            }

            if pfd.revents == 0 {
                if timeout > 0, Date().timeIntervalSince(startDate) >= timeout {
                    throw POSIXError(.timedOut, description: nil)
                }
                try whileIdle?()
                continue
            }

            try service(revents: Int32(pfd.revents), for: cb)
        }
    }

    static let generic_handler: smb2_command_cb = { _, status, command_data, cbdata in
        guard let cbdata else { return }
        // Balances the passRetained in async_await/async_await_pdu: this
        // callback owns the box and releases it when the scope ends. It must
        // consume the box unconditionally — including for the STATUS_SHUTDOWN
        // callbacks delivered during context destruction — or the box and its
        // pinned buffers leak.
        let box = Unmanaged<CBData>.fromOpaque(cbdata).takeRetainedValue()
        guard !box.isAbandoned else { return }
        if NTStatus(rawValue: status) != .success {
            box.result = status
        }
        // A failed request carries no reply, or an error structure which must
        // not be parsed as one.
        if !NTStatus(rawValue: status).isFailure {
            box.dataHandler?(command_data)
        }
        box.isFinished = true
    }

    typealias ContextHandler<R> = (_ client: SMB2Client, _ dataPtr: UnsafeMutableRawPointer?)
        throws -> R
    typealias UnsafeContextHandler<R> = (
        _ context: UnsafeMutablePointer<smb2_context>, _ dataPtr: UnsafeMutableRawPointer?
    ) throws -> R

    @discardableResult
    func async_await(
        keepAlive: [AnyObject] = [], execute handler: UnsafeContextHandler<Int32>
    ) throws -> Int32 {
        try async_await(dataHandler: { _, _ in }, keepAlive: keepAlive, execute: handler).result
    }

    @discardableResult
    func async_await<DataType>(
        dataHandler: @escaping ContextHandler<DataType>,
        keepAlive: [AnyObject] = [],
        whileIdle: (() throws -> Void)? = nil,
        execute handler: UnsafeContextHandler<Int32>
    )
        throws -> (result: Int32, data: DataType)
    {
        try withThreadSafeContext { context -> (Int32, DataType) in
            let cb = CBData()
            cb.keepAlive = keepAlive
            var resultData: DataType?
            var dataHandlerError: (any Error)?
            cb.dataHandler = { ptr in
                do {
                    resultData = try dataHandler(self, ptr)
                } catch {
                    dataHandlerError = error
                }
            }
            // +1 retained; consumed by generic_handler when the callback fires.
            let cbPtr = Unmanaged.passRetained(cb).toOpaque()
            let result: Int32
            do {
                // libsmb2 stamps its own expiry on a request when it is made.
                // Restore it right after, while the context is known to exist.
                if whileIdle != nil { smb2_set_timeout(context, 0) }
                defer {
                    if whileIdle != nil { smb2_set_timeout(context, Self.wholeSeconds(timeout)) }
                }
                result = try handler(context, cbPtr)
            } catch {
                // The request was never submitted; no callback will fire.
                Unmanaged<CBData>.fromOpaque(cbPtr).release()
                throw error
            }
            if result < 0 {
                // Submission failed; libsmb2 did not register the callback.
                Unmanaged<CBData>.fromOpaque(cbPtr).release()
                try POSIXError.throwIfError(result, description: errorString)
            }
            do {
                try wait_for_reply(cb, whileIdle: whileIdle)
            } catch {
                // The request is still pending: the eventual callback owns the
                // box (and its pinned buffers) and will release it. Mark it
                // abandoned so that callback only releases, nothing more.
                cb.isAbandoned = true
                throw error
            }
            let cbResult = cb.result

            try Self.throwIfFailed(cbResult, description: errorString)
            if let error = dataHandlerError { throw error }
            return try (cbResult, resultData.unwrap())
        }
    }

    @discardableResult
    func async_await_pdu(execute handler: UnsafeContextHandler<UnsafeMutablePointer<smb2_pdu>?>)
        throws -> UInt32
    {
        try async_await_pdu(dataHandler: { _, _ in }, execute: handler).status
    }

    @discardableResult
    func async_await_pdu<DataType>(
        dataHandler: @escaping ContextHandler<DataType>,
        keepAlive: [AnyObject] = [],
        execute handler: UnsafeContextHandler<UnsafeMutablePointer<smb2_pdu>?>
    )
        throws -> (status: UInt32, data: DataType)
    {
        try withThreadSafeContext { context -> (UInt32, DataType) in
            let cb = CBData()
            cb.keepAlive = keepAlive
            var resultData: DataType?
            var dataHandlerError: (any Error)?
            cb.dataHandler = { ptr in
                do {
                    resultData = try dataHandler(self, ptr)
                } catch {
                    dataHandlerError = error
                }
            }
            // +1 retained; consumed by generic_handler when the callback fires.
            let cbPtr = Unmanaged.passRetained(cb).toOpaque()
            let pdu: UnsafeMutablePointer<smb2_pdu>
            do {
                pdu = try handler(context, cbPtr).unwrap()
            } catch {
                // The pdu was never queued; no callback will fire.
                Unmanaged<CBData>.fromOpaque(cbPtr).release()
                throw error
            }
            smb2_queue_pdu(context, pdu)
            do {
                try wait_for_reply(cb)
            } catch {
                cb.isAbandoned = true
                throw error
            }

            try cb.status.throwIfError()
            if let error = dataHandlerError { throw error }
            return try (cb.status.rawValue, resultData.unwrap())
        }
    }
}

extension SMB2Client {
    struct NegotiateSigning: OptionSet, Sendable, CustomStringConvertible {
        var rawValue: UInt16
        
        var description: String {
            var result: [String] = []
            if contains(.enabled) { result.append("Enabled") }
            if contains(.required) { result.append("Required") }
            return result.joined(separator: ", ")
        }
        
        static let enabled = NegotiateSigning(rawValue: SMB2_NEGOTIATE_SIGNING_ENABLED)
        static let required = NegotiateSigning(rawValue: SMB2_NEGOTIATE_SIGNING_REQUIRED)
    }

    typealias Version = smb2_negotiate_version
    typealias Security = smb2_sec
}

extension SMB2.smb2_negotiate_version: Swift.Hashable, Swift.CustomStringConvertible {
    static let any = SMB2_VERSION_ANY
    static let v2 = SMB2_VERSION_ANY2
    static let v3 = SMB2_VERSION_ANY3
    static let v2_02 = SMB2_VERSION_0202
    static let v2_10 = SMB2_VERSION_0210
    static let v3_00 = SMB2_VERSION_0300
    static let v3_02 = SMB2_VERSION_0302
    static let v3_11 = SMB2_VERSION_0311
    
    public var description: String {
        switch self {
        case .any: return "Any"
        case .v2: return "2.0"
        case .v3: return "3.0"
        case .v2_02: return "2.02"
        case .v2_10: return "2.10"
        case .v3_00: return "3.00"
        case .v3_02: return "3.02"
        case .v3_11: return "3.11"
        default: return "Unknown"
        }
    }

    static func ==(lhs: smb2_negotiate_version, rhs: smb2_negotiate_version) -> Bool {
        lhs.rawValue == rhs.rawValue
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(rawValue)
    }
}

extension SMB2.smb2_sec: Swift.Hashable, Swift.CustomStringConvertible {
    static let undefined = SMB2_SEC_UNDEFINED
    static let ntlmSsp = SMB2_SEC_NTLMSSP
    static let kerberos5 = SMB2_SEC_KRB5
    
    public var description: String {
        switch self {
        case .undefined: return "Undefined"
        case .ntlmSsp: return "NTLM SSP"
        case .kerberos5: return "Kerberos5"
        default: return "Unknown"
        }
    }

    static func ==(lhs: smb2_sec, rhs: smb2_sec) -> Bool {
        lhs.rawValue == rhs.rawValue
    }
}

struct SMB2Share {
    let name: String
    let props: ShareProperties
    let comment: String
}

struct ShareProperties: RawRepresentable {
    enum ShareType: UInt32 {
        case diskTree
        case printQueue
        case device
        case ipc
    }

    let rawValue: UInt32

    var type: ShareType {
        // Only the low two bits hold the type; the rest are flags, including
        // the cluster ones (0x0200_0000, 0x0400_0000 and 0x0800_0000).
        ShareType(rawValue: rawValue & 0x3)!
    }

    var isTemporary: Bool {
        rawValue & UInt32(bitPattern: SMB2_SHARE_TYPE_TEMPORARY) != 0
    }

    var isHidden: Bool {
        rawValue & SMB2_SHARE_TYPE_HIDDEN != 0
    }
}

struct NTStatus: LocalizedError, Hashable, CustomStringConvertible, Sendable {
    enum Severity: UInt32, Hashable, CustomStringConvertible, Sendable {
        case success
        case info
        case warning
        case error
        
        var description: String {
            switch self {
            case .success: return "Success"
            case .info: return "Info"
            case .warning: return "Warning"
            case .error: return "Error"
            }
        }
        
        init(status: NTStatus) {
            self = switch status.rawValue & SMB2_STATUS_SEVERITY_MASK {
            case UInt32(bitPattern: SMB2_STATUS_SEVERITY_SUCCESS):
                .success
            case UInt32(bitPattern: SMB2_STATUS_SEVERITY_INFO):
                .info
            case SMB2_STATUS_SEVERITY_WARNING:
                .warning
            case SMB2_STATUS_SEVERITY_ERROR:
                .error
            default:
                .success
            }
        }
    }
    
    let rawValue: UInt32
    
    init(rawValue: UInt32) {
        self.rawValue = rawValue
    }
    
    init(rawValue: Int32) {
        self.rawValue = .init(bitPattern: rawValue)
    }
    
    var description: String {
        "Error 0x\(String(rawValue, radix: 16, uppercase: true)): \(localizedDescription)"
    }
    
    var errorDescription: String? {
        nterror_to_str(rawValue).map(String.init(cString:))
    }
    
    var errno: Errno {
        .init(rawValue: nterror_to_errno(rawValue))
    }
    
    var severity: Severity {
        .init(status: self)
    }
    
    /// Negated errno values count as failures too: read as an NT status, they
    /// have error severity.
    var isFailure: Bool {
        // The server answers with an error structure to this one as well,
        // although it only has warning severity.
        severity == .error || rawValue == SMB2_STATUS_STOPPED_ON_SYMLINK
    }
    
    func throwIfError() throws {
        if isFailure {
            throw POSIXError(errno,description: description)
        }
    }
    
    static let success = Self(rawValue: SMB2_STATUS_SUCCESS)
}
