//
//  AMSMB2.swift
//  AMSMB2
//
//  Created by Amir Abbas on 5/20/18.
//  Copyright © 2018 Mousavian. Distributed under MIT license.
//  All rights reserved.
//

import Foundation
#if !canImport(Darwin)
import FoundationNetworking
#endif
import SMB2
#if canImport(System)
import System
#else
import SystemPackage
#endif

/// Implements SMB2 File operations.
#if canImport(Darwin)
@objc(AMSMB2Manager)
#endif
public class SMB2Manager: NSObject, NSSecureCoding, Codable, NSCopying, CustomReflectable, @unchecked Sendable {
    public typealias SimpleCompletionHandler = (@Sendable (_ error: (any Error)?) -> Void)?
    public typealias ReadProgressHandler = (@Sendable (_ bytes: Int64, _ total: Int64) -> Bool)?
    public typealias WriteProgressHandler = (@Sendable (_ bytes: Int64) -> Bool)?
    fileprivate typealias CopyProgressHandler = (@Sendable
        (_ bytes: Int64, _ soFar: Int64, _ total: Int64) -> Int64?)?
    public typealias BatchProgressHandler = (@Sendable
        (_ completed: Int, _ total: Int, _ currentPath: String) -> Bool)?

    private var _client: SMB2Client?
    private let clientLock = NSLock()
    /// Bounds concurrently executing operations; see `queue(_:)`.
    fileprivate let operationSemaphore = DispatchSemaphore(value: 8)
    /// Serial admission gate for `queue(_:)`.
    fileprivate let operationGate = DispatchQueue(label: "smb2_operation_gate")

    // `client` is read from every operation on a concurrent queue and mutated
    // by connect/disconnect; the dedicated lock makes those accesses data-race
    // free. (connectLock still serializes the connect/disconnect sequences.)
    fileprivate var client: SMB2Client? {
        get {
            clientLock.lock()
            defer { clientLock.unlock() }
            return _client
        }
        set {
            clientLock.lock()
            defer { clientLock.unlock() }
            _client = newValue
        }
    }

    private var _useDedicatedTransferConnections = false
    private var _autoReconnect = false
    private var _lastConnection: (share: String, encrypted: Bool)?

    /// When `true`, transfer operations (upload, download, contents, stream
    /// write and server-side copy) each run on their own connection to the
    /// share, so concurrent transfers move data in parallel instead of
    /// interleaving chunks on the shared connection. Each transfer pays one
    /// connection setup. Default is `false`.
    open var useDedicatedTransferConnections: Bool {
        get {
            clientLock.lock()
            defer { clientLock.unlock() }
            return _useDedicatedTransferConnections
        }
        set {
            clientLock.lock()
            defer { clientLock.unlock() }
            _useDedicatedTransferConnections = newValue
        }
    }

    /// When `true`, a dropped connection is re-established transparently on
    /// the next operation (using the share name from the last successful
    /// `connectShare`), and read-only operations that fail with a
    /// connection-loss error are retried once after reconnecting. Operations
    /// with side effects (writes, moves, deletes) are never retried
    /// automatically, because the original request may have executed before
    /// the connection died. Default is `false`.
    open var autoReconnect: Bool {
        get {
            clientLock.lock()
            defer { clientLock.unlock() }
            return _autoReconnect
        }
        set {
            clientLock.lock()
            defer { clientLock.unlock() }
            _autoReconnect = newValue
        }
    }

    fileprivate var lastConnection: (share: String, encrypted: Bool)? {
        get {
            clientLock.lock()
            defer { clientLock.unlock() }
            return _lastConnection
        }
        set {
            clientLock.lock()
            defer { clientLock.unlock() }
            _lastConnection = newValue
        }
    }

    /// SMB2 Share URL.
    public let url: URL

    fileprivate let _domain: String
    fileprivate var _workstation: String
    fileprivate let _user: String
    fileprivate let _password: String
    fileprivate let q: DispatchQueue
    fileprivate var _timeout: TimeInterval

    fileprivate let connectLock = NSLock()
    fileprivate let operationLock = NSCondition()
    fileprivate var operationCount: Int = 0

    /// The timeout interval to use when doing an operation until getting response. Default value is 60 seconds.
    /// Set this to 0 or negative value in order to disable it.
    open var timeout: TimeInterval {
        get {
            client?.timeout ?? _timeout
        }
        set {
            _timeout = newValue
            client?.timeout = newValue
        }
    }

    override public var debugDescription: String {
        var result = ""
        for (label, value) in customMirror.children {
            result.append("\(label ?? ""): \(value) ")
        }
        return result
    }

    public var customMirror: Mirror {
        var c: [(label: String?, value: Any)] = []

        c.append((label: "url", value: url))
        c.append((label: "isConnected", value: (client?.isActive ?? false)))
        c.append((label: "timeout", value: _timeout))
        if !_domain.isEmpty { c.append((label: "domain", value: _domain)) }
        if !_workstation.isEmpty { c.append((label: "workstation", value: _workstation)) }
        c.append((label: "user", value: _user))
        if let connectedShare = client?.share { c.append((label: "share", value: connectedShare)) }

        let m = Mirror(self, children: c, displayStyle: .class)
        return m
    }

    /**
     Initializes a SMB2 class with given url and credential.

     - Note: For now, only user/password credential on NTLM servers are supported.

     - Important: A connection to a share must be established by `connectShare(name:completionHandler:)` before any operation.

     - Parameters:
       - url: SMB server's URL.
       - domain: User's domain, if applicable
       - credential: Username and password.
     */
    public init?(url: URL, domain: String = "", credential: URLCredential?) {
        guard url.scheme?.lowercased() == "smb", url.host != nil else {
            return nil
        }
        let hostLabel = url.host.map { "_" + $0 } ?? ""
        self.q = DispatchQueue(
            label: "smb2_queue\(hostLabel)", qos: .default, attributes: .concurrent
        )
        self.url = url

        var domain = domain
        var workstation = ""
        var user = "guest"

        if var undigestedUser = credential?.user ?? url.user {
            // Extract domain
            if domain.isEmpty, undigestedUser.components(separatedBy: ";").count == 2 {
                let comps = undigestedUser.components(separatedBy: ";")
                domain = comps[0]
                undigestedUser = comps[1]
            }

            let userComps = undigestedUser.components(separatedBy: "\\")
            switch userComps.count {
            case 1:
                user = userComps[0]
            case 2:
                workstation = userComps[0]
                user = userComps[1]
            default:
                break
            }
        }

        self._domain = domain
        self._workstation = workstation
        self._user = user
        self._password = credential?.password ?? ""
        self._timeout = 60.0
        super.init()
    }

    public required init?(coder aDecoder: NSCoder) {
        guard let url = aDecoder.decodeObject(of: NSURL.self, forKey: CodingKeys.url.stringValue) as URL? else {
            aDecoder.failWithError(
                CocoaError(
                    .coderValueNotFound,
                    userInfo: [NSLocalizedDescriptionKey: "URL is not set."]
                )
            )
            return nil
        }
        guard url.scheme?.lowercased() == "smb", url.host != nil else {
            aDecoder.failWithError(
                CocoaError(
                    .coderReadCorrupt,
                    userInfo: [NSLocalizedDescriptionKey: "URL is not valid."]
                )
            )
            return nil
        }

        let hostLabel = url.host.map { "_" + $0 } ?? ""
        self.q = DispatchQueue(
            label: "smb2_queue\(hostLabel)", qos: .default, attributes: .concurrent
        )
        self.url = url
        self._domain = aDecoder.decodeObject(of: NSString.self, forKey: CodingKeys.domain.stringValue) as String? ?? ""
        self._workstation =
            aDecoder.decodeObject(of: NSString.self, forKey: CodingKeys.workstation.stringValue) as String? ?? ""
        self._user = aDecoder.decodeObject(of: NSString.self, forKey: CodingKeys.user.stringValue) as String? ?? "guest"
        self._password =
            aDecoder.decodeObject(of: NSString.self, forKey: CodingKeys.password.stringValue) as String? ?? ""
        self._timeout = aDecoder.decodeDouble(forKey: CodingKeys.timeout.stringValue)
        super.init()
    }

    open func encode(with aCoder: NSCoder) {
        aCoder.encode(url, forKey: CodingKeys.url.stringValue)
        aCoder.encode(_domain, forKey: CodingKeys.domain.stringValue)
        aCoder.encode(_workstation, forKey: CodingKeys.workstation.stringValue)
        aCoder.encode(_user, forKey: CodingKeys.user.stringValue)
        aCoder.encode(_password, forKey: CodingKeys.password.stringValue)
        aCoder.encode(timeout, forKey: CodingKeys.timeout.stringValue)
    }

    public static var supportsSecureCoding: Bool {
        true
    }

    enum CodingKeys: String, CodingKey {
        case url, domain, workstation
        case user, password, timeout
    }

    public required init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let url = try container.decode(URL.self, forKey: .url)
        guard url.scheme?.lowercased() == "smb", url.host != nil else {
            throw DecodingError.dataCorruptedError(
                forKey: CodingKeys.url, in: container, debugDescription: "URL is not a valid smb URL."
            )
        }

        let hostLabel = url.host.map { "_" + $0 } ?? ""
        self.q = DispatchQueue(
            label: "smb2_queue\(hostLabel)", qos: .default, attributes: .concurrent
        )
        self.url = url
        self._domain = try container.decodeIfPresent(String.self, forKey: .domain) ?? ""
        self._workstation = try container.decodeIfPresent(String.self, forKey: .workstation) ?? ""
        self._user = try container.decodeIfPresent(String.self, forKey: .user) ?? ""
        self._password = try container.decodeIfPresent(String.self, forKey: .password) ?? ""
        self._timeout = try container.decodeIfPresent(TimeInterval.self, forKey: .timeout) ?? 60
        super.init()
    }

    open func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(url, forKey: .url)
        try container.encode(_domain, forKey: .domain)
        try container.encode(_workstation, forKey: .workstation)
        try container.encode(_user, forKey: .user)
        try container.encode(_password, forKey: .password)
        try container.encode(timeout, forKey: .timeout)
    }

    open func copy(with _: NSZone? = nil) -> Any {
        let new = SMB2Manager(
            url: url, domain: _domain,
            credential: URLCredential(user: _user, password: _password, persistence: .forSession)
        )!
        new._workstation = _workstation
        new.timeout = timeout
        new.autoReconnect = autoReconnect
        new.useDedicatedTransferConnections = useDedicatedTransferConnections
        return new
    }

    /**
     Connects to a share.

     - Parameters:
       - name: Share name to connect.
       - encrypted: Enables SMB3 encryption if `true`, it fails with error in case server does not support encryption.
       - completionHandler: closure will be run after enumerating is completed.
     */
    open func connectShare(
        name: String, encrypted: Bool = false, completionHandler: SimpleCompletionHandler
    ) {
        with(completionHandler: completionHandler) {
            self.connectLock.lock()
            defer { self.connectLock.unlock() }
            if self.client == nil || !self.client.unsafelyUnwrapped.isActive
                || self.client?.share != name
            {
                self.client = try self.connect(shareName: name, encrypted: encrypted)
            }

            // Workaround disgraceful disconnect issue (e.g. server timeout)
            do {
                try self.client!.echo()
            } catch {
                self.client = try self.connect(shareName: name, encrypted: encrypted)
            }
            self.lastConnection = (name, encrypted)
        }
    }

    /**
     Connects to a share.

     - Parameters:
       - name: Share name to connect.
       - encrypted: Enables SMB3 encryption if `true`, it fails with error in case server does not support encryption.
     */
    open func connectShare(name: String, encrypted: Bool = false) async throws {
        try await withCheckedThrowingContinuation { continuation in
            connectShare(
                name: name, encrypted: encrypted, completionHandler: asyncHandler(continuation)
            )
        }
    }

    /**
     Disconnects from a share.

     - Parameters:
       - gracefully: waits until all queued operations are done before disconnecting from server. Default value is `false`.
       - completionHandler: closure will be run after enumerating is completed.

     - Important: Disconnecting when an operation is in progress may cause disgraceful termination of operation.
     */
    open func disconnectShare(
        gracefully: Bool = false, completionHandler: SimpleCompletionHandler = nil
    ) {
        q.async {
            do {
                // Wait for queued operations BEFORE taking connectLock: a queued
                // connectShare counts as an operation and needs connectLock, so
                // waiting while holding the lock deadlocks both sides.
                if gracefully {
                    self.operationLock.lock()
                    while self.operationCount > 0 {
                        self.operationLock.wait()
                    }
                    self.operationLock.unlock()
                }
                self.connectLock.lock()
                defer { self.connectLock.unlock() }
                try self.client?.disconnect()
                self.client = nil
                completionHandler?(nil)
            } catch {
                completionHandler?(error)
            }
        }
    }

    /**
     Disconnects from a share.

     - Parameters:
       - gracefully: waits until all queued operations are done before disconnecting from server. Default value is `false`.

     - Important: Disconnecting when an operation is in progress may cause disgraceful termination of operation.
     */
    open func disconnectShare(gracefully: Bool = false) async throws {
        try await withCheckedThrowingContinuation { continuation in
            disconnectShare(gracefully: gracefully, completionHandler: asyncHandler(continuation))
        }
    }

    /**
     Sends echo to server. Use it to prevent timeout or check connectivity.

     - Parameter completionHandler: closure will be run after echoing server is completed.
     */
    open func echo(completionHandler: SimpleCompletionHandler) {
        with(completionHandler: completionHandler) { client in
            try client.echo()
        }
    }

    /// Sends echo to server. Use it to prevent timeout or check connectivity.
    open func echo() async throws {
        try await withCheckedThrowingContinuation { continuation in
            echo(completionHandler: asyncHandler(continuation))
        }
    }

    /**
     Enumerates shares' list on server.

     - Parameters:
       - enumerateHidden: enumerating special/administrative e.g. user directory in macOS or
           shares usually ends with `$`, e.g. `C$` or `admin$`.
       - completionHandler: closure will be run after enumerating is completed.
       - result: An array of shares' name and remark name. `name` element can be passed to `connectShare()` function.
           remark name is suitable for displaying shares to user, but it is sometimes empty.
     */
    open func listShares(
        enumerateHidden: Bool = false,
        completionHandler: @Sendable @escaping (_ result: Result<[(name: String, comment: String)], any Error>) -> Void
    ) {
        // Connecting to Interprocess Communication share
        with(shareName: "IPC$", encrypted: false, completionHandler: completionHandler) { client in
            try client.shareEnum().map(enumerateHidden: enumerateHidden)
        }
    }

    /**
     Enumerates shares' list on server.

     - Parameters:
       - enumerateHidden: enumerating special/administrative e.g. user directory in macOS or
           shares usually ends with `$`, e.g. `C$` or `admin$`.
       - completionHandler: closure will be run after enumerating is completed.
     - Returns: An array of shares' name and remark name. `name` element can be passed to `connectShare()` function.
           remark name is suitable for displaying shares to user, but it is sometimes empty.
     */
    open func listShares(enumerateHidden: Bool = false) async throws -> [(
        name: String, comment: String
    )] {
        try await withCheckedThrowingContinuation { continuation in
            listShares(
                enumerateHidden: enumerateHidden, completionHandler: asyncHandler(continuation)
            )
        }
    }

    /// Only for test case coverage
    func _swift_listShares(
        enumerateHidden: Bool = false,
        completionHandler: @Sendable @escaping (_ result: Result<[(name: String, comment: String)], any Error>) -> Void
    ) {
        with(shareName: "IPC$", encrypted: false, completionHandler: completionHandler) { client in
            try client.shareEnumSwift().map(enumerateHidden: enumerateHidden)
        }
    }

    /// Only for test case coverage
    func _swift_listShares(
        enumerateHidden: Bool = false
    ) async throws -> [(name: String, comment: String)] {
        try await withCheckedThrowingContinuation { continuation in
            _swift_listShares(enumerateHidden: enumerateHidden) { result in
                continuation.resume(with: result)
            }
        }
    }

    /**
     Enumerates directory contents in the give path.

     - Parameters:
       - atPath: path of directory to be enumerated.
       - recursive: subdirectories will enumerated if `true`.
       - completionHandler: closure will be run after enumerating is completed.
       - result: An array of `[URLResourceKey: Any]` which holds files' attributes. file name is stored in `.nameKey`.
     */
    open func contentsOfDirectory(
        atPath path: String, recursive: Bool = false,
        cancellationToken: SMB2CancellationToken? = nil,
        completionHandler: @Sendable @escaping (_ result: Result<[[URLResourceKey: any Sendable]], any Error>) -> Void
    ) {
        with(idempotent: true, completionHandler: completionHandler) { client in
            try self.listDirectory(
                client: client, path: path, recursive: recursive, token: cancellationToken
            )
        }
    }

    /**
     Enumerates directory contents in the give path.

     - Parameters:
       - atPath: path of directory to be enumerated.
       - recursive: subdirectories will enumerated if `true`.
     - Returns: An array of `[URLResourceKey: Any]` which holds files' attributes. file name is stored in `.nameKey`.
     */
    open func contentsOfDirectory(atPath path: String, recursive: Bool = false) async throws
        -> [[URLResourceKey: Any]]
    {
        let token = SMB2CancellationToken()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                contentsOfDirectory(
                    atPath: path, recursive: recursive, cancellationToken: token,
                    completionHandler: asyncHandler(continuation)
                )
            }
        } onCancel: {
            token.cancel()
        }
    }

    /**
     Enumerates directory contents incrementally, yielding entries as pages
     arrive from the server instead of materializing the whole listing first —
     suited to rendering large directories as results stream in.

     The optional `pattern` is matched **server-side** against entry names
     using SMB wildcards (`*` and `?`), so filtered listings don't transfer
     the full directory.

     Ending iteration early (or cancelling the task) stops the enumeration.

     - Parameters:
       - atPath: path of directory to be enumerated.
       - pattern: server-side name pattern; default `*` matches everything.
     - Returns: an async stream of `[URLResourceKey: Any]` entries; file name
       is stored in `.nameKey` and full path in `.pathKey`.
     */
    @available(swift 5.9)
    open func enumerateDirectory(
        atPath path: String, matching pattern: String = "*"
    ) -> AsyncThrowingStream<[URLResourceKey: any Sendable], any Error> {
        let (stream, continuation) = AsyncThrowingStream<[URLResourceKey: any Sendable], any Error>
            .makeStream(bufferingPolicy: .unbounded)
        queue {
            do {
                let shared = try self.acquireClient()
                try self.withTransferClient(shared) { client in
                    let dir = try SMB2FileHandle(
                        path: path, .readOnly, options: [.directory], on: client
                    )
                    outer: while let entries = try dir.queryDirectory(pattern: pattern) {
                        for entry in entries {
                            if [".", ".."].contains(entry.name) { continue }
                            var result = entry.resourceDictionary
                            result[.pathKey] = path.appendingPath(
                                entry.name, isDirectory: entry.isDirectory
                            )
                            if case .terminated = continuation.yield(result) {
                                break outer
                            }
                        }
                    }
                }
                continuation.finish()
            } catch {
                continuation.finish(throwing: error)
            }
        }
        return stream
    }

    /**
     Searches a directory for entries whose names match the given pattern.

     Matching happens **server-side** with SMB wildcards (`*` and `?`), so only
     matching entries are transferred — e.g. `*.pdf` on a 20k-file folder
     returns just the PDFs.

     - Parameters:
       - atPath: path of directory to be searched.
       - matching: server-side name pattern, e.g. `*.pdf` or `report?.docx`.
     - Returns: An array of `[URLResourceKey: Any]` for matching entries.
     */
    open func searchItems(
        atPath path: String, matching pattern: String
    ) async throws -> [[URLResourceKey: any Sendable]] {
        var results = [[URLResourceKey: any Sendable]]()
        for try await entry in enumerateDirectory(atPath: path, matching: pattern) {
            results.append(entry)
        }
        return results
    }

    /**
     Checks whether any item (file, directory or symlink) exists at the given path.

     - Throws: connection-level errors are rethrown; only a server "not found"
       response returns `false`, so a dropped connection can't read as "missing".
     */
    open func itemExists(atPath path: String) async throws -> Bool {
        try await itemType(atPath: path) != nil
    }

    /// Checks whether a directory exists at the given path; see ``itemExists(atPath:)``.
    open func directoryExists(atPath path: String) async throws -> Bool {
        try await itemType(atPath: path) == .directory
    }

    /**
     Returns the resource type of the item at the given path, or `nil` when no
     item exists there. Connection-level errors are rethrown.
     */
    open func itemType(atPath path: String) async throws -> URLFileResourceType? {
        do {
            let attributes = try await attributesOfItem(atPath: path)
            return attributes[.fileResourceTypeKey] as? URLFileResourceType ?? .unknown
        } catch let error as POSIXError where Self.isNotFound(error.code) {
            return nil
        }
    }

    private static func isNotFound(_ code: POSIXError.Code) -> Bool {
        switch code {
        case .ENOENT, .ENOTDIR:
            return true
        default:
            return false
        }
    }

    /**
     Returns a dictionary that describes the attributes of the mounted file system on which a given path resides.

     - Parameters:
       - forPath: Any pathname within the mounted file system.
       - completionHandler: closure will be run after fetching attributes is completed.
       - result: A dictionary object that describes the attributes of the mounted file system on which path resides.
           See _File-System Attribute Keys_ for a description of the keys available in the dictionary.
     */
    open func attributesOfFileSystem(
        forPath path: String,
        completionHandler: @Sendable @escaping (_ result: Result<[FileAttributeKey: any Sendable], any Error>) -> Void
    ) {
        with(completionHandler: completionHandler) { client in
            // This exactly matches implementation of Swift Foundation.
            let stat = try client.statvfs(path)
            var result = [FileAttributeKey: any Sendable]()
            let blockSize = UInt64(stat.f_bsize)
            // NSNumber allows to cast to any number type, but it is unsafe to cast to types with lower bitwidth
            result[.systemNumber] = NSNumber(value: stat.f_fsid)
            if stat.f_blocks < UInt64.max / blockSize {
                result[.systemSize] = NSNumber(value: blockSize * stat.f_blocks)
                result[.systemFreeSize] = NSNumber(value: blockSize * stat.f_bavail)
            }
            result[.systemNodes] = NSNumber(value: stat.f_files)
            result[.systemFreeNodes] = NSNumber(value: stat.f_ffree)
            return result
        }
    }

    /**
     Returns a dictionary that describes the attributes of the mounted file system on which a given path resides.

     - Parameters:
       - forPath: Any pathname within the mounted file system.
     - Returns: A dictionary object that describes the attributes of the mounted file system on which path resides.
           See _File-System Attribute Keys_ for a description of the keys available in the dictionary.
     */
    open func attributesOfFileSystem(forPath path: String) async throws -> [FileAttributeKey: Any] {
        try await withCheckedThrowingContinuation { continuation in
            attributesOfFileSystem(forPath: path, completionHandler: asyncHandler(continuation))
        }
    }

    /**
     Returns the attributes of the item at given path.

     - Parameters:
       - atPath: path of file to be enumerated.
       - completionHandler: closure will be run after enumerating is completed.
       - result: An dictionary with `URLResourceKey` as key which holds file's attributes.
     */
    open func attributesOfItem(
        atPath path: String,
        completionHandler: @Sendable @escaping (_ result: Result<[URLResourceKey: any Sendable], any Error>) -> Void
    ) {
        with(idempotent: true, completionHandler: completionHandler) { client in
            let stat: smb2_stat_64
            do {
                stat = try client.stat(path)
            } catch POSIXError.ENOLINK {
                // `libsmb2` can not read symlink attributes using `stat`, so if we get
                // the related error, we simply open file as reparse point then use `fstat`.
                let file = try SMB2FileHandle(path: path, .readOnly, options: .symlink, on: client)
                stat = try file.fstat()
            }
            var result = [URLResourceKey: any Sendable]()
            let (_, fileName) = path.pathComponents
            let fullPath = path.trimmedPath
            result[.nameKey] = fileName
            result[.pathKey] = stat.isDirectory ? fullPath + "/" : fullPath
            stat.populateResourceValue(&result)
            return result
        }
    }

    /**
     Returns the attributes of the item at given path.

     - Parameters:
       - atPath: path of file to be enumerated.
     - Returns: An dictionary with `URLResourceKey` as key which holds file's attributes.
     */
    open func attributesOfItem(atPath path: String) async throws -> [URLResourceKey: any Sendable] {
        try await withCheckedThrowingContinuation { continuation in
            attributesOfItem(atPath: path, completionHandler: asyncHandler(continuation))
        }
    }
    
    /**
     Sets the attributes of the specified file or directory.
     
     - Parameters:
       - attributes: A dictionary containing as keys the attributes to set for path
            and as values the corresponding value for the attribute.
            You can set the following attributes: `creationDateKey`, `contentAccessDateKey`,
            `contentModificationDateKey`, `attributeModificationDateKey`,
            `isUserImmutableKey`, `isSystemImmutableKey` and `isHiddenKey`.
            You can change single attributes or any combination of attributes;
            you need not specify keys for all attributes.
       - path: The path of a file or directory.
       - completionHandler: closure will be run after operation is completed.
     */
    open func setAttributes(
        attributes: [URLResourceKey: Any],
        ofItemAtPath path: String,
        completionHandler: SimpleCompletionHandler
    ) {
        var stat = smb2_stat_64()
        var smb2Attributes = SMB2FileHandle.Attributes()
        for attribute in attributes {
            switch attribute.key {
            case .creationDateKey:
                attributes.creationDate.map(timespec.init).map {
                    stat.smb2_btime = .init(truncatingIfNeeded: $0.tv_sec)
                    stat.smb2_btime_nsec = .init(truncatingIfNeeded: $0.tv_nsec)
                }
            case .contentAccessDateKey:
                attributes.contentAccessDate.map(timespec.init).map {
                    stat.smb2_atime = .init(truncatingIfNeeded: $0.tv_sec)
                    stat.smb2_atime_nsec = .init(truncatingIfNeeded: $0.tv_nsec)
                }
            case .contentModificationDateKey:
                attributes.contentModificationDate.map(timespec.init).map {
                    stat.smb2_mtime = .init(truncatingIfNeeded: $0.tv_sec)
                    stat.smb2_mtime_nsec = .init(truncatingIfNeeded: $0.tv_nsec)
                }
            case .attributeModificationDateKey:
                attributes.attributeModificationDate.map(timespec.init).map {
                    stat.smb2_ctime = .init(truncatingIfNeeded: $0.tv_sec)
                    stat.smb2_ctime_nsec = .init(truncatingIfNeeded: $0.tv_nsec)
                }
            case .isUserImmutableKey:
                guard let value = attribute.value as? Bool else { break }
                smb2Attributes.insert(value ? .readonly : .normal)
            case .isSystemImmutableKey:
                guard let value = attribute.value as? Bool else { break }
                smb2Attributes.insert(value ? .system : .normal)
            case .isHiddenKey:
                guard let value = attribute.value as? Bool else { break }
                smb2Attributes.insert(value ? .hidden : .normal)
            default:
                break
            }
        }
        
        if smb2Attributes.subtracting(.normal) != [] {
            smb2Attributes.remove(.normal)
        }
        
        with(completionHandler: completionHandler) { [stat, smb2Attributes] client in
            let file = try SMB2FileHandle(forUpdatingAtPath: path, on: client)
            try file.set(stat: stat, attributes: smb2Attributes)
        }
    }
    
    /**
     Sets the attributes of the specified file or directory.
     
     - Parameters:
       - attributes: A dictionary containing as keys the attributes to set for path
            and as values the corresponding value for the attribute.
            You can set the following attributes: `creationDateKey`, `contentAccessDateKey`,
            `contentModificationDateKey`, `attributeModificationDateKey`, `isReadableKey`,
            `isUserImmutableKey`, `isSystemImmutableKey` and `isHiddenKey`.
            You can change single attributes or any combination of attributes;
            you need not specify keys for all attributes.
       - path: The path of a file or directory.
     */
    open func setAttributes(attributes: [URLResourceKey: Any], ofItemAtPath path: String) async throws {
        try await withCheckedThrowingContinuation { continuation in
            setAttributes(attributes: attributes, ofItemAtPath: path, completionHandler: asyncHandler(continuation))
        }
    }
    
    /**
     Creates a new symbolic link pointed to given destination.
     
     - Parameters:
       - path: The path of a file or directory.
       - destination:  Item that symbolic link will point to.
       - completionHandler: closure will be run after reading link is completed.
     */
    func createSymbolicLink(
        atPath path: String, withDestinationPath destination: String,
        completionHandler: SimpleCompletionHandler
    ) {
        with(completionHandler: completionHandler) { client in
            try client.symlink(path, to: destination)
        }
    }

    /**
     Creates a new symbolic link pointed to given destination.

     - Parameters:
       - path: The path of a file or directory.
       - destination:  Item that symbolic link will point to.
     */
    func createSymbolicLink(atPath path: String, withDestinationPath destination: String) async throws {
        try await withCheckedThrowingContinuation { continuation in
            createSymbolicLink(atPath: path, withDestinationPath: destination, completionHandler: asyncHandler(continuation))
        }
    }

    /**
     Returns the path of the item pointed to by a symbolic link.

     - Parameters:
       - atPath: The path of a file or directory.
       - completionHandler: closure will be run after reading link is completed.
       - result: An String object containing the path of the directory or file to which the symbolic link path refers.
                 If the symbolic link is specified as a relative path, that relative path is returned.
     */
    open func destinationOfSymbolicLink(
        atPath path: String,
        completionHandler: @Sendable @escaping (_ result: Result<String, any Error>) -> Void
    ) {
        with(completionHandler: completionHandler) { client in
            try client.readlink(path)
        }
    }

    /**
     Returns the path of the item pointed to by a symbolic link.

     - Parameters:
       - atPath: The path of a file or directory.
     - Returns: An String object containing the path of the directory or file to which the symbolic link path refers.
                 If the symbolic link is specified as a relative path, that relative path is returned.
     */
    open func destinationOfSymbolicLink(atPath path: String) async throws -> String {
        try await withCheckedThrowingContinuation { continuation in
            destinationOfSymbolicLink(atPath: path, completionHandler: asyncHandler(continuation))
        }
    }

    /**
     Creates a new directory at given path.

     - Parameters:
       - atPath: path of new directory to be created.
       - completionHandler: closure will be run after operation is completed.
     */
    open func createDirectory(atPath path: String, completionHandler: SimpleCompletionHandler) {
        with(completionHandler: completionHandler) { client in
            try client.mkdir(path)
        }
    }

    /**
     Creates a new directory at given path.

     - Parameters:
       - atPath: path of new directory to be created.
     */
    open func createDirectory(atPath path: String) async throws {
        try await withCheckedThrowingContinuation { continuation in
            createDirectory(atPath: path, completionHandler: asyncHandler(continuation))
        }
    }

    /**
     Removes an existing directory at given path.

     - Parameters:
       - atPath: path of directory to be removed.
       - recursive: children items will be deleted if `true`.
       - completionHandler: closure will be run after operation is completed.
     */
    open func removeDirectory(
        atPath path: String, recursive: Bool, completionHandler: SimpleCompletionHandler
    ) {
        with(completionHandler: completionHandler) { client in
            try self.removeDirectory(client: client, path: path, recursive: recursive)
        }
    }

    /**
     Removes an existing directory at given path.

     - Parameters:
       - atPath: path of directory to be removed.
       - recursive: children items will be deleted if `true`.
     - Returns: closure will be run after operation is completed.
     */
    open func removeDirectory(atPath path: String, recursive: Bool) async throws {
        try await withCheckedThrowingContinuation { continuation in
            removeDirectory(
                atPath: path, recursive: recursive, completionHandler: asyncHandler(continuation)
            )
        }
    }

    /**
     Removes an existing file at given path.

     - Parameters:
       - atPath: path of file to be removed.
       - completionHandler: closure will be run after operation is completed.
     */
    open func removeFile(atPath path: String, completionHandler: SimpleCompletionHandler) {
        with(completionHandler: completionHandler) { client in
            do {
                try client.unlink(path)
            } catch POSIXError.ENOLINK, POSIXError.ENETRESET {
                // Try to remove file as a symbolic link.
                try client.unlink(path, type: .link)
            }
        }
    }

    /**
     Removes an existing file at given path.

     - Parameters:
       - atPath: path of file to be removed.
     */
    open func removeFile(atPath path: String) async throws {
        try await withCheckedThrowingContinuation { continuation in
            removeFile(atPath: path, completionHandler: asyncHandler(continuation))
        }
    }

    /**
     Removes an existing file or directory at given path.

     - Parameters:
       - atPath: path of file or directory to be removed.
       - completionHandler: closure will be run after operation is completed.
     */
    open func removeItem(
        atPath path: String,
        cancellationToken: SMB2CancellationToken? = nil,
        completionHandler: SimpleCompletionHandler
    ) {
        with(completionHandler: completionHandler) { client in
            try self.removeSingleItem(client: client, path: path, token: cancellationToken)
        }
    }

    private func removeSingleItem(
        client: SMB2Client, path: String, token: SMB2CancellationToken?
    ) throws {
        let stat: smb2_stat_64
        do {
            stat = try client.stat(path)
        } catch POSIXError.ENOLINK {
            // `libsmb2` can not read symlink attributes using `stat`, so if we get
            // the related error, we simply open file as reparse point then use `fstat`.
            let file = try SMB2FileHandle(path: path, .readOnly, options: .symlink, on: client)
            stat = try file.fstat()
        }
        switch stat.resourceType {
        case .directory:
            try removeDirectory(client: client, path: path, recursive: true, token: token)
        default:
            try client.unlink(path, type: stat.resourceType)
        }
    }

    /**
     Removes an existing file or directory at given path.

     - Parameters:
       - atPath: path of file or directory to be removed.
     */
    open func removeItem(atPath path: String) async throws {
        let token = SMB2CancellationToken()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                removeItem(
                    atPath: path, cancellationToken: token,
                    completionHandler: asyncHandler(continuation)
                )
            }
        } onCancel: {
            token.cancel()
        }
    }

    /**
     Removes multiple files/directories, continuing past individual failures.

     Items are processed in order; an item that fails is recorded and the
     batch continues. Returning `false` from `progress` (or cancellation)
     stops the batch after the current item, leaving the remaining items
     untouched.

     - Parameters:
       - atPaths: paths of files or directories to be removed.
       - progress: reports items completed so far, the batch size and the
           path just processed. Return `true` to continue.
     - Returns: one entry per failed item; empty when everything succeeded.
     */
    @discardableResult
    open func removeItems(
        atPaths paths: [String], progress: BatchProgressHandler = nil
    ) async throws -> [SMB2BatchFailure] {
        let token = SMB2CancellationToken()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                self.with(completionHandler: asyncHandler(continuation)) { client in
                    try self.runBatch(paths, progress: progress, token: token) { _, path in
                        try self.removeSingleItem(client: client, path: path, token: token)
                    }
                }
            }
        } onCancel: {
            token.cancel()
        }
    }

    /**
     Moves/renames multiple items, continuing past individual failures.

     - Parameters:
       - items: source and destination path pairs, processed in order.
       - progress: reports items completed so far, the batch size and the
           source path just processed. Return `true` to continue.
     - Returns: one entry per failed item (keyed by source path); empty when
       everything succeeded.
     */
    @discardableResult
    open func moveItems(
        _ items: [(atPath: String, toPath: String)], progress: BatchProgressHandler = nil
    ) async throws -> [SMB2BatchFailure] {
        let token = SMB2CancellationToken()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                self.with(completionHandler: asyncHandler(continuation)) { client in
                    try self.runBatch(items.map(\.atPath), progress: progress, token: token) { index, path in
                        try client.rename(path, to: items[index].toPath)
                    }
                }
            }
        } onCancel: {
            token.cancel()
        }
    }

    /**
     Copies multiple items server-side, continuing past individual failures.

     - Parameters:
       - items: source and destination path pairs, processed in order.
       - recursive: copies directory structures if a source is a directory.
       - progress: reports items completed so far, the batch size and the
           source path just processed. Return `true` to continue.
     - Returns: one entry per failed item (keyed by source path); empty when
       everything succeeded.
     */
    @discardableResult
    open func copyItems(
        _ items: [(atPath: String, toPath: String)], recursive: Bool,
        progress: BatchProgressHandler = nil
    ) async throws -> [SMB2BatchFailure] {
        let token = SMB2CancellationToken()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                self.with(completionHandler: asyncHandler(continuation)) { client in
                    try self.withTransferClient(client) { client in
                        try self.runBatch(items.map(\.atPath), progress: progress, token: token) { index, path in
                            try self.recursiveCopyIterator(
                                client: client, fromPath: path,
                                toPath: items[index].toPath,
                                recursive: recursive, progress: nil, token: token,
                                handle: self.copyFile(client:fromPath:toPath:progress:)
                            )
                        }
                    }
                }
            }
        } onCancel: {
            token.cancel()
        }
    }

    /// Shared batch driver: runs `operation` per item, collecting failures and
    /// honoring progress/cancellation between items.
    private func runBatch(
        _ paths: [String], progress: BatchProgressHandler, token: SMB2CancellationToken,
        operation: (_ index: Int, _ path: String) throws -> Void
    ) throws -> [SMB2BatchFailure] {
        var failures = [SMB2BatchFailure]()
        for (index, path) in paths.enumerated() {
            try token.checkCancellation()
            do {
                try operation(index, path)
            } catch is CancellationError {
                throw CancellationError()
            } catch {
                failures.append(SMB2BatchFailure(path: path, error: error))
            }
            if progress?(index + 1, paths.count, path) == false {
                break
            }
        }
        return failures
    }

    /**
     Truncates or extends the file represented by the path to a specified offset within the file and
     puts the file pointer at that position.

     If the file is extended (if offset is beyond the current end of file), the added characters are null bytes.

     - Parameters:
       - atPath: path of file to be truncated.
       - atOffset: final size of truncated file.
       - completionHandler: closure will be run after operation is completed.
     */
    open func truncateFile(
        atPath path: String, atOffset: UInt64, completionHandler: SimpleCompletionHandler
    ) {
        with(completionHandler: completionHandler) { client in
            try client.resize(path, to: atOffset)
        }
    }

    /**
     Truncates or extends the file represented by the path to a specified offset within the file and
     puts the file pointer at that position.

     If the file is extended (if offset is beyond the current end of file), the added characters are null bytes.

     - Parameters:
       - atPath: path of file to be truncated.
       - atOffset: final size of truncated file.
     */
    open func truncateFile(atPath path: String, atOffset: UInt64) async throws {
        try await withCheckedThrowingContinuation { continuation in
            truncateFile(
                atPath: path, atOffset: atOffset, completionHandler: asyncHandler(continuation)
            )
        }
    }

    /**
     Moves/Renames an existing file at given path to a new location.

     - Parameters:
       - atPath: path of file to be move.
       - toPath: new location of file.
       - completionHandler: closure will be run after operation is completed.
     */
    open func moveItem(
        atPath path: String, toPath: String, completionHandler: SimpleCompletionHandler
    ) {
        with(completionHandler: completionHandler) { client in
            try client.rename(path, to: toPath)
        }
    }

    /**
     Moves/Renames an existing file at given path to a new location.

     - Parameters:
       - atPath: path of file to be move.
       - toPath: new location of file.
     */
    open func moveItem(atPath path: String, toPath: String) async throws {
        try await withCheckedThrowingContinuation { continuation in
            moveItem(atPath: path, toPath: toPath, completionHandler: asyncHandler(continuation))
        }
    }

    /**
     Fetches data contents of a file from an offset with specified length. With reporting progress
     on about every 1MiB.

     - Note: If range's lowerBound is bigger than file's size, an empty `Data` will be returned.
             If range's length exceeds file, returned data will be truncated to entire file content from given offset.

     - Parameters:
       - atPath: path of file to be fetched.
       - range: byte range that should be read, default value is whole file. e.g. `..<10` will read first ten bytes.
       - progress: reports progress of received bytes count read and expected content length.
           User must return `true` if they want to continuing or `false` to abort reading.
       - bytes: received bytes count.
       - total: expected content length.
       - completionHandler: closure will be run after reading data is completed.
       - result: a `Data` object which contains file contents.
     */
    open func contents<R: RangeExpression>(
        atPath path: String, range: R? = Range<UInt64>?.none,
        progress: ReadProgressHandler,
        cancellationToken: SMB2CancellationToken? = nil,
        completionHandler: @Sendable @escaping (_ result: Result<Data, any Error>) -> Void
    ) where R.Bound: FixedWidthInteger {
        let range = range?.int64Range ?? 0..<Int64.max
        with(idempotent: true, completionHandler: completionHandler) { client in
            guard !range.isEmpty else {
                return Data()
            }

            // Accumulate directly instead of going through a memory stream,
            // which cost one full copy per chunk plus one for the final data.
            return try self.withTransferClient(client) { client in
                try self.readData(
                    client: client, path: path, range: range, progress: progress,
                    token: cancellationToken
                )
            }
        }
    }

    /**
     Fetches data contents of a file from an offset with specified length. With reporting progress
     on about every 1MiB.

     - Note: If range's lowerBound is bigger than file's size, an empty `Data` will be returned.
             If range's length exceeds file, returned data will be truncated to entire file content from given offset.

     - Parameters:
       - atPath: path of file to be fetched.
       - range: byte range that should be read, default value is whole file. e.g. `..<10` will read first ten bytes.
       - progress: reports progress of received bytes count read and expected content length.
           User must return `true` if they want to continuing or `false` to abort reading.
       - bytes: received bytes count.
       - total: expected content length.
       - completionHandler: closure will be run after reading data is completed.
     - Returns: a `Data` object which contains file contents.
     */
    open func contents<R: RangeExpression>(
        atPath path: String, range: R? = Range<UInt64>?.none, progress: ReadProgressHandler = nil
    ) async throws -> Data where R.Bound: FixedWidthInteger {
        let token = SMB2CancellationToken()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                contents(
                    atPath: path, range: range, progress: progress, cancellationToken: token,
                    completionHandler: asyncHandler(continuation)
                )
            }
        } onCancel: {
            token.cancel()
        }
    }

    /**
     Streams data contents of a file from an offset with specified length. With reporting data and progress
     on about every 1MiB.

     - Parameters:
       - atPath: path of file to be fetched.
       - offset: first byte of file to be read, starting from zero.
       - fetchedData: returns data portion fetched and received bytes count read and expected content length.
           User must return `true` if they want to continuing or `false` to abort reading.
       - offset: offset of first byte of data portion in file.
       - total: expected content length.
       - data: data portion which read from server.
       - completionHandler: closure will be run after reading data is completed.
     */
    open func contents(
        atPath path: String, offset: Int64 = 0,
        fetchedData: @Sendable @escaping (_ offset: Int64, _ total: Int64, _ data: Data) -> Bool,
        completionHandler: SimpleCompletionHandler
    ) {
        with(completionHandler: completionHandler) { client in
            let file = try SMB2FileHandle(forReadingAtPath: path, on: client)
            let size = try Int64(file.fstat().smb2_size)

            var shouldContinue = true
            try file.seek(offset: offset, from: .start)
            while shouldContinue {
                let offset = try file.seek(offset: 0, from: .current)
                let data = try file.read()
                if data.isEmpty {
                    break
                }
                shouldContinue = fetchedData(offset, size, data)
            }
        }
    }

    // **DEPRECATED, DON'T USE**
    @available(swift, deprecated: 1)
    open func contents(
        atPath path: String, offset: Int64 = 0,
        fetchedData: @Sendable @escaping (_ offset: Int64, _ total: Int64, _ data: Data) -> Bool
    ) async throws {
        try await withCheckedThrowingContinuation { continuation in
            contents(
                atPath: path, offset: offset, fetchedData: fetchedData,
                completionHandler: asyncHandler(continuation)
            )
        }
    }
    
    /**
     Fetches data contents of a file from an offset with specified length. With reporting progress
     on about every 1MiB.

     - Note: If range's lowerBound is bigger than file's size, an empty `Data` will be returned.
             If range's length exceeds file, returned data will be truncated to entire file content from given offset.

     - Parameters:
       - atPath: path of file to be fetched.
       - range: byte range that should be read, default value is whole file. e.g. `..<10` will read first ten bytes.
     - Returns: an async stream of `Data` object which contains file contents.
     */
    @available(swift 5.9)
    open func contents<R: RangeExpression>(
        atPath path: String, range: R? = Range<UInt64>?.none
    ) -> AsyncThrowingStream<Data, any Error> where R.Bound: FixedWidthInteger {
        let range = range?.int64Range ?? 0..<Int64.max
        let (result, continuation) = AsyncThrowingStream<Data, any Error>.makeStream(bufferingPolicy: .unbounded)
        
        queue {
            do {
                let shared = try self.acquireClient()
                try self.withTransferClient(shared) { client in
                    var offset = range.lowerBound
                    let file = try SMB2FileHandle(forReadingAtPath: path, on: client)
                    let filesize = try Int64(file.fstat().smb2_size)
                    try file.seek(offset: range.lowerBound, from: .start)
                    while offset < range.upperBound {
                        // Read optimal read size, or less if less is remaining.
                        let remainingLength = range.upperBound - offset
                        let optimizedReadSize = file.optimizedReadSize
                        let length = remainingLength < optimizedReadSize ? Int(remainingLength) : optimizedReadSize
                        let data = try file.read(length: length)
                        if data.isEmpty {
                            guard offset >= filesize else {
                                throw Self.unexpectedEndOfFile(at: offset, of: filesize)
                            }
                            break
                        }
                        let remaining = range.upperBound - offset
                        let chunk = Int64(data.count) > remaining ? Data(data.prefix(Int(remaining))) : data
                        // Stop reading from the server when the consumer cancelled
                        // or abandoned the stream.
                        if case .terminated = continuation.yield(chunk) {
                            break
                        }
                        offset += Int64(data.count)
                    }
                }
                continuation.finish()
            } catch {
                continuation.finish(throwing: error)
            }
        }
        return result
    }
    
    /**
     Creates and writes data to file. With reporting progress on about every 1MiB.

     - Note: Data saved in server maybe truncated when completion handler returns error.

     - Parameters:
       - data: data that must be written to file. You can pass either `Data`, `[UInt8]` or `NSData` object.
       - toPath: path of file to be written.
       - progress: reports progress of written bytes count so far.
           User must return `true` if they want to continuing or `false` to abort writing.
       - bytes: written bytes count.
       - completionHandler: closure will be run after writing is completed.
     */
    open func write<DataType: DataProtocol>(
        data: DataType, toPath path: String, progress: WriteProgressHandler,
        cancellationToken: SMB2CancellationToken? = nil,
        completionHandler: SimpleCompletionHandler
    ) {
        let data = Data(data)
        with(completionHandler: completionHandler) { client in
            try self.write(
                client: client, from: InputStream(data: data), toPath: path,
                progress: progress, token: cancellationToken
            )
        }
    }

    /**
     Creates and writes data to file. With reporting progress on about every 1MiB.

     - Note: Data saved in server maybe truncated when completion handler returns error.

     - Parameters:
       - data: data that must be written to file. You can pass either `Data`, `[UInt8]` or `NSData` object.
       - toPath: path of file to be written.
       - progress: reports progress of written bytes count so far.
           User must return `true` if they want to continuing or `false` to abort writing.
       - bytes: written bytes count.
     */
    open func write<DataType: DataProtocol>(
        data: DataType, toPath path: String, progress: WriteProgressHandler
    ) async throws {
        let data = Data(data)
        let token = SMB2CancellationToken()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                write(
                    data: data, toPath: path, progress: progress, cancellationToken: token,
                    completionHandler: asyncHandler(continuation)
                )
            }
        } onCancel: {
            token.cancel()
        }
    }
    
    /**
     Creates/Opens and writes data to file at given offset. With reporting progress on about every 1MiB.
     
     - Important: If file size is greater than offset, contents after offset shall be truncated.
         If file size is less than offset, file size will be increased to the offset first.

     - Note: Data saved in server maybe truncated when completion handler returns error.

     - Parameters:
       - data: data that must be written to file. You can pass either `Data`, `[UInt8]` or `NSData` object.
       - toPath: path of file to be written.
       - offset: The offset that new data will be written to.
       - progress: reports progress of written bytes count so far.
           User must return `true` if they want to continuing or `false` to abort writing.
       - bytes: written bytes count.
       - completionHandler: closure will be run after writing is completed.
     */
    open func append<DataType: DataProtocol>(
        data: DataType, toPath path: String, offset: Int64, progress: WriteProgressHandler,
        completionHandler: SimpleCompletionHandler
    ) {
        let data = Data(data)
        with(completionHandler: completionHandler) { client in
            try self.write(
                client: client, from: InputStream(data: data), toPath: path,
                offset: offset, progress: progress
            )
        }
    }

    /**
     Creates/Opens and writes data to file at given offset. With reporting progress on about every 1MiB.
     
     - Important: If file size is greater than offset, contents after offset shall be truncated.
         If file size is less than offset, file size will be increased to the offset first.

     - Note: Data saved in server maybe truncated when completion handler returns error.

     - Parameters:
       - data: data that must be written to file. You can pass either `Data`, `[UInt8]` or `NSData` object.
       - toPath: path of file to be written.
       - offset: The offset that new data will be written to.
       - progress: reports progress of written bytes count so far.
           User must return `true` if they want to continuing or `false` to abort writing.
       - bytes: written bytes count.
     */
    open func append<DataType: DataProtocol>(
        data: DataType, toPath path: String, offset: Int64, progress: WriteProgressHandler
    ) async throws {
        let data = Data(data)
        try await withCheckedThrowingContinuation { continuation in
            append(
                data: data, toPath: path, offset: offset, progress: progress,
                completionHandler: asyncHandler(continuation)
            )
        }
    }

    /**
     Creates and writes input stream to file. With reporting progress on about every 1MiB.

     - Note: Data saved in server maybe truncated when completion handler returns error.

     - Important: Stream will be closed eventually if is not already opened when passed.

     - Parameters:
       - stream: input stream that provides data to be written to file.
       - toPath: path of file to be written.
       - chunkSize: optimized chunk size to read from stream. Default value is about 1MB.
       - progress: reports progress of written bytes count so far.
           User must return `true` if they want to continuing or `false` to abort writing.
       - bytes: written bytes count.
       - completionHandler: closure will be run after writing is completed.
     */
    open func write<S>(
        stream: S, toPath path: String,
        chunkSize: Int = 0, progress: WriteProgressHandler,
        cancellationToken: SMB2CancellationToken? = nil,
        completionHandler: SimpleCompletionHandler
    ) where S: AsyncSequence & Sendable, S.Element: DataProtocol, S: SendableMetatype, S.Element: SendableMetatype, S.AsyncIterator: SendableMetatype {
        with(completionHandler: completionHandler) { client in
            try self.withTransferClient(client) { client in
                try self.write(
                    client: client, from: AsyncInputStream(stream: stream), toPath: path,
                    chunkSize: chunkSize, progress: progress, token: cancellationToken
                )
            }
        }
    }

    /**
     Creates and writes input stream to file. With reporting progress on about every 1MiB.

     - Note: Data saved in server maybe truncated when completion handler returns error.

     - Important: Stream will be closed eventually if is not already opened when passed.

     - Parameters:
       - stream: input stream that provides data to be written to file.
       - toPath: path of file to be written.
       - chunkSize: optimized chunk size to read from stream. Default value is about 1MB.
       - progress: reports progress of written bytes count so far.
           User must return `true` if they want to continuing or `false` to abort writing.
       - bytes: written bytes count.
     */
    open func write<S>(
        stream: S, toPath path: String, progress: WriteProgressHandler
    ) async throws where S: AsyncSequence & Sendable, S.Element: DataProtocol, S: SendableMetatype, S.Element: SendableMetatype, S.AsyncIterator: SendableMetatype {
        let token = SMB2CancellationToken()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                write(
                    stream: stream, toPath: path, progress: progress, cancellationToken: token,
                    completionHandler: asyncHandler(continuation)
                )
            }
        } onCancel: {
            token.cancel()
        }
    }

    /**
     Copy file contents to a new location. With reporting progress on about every 1MiB.

     - Note: This operation consists downloading and uploading file.

     - Parameters:
       - atPath: path of file to be copied from.
       - toPath: path of new file to be copied to.
       - recursive: copies directory structure and files if path is directory.
       - progress: reports progress of written bytes count so far and expected length of contents.
           User must return `true` if they want to continuing or `false` to abort copying.
       - bytes: written bytes count.
       - completionHandler: closure will be run after copying is completed.
     */
    @available(
        *, deprecated, message: "New method does server-side copy and is much faster.",
        renamed: "copyItem(atPath:toPath:recursive:progress:completionHandler:)"
    )
    open func copyContentsOfItem(
        atPath path: String, toPath: String, recursive: Bool,
        progress: ReadProgressHandler, completionHandler: SimpleCompletionHandler
    ) {
        with(completionHandler: completionHandler) { client in
            try self.recursiveCopyIterator(
                client: client, fromPath: path, toPath: toPath, recursive: recursive,
                progress: progress,
                handle: self.copyContentsOfFile(client:fromPath:toPath:progress:)
            )
        }
    }

    /**
     Copy files to a new location. With reporting progress on about every 1MiB.

     - Parameters:
       - atPath: path of file to be copied from.
       - toPath: path of new file to be copied to.
       - recursive: copies directory structure and files if path is directory.
       - progress: reports progress of written bytes count so far and expected length of contents.
           User must return `true` if they want to continuing or `false` to abort copying.
       - bytes: written bytes count.
       - completionHandler: closure will be run after copying is completed.
     */
    open func copyItem(
        atPath path: String, toPath: String, recursive: Bool,
        progress: ReadProgressHandler,
        cancellationToken: SMB2CancellationToken? = nil,
        completionHandler: SimpleCompletionHandler
    ) {
        with(completionHandler: completionHandler) { client in
            try self.withTransferClient(client) { client in
                try self.recursiveCopyIterator(
                    client: client, fromPath: path, toPath: toPath, recursive: recursive,
                    progress: progress, token: cancellationToken,
                    handle: self.copyFile(client:fromPath:toPath:progress:)
                )
            }
        }
    }

    /**
     Copy files to a new location. With reporting progress on about every 1MiB.

     - Parameters:
       - atPath: path of file to be copied from.
       - toPath: path of new file to be copied to.
       - recursive: copies directory structure and files if path is directory.
       - progress: reports progress of written bytes count so far and expected length of contents.
           User must return `true` if they want to continuing or `false` to abort copying.
       - bytes: written bytes count.
     */
    open func copyItem(
        atPath path: String, toPath: String, recursive: Bool, progress: ReadProgressHandler
    ) async throws {
        let token = SMB2CancellationToken()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                copyItem(
                    atPath: path, toPath: toPath, recursive: recursive, progress: progress,
                    cancellationToken: token, completionHandler: asyncHandler(continuation)
                )
            }
        } onCancel: {
            token.cancel()
        }
    }

    /**
     Uploads local file contents to a new location. With reporting progress on about every 1MiB.

     - Note: given url must be local file url otherwise it will throw error.

     - Parameters:
       - at: url of a local file to be uploaded from.
       - toPath: path of new file to be uploaded to.
       - progress: reports progress of written bytes count so far.
           User must return `true` if they want to continuing or `false` to abort copying.
       - completionHandler: closure will be run after uploading is completed.
     */
    open func uploadItem(
        at url: URL, toPath: String, progress: WriteProgressHandler,
        cancellationToken: SMB2CancellationToken? = nil,
        completionHandler: SimpleCompletionHandler
    ) {
        with(completionHandler: completionHandler) { client in
            guard try url.checkResourceIsReachable(), url.isFileURL,
                  let stream = InputStream(url: url)
            else {
                throw POSIXError(
                    .ioError,
                    description:
                    "Could not create Stream from given URL, or given URL is not a local file."
                )
            }

            try self.withTransferClient(client) { client in
                try self.write(
                    client: client, from: stream, toPath: toPath, progress: progress,
                    token: cancellationToken
                )
            }
        }
    }

    /**
     Uploads local file contents to a new location, continuing a previously
     interrupted upload when possible. With reporting progress on about every 1MiB.

     When `resuming` is `true` and the remote file already exists, uploading
     continues from the remote file's current size instead of starting over;
     the final sizes are verified to match when the upload completes. A remote
     file larger than the local one can't be a partial upload of it, so it is
     left untouched and the upload fails with `EEXIST`. Progress reports
     include the already-uploaded bytes.

     - Note: given url must be local file url otherwise it will throw error.

     - Parameters:
       - at: url of a local file to be uploaded from.
       - toPath: path of new file to be uploaded to.
       - resuming: continues from the remote file's current size when `true`.
       - progress: reports progress of written bytes count so far, including bytes uploaded before resuming.
           User must return `true` if they want to continuing or `false` to abort copying.
       - completionHandler: closure will be run after uploading is completed.
     */
    open func uploadItem(
        at url: URL, toPath path: String, resuming: Bool, progress: WriteProgressHandler,
        cancellationToken: SMB2CancellationToken? = nil,
        completionHandler: SimpleCompletionHandler
    ) {
        with(completionHandler: completionHandler) { client in
            guard try url.checkResourceIsReachable(), url.isFileURL else {
                throw POSIXError(.ioError, description: "Given URL is not a local file.")
            }
            let localSize = try Int64(
                (FileManager.default.attributesOfItem(atPath: url.path)[.size] as? NSNumber)
                    .unwrap().int64Value
            )

            // nil when there is no remote file to continue.
            let remoteSize = resuming ? (try? client.stat(path)).map { Int64($0.smb2_size) } : nil
            if let remoteSize {
                guard remoteSize <= localSize else {
                    throw POSIXError(
                        .fileExists,
                        description: "Remote file (\(remoteSize) bytes) is larger than the local file (\(localSize) bytes)."
                    )
                }
                if remoteSize == localSize {
                    // Remote already has all local bytes; nothing to transfer.
                    return
                }
            }

            try self.withTransferClient(client) { client in
                if let offset = remoteSize {
                    // Also taken for an empty remote file, which exists already
                    // and thus can't be created anew.
                    let stream = AsyncInputStream(
                        stream: AsyncThrowingStream(url: url, offset: UInt64(offset))
                    )
                    try self.write(
                        client: client, from: stream, toPath: path, offset: offset,
                        progress: { written in progress?(offset + written) ?? true },
                        token: cancellationToken
                    )
                } else {
                    guard let stream = InputStream(url: url) else {
                        throw POSIXError(.ioError, description: "Could not create Stream from given URL.")
                    }
                    try self.write(
                        client: client, from: stream, toPath: path, progress: progress,
                        token: cancellationToken
                    )
                }
            }

            let remoteFinal = try Int64(client.stat(path).smb2_size)
            guard remoteFinal == localSize else {
                throw POSIXError(
                    .ioError,
                    description: "Uploaded size (\(remoteFinal)) does not match local file size (\(localSize))."
                )
            }
        }
    }

    /**
     Uploads local file contents to a new location, continuing a previously
     interrupted upload when possible. With reporting progress on about every 1MiB.

     When `resuming` is `true` and the remote file already exists, uploading
     continues from the remote file's current size instead of starting over;
     the final sizes are verified to match when the upload completes. A remote
     file larger than the local one can't be a partial upload of it, so it is
     left untouched and the upload fails with `EEXIST`. Progress reports
     include the already-uploaded bytes.

     - Note: given url must be local file url otherwise it will throw error.

     - Parameters:
       - at: url of a local file to be uploaded from.
       - toPath: path of new file to be uploaded to.
       - resuming: continues from the remote file's current size when `true`.
       - progress: reports progress of written bytes count so far, including bytes uploaded before resuming.
           User must return `true` if they want to continuing or `false` to abort copying.
     */
    open func uploadItem(
        at url: URL, toPath path: String, resuming: Bool, progress: WriteProgressHandler
    ) async throws {
        let token = SMB2CancellationToken()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                uploadItem(
                    at: url, toPath: path, resuming: resuming, progress: progress,
                    cancellationToken: token, completionHandler: asyncHandler(continuation)
                )
            }
        } onCancel: {
            token.cancel()
        }
    }

    /**
     Uploads local file contents to a new location. With reporting progress on about every 1MiB.

     - Note: given url must be local file url otherwise it will throw error.

     - Parameters:
       - at: url of a local file to be uploaded from.
       - toPath: path of new file to be uploaded to.
       - progress: reports progress of written bytes count so far.
           User must return `true` if they want to continuing or `false` to abort copying.
     */
    open func uploadItem(
        at url: URL, toPath: String, progress: WriteProgressHandler
    ) async throws {
        let token = SMB2CancellationToken()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                uploadItem(
                    at: url, toPath: toPath, progress: progress, cancellationToken: token,
                    completionHandler: asyncHandler(continuation)
                )
            }
        } onCancel: {
            token.cancel()
        }
    }

    /**
     Downloads file contents to a local url. With reporting progress on about every 1MiB.

     - Note: if a file already exists on given url, This function will overwrite to that url.

     - Note: given url must be local file url otherwise it will throw error.

     - Parameters:
       - atPath: path of file to be downloaded from.
       - at: url of a local file to be written to.
       - progress: reports progress of written bytes count so far and expected length of contents.
           User must return `true` if they want to continuing or `false` to abort copying.
       - completionHandler: closure will be run after uploading is completed.
     */
    open func downloadItem(
        atPath path: String, to url: URL, progress: ReadProgressHandler,
        cancellationToken: SMB2CancellationToken? = nil,
        completionHandler: SimpleCompletionHandler
    ) {
        with(completionHandler: completionHandler) { client in
            guard url.isFileURL, let stream = OutputStream(url: url, append: false) else {
                throw POSIXError(
                    .ioError,
                    description:
                    "Could not create Stream from given URL, or given URL is not a local file."
                )
            }
            try self.withTransferClient(client) { client in
                try self.read(
                    client: client, path: path, to: stream, progress: progress,
                    token: cancellationToken
                )
            }
        }
    }

    /**
     Downloads file contents to a local url, continuing a previously
     interrupted download when possible. With reporting progress on about every 1MiB.

     When `resuming` is `true` and a partial file already exists at `url`,
     downloading continues from its current size instead of starting over; if
     the local file is larger than the remote file, the download restarts from
     scratch. The final local size is verified against the remote size.
     Progress reports include the already-downloaded bytes.

     - Note: given url must be local file url otherwise it will throw error.

     - Parameters:
       - atPath: path of file to be downloaded from.
       - at: url of a local file to be written to.
       - resuming: continues from the local partial file's size when `true`.
       - progress: reports progress of written bytes count so far and expected length of contents,
           including bytes downloaded before resuming.
           User must return `true` if they want to continuing or `false` to abort copying.
       - completionHandler: closure will be run after downloading is completed.
     */
    open func downloadItem(
        atPath path: String, to url: URL, resuming: Bool, progress: ReadProgressHandler,
        cancellationToken: SMB2CancellationToken? = nil,
        completionHandler: SimpleCompletionHandler
    ) {
        with(completionHandler: completionHandler) { client in
            guard url.isFileURL else {
                throw POSIXError(.ioError, description: "Given URL is not a local file.")
            }
            let remoteSize = try Int64(client.stat(path).smb2_size)

            let localSize: Int64? = resuming
                ? (try? FileManager.default.attributesOfItem(atPath: url.path)[.size] as? NSNumber)?.int64Value
                : nil
            if let localSize, localSize == remoteSize {
                // Already fully downloaded.
                return
            }
            // A local file larger than the remote means the remote changed;
            // restart from scratch (append: false truncates).
            let base: Int64 = if let localSize, localSize < remoteSize { localSize } else { 0 }

            guard let stream = OutputStream(url: url, append: base > 0) else {
                throw POSIXError(.ioError, description: "Could not create Stream from given URL.")
            }
            try self.withTransferClient(client) { client in
                try self.read(
                    client: client, path: path, range: base..<Int64.max, to: stream,
                    progress: { sent, total in progress?(base + sent, base + total) ?? true },
                    token: cancellationToken
                )
            }

            let finalSize = (try? FileManager.default.attributesOfItem(atPath: url.path)[.size] as? NSNumber)?
                .int64Value ?? -1
            guard finalSize == remoteSize else {
                throw POSIXError(
                    .ioError,
                    description: "Downloaded size (\(finalSize)) does not match remote file size (\(remoteSize))."
                )
            }
        }
    }

    /**
     Downloads file contents to a local url, continuing a previously
     interrupted download when possible. With reporting progress on about every 1MiB.

     When `resuming` is `true` and a partial file already exists at `url`,
     downloading continues from its current size instead of starting over; if
     the local file is larger than the remote file, the download restarts from
     scratch. The final local size is verified against the remote size.
     Progress reports include the already-downloaded bytes.

     - Note: given url must be local file url otherwise it will throw error.

     - Parameters:
       - atPath: path of file to be downloaded from.
       - at: url of a local file to be written to.
       - resuming: continues from the local partial file's size when `true`.
       - progress: reports progress of written bytes count so far and expected length of contents,
           including bytes downloaded before resuming.
           User must return `true` if they want to continuing or `false` to abort copying.
     */
    open func downloadItem(
        atPath path: String, to url: URL, resuming: Bool, progress: ReadProgressHandler
    ) async throws {
        let token = SMB2CancellationToken()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                downloadItem(
                    atPath: path, to: url, resuming: resuming, progress: progress,
                    cancellationToken: token, completionHandler: asyncHandler(continuation)
                )
            }
        } onCancel: {
            token.cancel()
        }
    }

    /**
     Downloads file contents to a local url. With reporting progress on about every 1MiB.

     - Note: if a file already exists on given url, This function will overwrite to that url.

     - Note: given url must be local file url otherwise it will throw error.

     - Parameters:
       - atPath: path of file to be downloaded from.
       - at: url of a local file to be written to.
       - progress: reports progress of written bytes count so far and expected length of contents.
           User must return `true` if they want to continuing or `false` to abort copying.
     */
    open func downloadItem(
        atPath path: String, to url: URL, progress: ReadProgressHandler
    ) async throws {
        let token = SMB2CancellationToken()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                downloadItem(
                    atPath: path, to: url, progress: progress, cancellationToken: token,
                    completionHandler: asyncHandler(continuation)
                )
            }
        } onCancel: {
            token.cancel()
        }
    }
    
    /// Monitor file/folder for changes and calls `completionHandler` when a change occurs.
    ///
    /// - Parameters:
    ///   - path: Path of file or folder to be monitored for changes.
    ///   - filter: Change types that will be monitored.
    ///   - completionHandler: closure will be run after a change in montored file/folder.
    func monitorItem(
        atPath path: String,
        for filter: SMB2FileChangeType,
        completionHandler: @Sendable @escaping (_ result: Result<[SMB2FileChangeInfo], any Error>) -> Void
    ) {
        with(completionHandler: completionHandler) { client in
            // CHANGE_NOTIFY blocks until a change occurs (or the timeout
            // fires); running it on the shared connection would hold that
            // connection's context lock and freeze every other operation on
            // this manager for the whole wait. Use a dedicated connection.
            let share = try client.share.unwrap()
            let monitorClient = try self.connect(shareName: share, encrypted: client.seal)
            defer { try? monitorClient.disconnect() }

            var options: FileDescriptor.OpenOptions = .sync
            switch try monitorClient.stat(path).resourceType {
            case .directory:
                options.insert(.directory)
            case .link:
                options.insert(.symlink)
            default:
                break
            }
            let file = try SMB2FileHandle(path: path, .readOnly, options: options, on: monitorClient)
            return try file.changeNotify(for: filter)
        }
    }
    
    /// Monitor file/folder for changes and returns when a change occurs.
    ///
    /// - Parameters:
    ///   - path: Path of file or folder to be monitored for changes.
    ///   - filter: Change types that will be monitored.
    @discardableResult
    func monitorItem(atPath path: String, for filter: SMB2FileChangeType) async throws -> [SMB2FileChangeInfo] {
        try await withCheckedThrowingContinuation { continuation in
            monitorItem(atPath: path, for: filter, completionHandler: asyncHandler(continuation))
        }
    }

    /// Continuously monitors a file/folder and yields batches of changes as
    /// they occur, until the consuming task is cancelled or the stream is
    /// discarded.
    ///
    /// The monitor runs on its own connection and outside the operation
    /// queue, so it never blocks or occupies a slot needed by transfers.
    /// Ending iteration (or cancelling the task) tears the monitor down;
    /// teardown can lag by about a second.
    ///
    /// Changes made while a batch is being delivered are not lost: the server
    /// records them for the next batch. An empty batch means that there were
    /// too many changes for it to list, so the folder should be listed again.
    ///
    /// - Parameters:
    ///   - path: Path of file or folder to be monitored for changes.
    ///   - filter: Change types that will be monitored.
    /// - Returns: An async stream of change batches.
    open func monitorItems(
        atPath path: String, for filter: SMB2FileChangeType
    ) -> AsyncThrowingStream<[SMB2FileChangeInfo], any Error> {
        let (stream, continuation) = AsyncThrowingStream<[SMB2FileChangeInfo], any Error>
            .makeStream(bufferingPolicy: .unbounded)
        let token = SMB2CancellationToken()
        let worker = DispatchQueue(label: "smb2_monitor\(url.host.map { "_" + $0 } ?? "")")
        worker.async { [weak self] in
            do {
                guard let self else {
                    throw POSIXError(.socketNotConnected, description: "SMB2 server not connected.")
                }
                let shared = try self.acquireClient()
                let share = try shared.share.unwrap()
                let encrypted = shared.seal
                // While nothing changes, ask the server for a sign of life this
                // often, so that a lost connection ends the stream.
                let interval = self._timeout > 0 ? min(self._timeout, 30) : 30
                let monitorClient = try self.connect(shareName: share, encrypted: encrypted)
                defer { try? monitorClient.disconnect() }
                monitorClient.timeout = interval

                var options: FileDescriptor.OpenOptions = .sync
                switch try monitorClient.stat(path).resourceType {
                case .directory:
                    options.insert(.directory)
                case .link:
                    options.insert(.symlink)
                default:
                    break
                }

                // Keep a single handle open: the server records changes made
                // between two requests per handle, so a new one misses them.
                let file = try SMB2FileHandle(path: path, .readOnly, options: options, on: monitorClient)
                defer { try? file.close() }
                var lastContact = Date()
                while !token.isCancelled {
                    let changes = try file.changeNotify(for: filter) {
                        try token.checkCancellation()
                        if Date().timeIntervalSince(lastContact) >= interval {
                            try monitorClient.echo()
                            lastContact = Date()
                        }
                    }
                    lastContact = Date()
                    if case .terminated = continuation.yield(changes) {
                        break
                    }
                    if changes.isEmpty {
                        // Too many changes to list, or the item is gone. The
                        // latter must end the stream.
                        _ = try monitorClient.stat(path)
                    }
                }
                continuation.finish()
            } catch is CancellationError {
                continuation.finish()
            } catch {
                continuation.finish(throwing: error)
            }
        }
        continuation.onTermination = { _ in
            token.cancel()
        }
        return stream
    }
}

extension SMB2Manager {
    private func queue(_ closure: @Sendable @escaping () -> Void) {
        operationLock.lock()
        operationCount += 1
        operationLock.unlock()
        // Admit operations through a serial gate so at most `operationSemaphore`
        // of them occupy worker threads at once (each op blocks its thread while
        // serializing on the client's context lock per chunk). Waiting on the
        // gate blocks a single thread, not one per queued operation; chunk-level
        // interleaving between admitted transfers is preserved.
        operationGate.async {
            self.operationSemaphore.wait()
            self.q.async {
                closure()
                self.operationSemaphore.signal()
                self.operationLock.lock()
                self.operationCount -= 1
                self.operationLock.broadcast()
                self.operationLock.unlock()
            }
        }
    }

    private func initClient(_ client: SMB2Client, encrypted: Bool) {
        client.securityMode = [.enabled]
        client.authentication = .ntlmSsp
        // Left unset, encryption is still used when the server or share demands
        // it; an explicit `false` would refuse such a share.
        if encrypted {
            client.seal = true
        }

        client.domain = _domain
        client.workstation = _workstation
        client.user = _user
        client.password = _password
        client.timeout = _timeout
    }

    private func connect(shareName: String, encrypted: Bool) throws -> SMB2Client {
        // Do NOT assign self.client here: connectShare assigns the returned
        // client under connectLock, and the temporary IPC$ connection used by
        // listShares must never replace the active share connection.
        let client = try SMB2Client()
        initClient(client, encrypted: encrypted)
        let server = url.host! + (url.port.map { ":\($0)" } ?? "")
        try client.connect(server: server, share: shareName, user: _user)
        return client
    }

    private func with(
        completionHandler: SimpleCompletionHandler, handler: @Sendable @escaping () throws -> Void
    ) {
        queue {
            do {
                try handler()
                completionHandler?(nil)
            } catch {
                completionHandler?(error)
            }
        }
    }

    private func with(
        idempotent: Bool = false,
        completionHandler: SimpleCompletionHandler,
        handler: @Sendable @escaping (_ client: SMB2Client) throws -> Void
    ) {
        queue {
            do {
                try self.performWithReconnect(idempotent: idempotent, handler)
                completionHandler?(nil)
            } catch {
                completionHandler?(error)
            }
        }
    }

    private func with<T>(
        idempotent: Bool = false,
        completionHandler: @Sendable @escaping (Result<T, any Error>) -> Void,
        handler: @Sendable @escaping (_ client: SMB2Client) throws -> T
    ) {
        queue {
            completionHandler(
                .init(catching: { () -> T in
                    try self.performWithReconnect(idempotent: idempotent, handler)
                })
            )
        }
    }

    /// Runs `body` with a usable client, transparently reconnecting first if
    /// `autoReconnect` is enabled and the connection is gone. Idempotent
    /// (read-only) operations are additionally retried once when they fail
    /// with a connection-loss error.
    private func performWithReconnect<T>(
        idempotent: Bool, _ body: (_ client: SMB2Client) throws -> T
    ) throws -> T {
        let client = try acquireClient()
        do {
            return try body(client)
        } catch let error as POSIXError
            where idempotent && autoReconnect && Self.isConnectionLoss(error.code)
        {
            return try body(reconnectIfNeeded())
        }
    }

    fileprivate func acquireClient() throws -> SMB2Client {
        if let client = client, client.isActive {
            return client
        }
        guard autoReconnect else {
            return try client.unwrap()
        }
        return try reconnectIfNeeded()
    }

    private func reconnectIfNeeded() throws -> SMB2Client {
        connectLock.lock()
        defer { connectLock.unlock() }
        if let client = client, client.isActive {
            return client
        }
        guard let last = lastConnection else {
            throw POSIXError(.socketNotConnected, description: "SMB2 server not connected.")
        }
        let fresh = try connect(shareName: last.share, encrypted: last.encrypted)
        self.client = fresh
        return fresh
    }

    private static func isConnectionLoss(_ code: POSIXError.Code) -> Bool {
        switch code {
        case .ENOTCONN, .ECONNRESET, .ECONNABORTED, .EPIPE, .ENETDOWN, .ENETRESET, .EBADF:
            return true
        default:
            return false
        }
    }

    /// Runs `body` against a dedicated connection to the same share when
    /// `useDedicatedTransferConnections` is enabled, so long transfers don't
    /// contend with other operations on the shared connection.
    fileprivate func withTransferClient<T>(
        _ shared: SMB2Client, _ body: (_ client: SMB2Client) throws -> T
    ) throws -> T {
        guard useDedicatedTransferConnections else {
            return try body(shared)
        }
        let share = try shared.share.unwrap()
        let dedicated = try connect(shareName: share, encrypted: shared.seal)
        defer { try? dedicated.disconnect() }
        return try body(dedicated)
    }

    private func with<T>(
        shareName: String, encrypted: Bool, completionHandler: @Sendable @escaping (Result<T, any Error>) -> Void,
        handler: @Sendable @escaping (_ client: SMB2Client) throws -> T
    ) {
        queue {
            do {
                let client = try self.connect(shareName: shareName, encrypted: encrypted)
                defer { try? client.disconnect() }

                let result = try handler(client)
                completionHandler(.success(result))
            } catch {
                completionHandler(.failure(error))
            }
        }
    }
}

extension SMB2Manager {
    private func listDirectory(
        client: SMB2Client, path: String, recursive: Bool,
        token: SMB2CancellationToken? = nil
    ) throws
        -> [[URLResourceKey: any Sendable]]
    {
        try token?.checkCancellation()
        var contents = [[URLResourceKey: any Sendable]]()
        let dir = try SMB2Directory(path.trimmedPath, on: client)
        for ent in dir {
            let name = ent.name
            if [".", ".."].contains(name) { continue }
            var result = [URLResourceKey: any Sendable]()
            result[.nameKey] = name
            result[.pathKey] = path.appendingPath(name, isDirectory: ent.st.isDirectory)
            ent.st.populateResourceValue(&result)
            contents.append(result)
        }

        if recursive {
            let subDirectories = contents.filter(\.isDirectory)

            for subDir in subDirectories {
                try contents.append(
                    contentsOf: listDirectory(
                        client: client, path: subDir.path.unwrap(), recursive: true, token: token
                    )
                )
            }
        }

        return contents
    }

    private func recursiveCopyIterator(
        client: SMB2Client, fromPath path: String, toPath: String, recursive: Bool,
        progress: ReadProgressHandler,
        token: SMB2CancellationToken? = nil,
        handle: (
            _ client: SMB2Client, _ path: String, _ toPath: String,
            _ progress: CopyProgressHandler
        ) throws -> Int64?
    ) throws {
        let stat = try client.stat(path)
        if stat.isDirectory {
            try client.mkdir(toPath)

            let list = try listDirectory(client: client, path: path, recursive: recursive, token: token)
                .sortedByPath(.orderedAscending)
            let overallSize = list.overallSize

            var totalCopied: Int64 = 0
            for item in list {
                try token?.checkCancellation()
                let itemPath = try item.path.unwrap()
                // Compare trimmed against trimmed, or the anchored match fails
                // for source paths with a leading path separator.
                let destPath = itemPath.trimmedPath
                    .replacingOccurrences(
                        of: path.trimmedPath, with: toPath.trimmedPath, options: .anchored
                    )
                if item.isDirectory {
                    try client.mkdir(destPath)
                } else {
                    let bytes = try handle(
                        client, itemPath, destPath
                    ) { [totalCopied] bytes, soFar, _ -> Int64? in
                        guard token?.isCancelled != true else { return nil }
                        if let progress {
                            // soFar is the cumulative offset within the current
                            // file; bytes is only the last chunk's length.
                            return progress(totalCopied + soFar, overallSize) ? bytes : nil
                        } else {
                            return bytes
                        }
                    }
                    if let bytes {
                        totalCopied += bytes
                    } else {
                        try token?.checkCancellation()
                        break
                    }
                }
            }
        } else {
            _ = try handle(
                client, path, toPath
            ) { bytes, soFar, total -> Int64? in
                guard token?.isCancelled != true else { return nil }
                if let progress {
                    return progress(soFar, total) ? bytes : nil
                } else {
                    return bytes
                }
            }
            try token?.checkCancellation()
        }
    }

    private func copyFile(
        client: SMB2Client, fromPath path: String, toPath: String, progress: CopyProgressHandler
    ) throws -> Int64? {
        let fileSource = try SMB2FileHandle(forReadingAtPath: path, on: client)
        let size = try Int64(fileSource.fstat().smb2_size)
        let sourceKey: IOCtl.RequestResumeKey = try fileSource.fcntl(command: .srvRequestResumeKey)
        // MS-SMB2 3.3.5.15.6 default server limits: at most 16 chunks per
        // request, 1 MiB per chunk, 16 MiB total. Batch up to the defaults and
        // fall back to single-chunk requests if the server rejects them.
        let chunkSize: UInt64 = 1_048_576
        let maxChunksPerBatch = 16
        let fileDest = try SMB2FileHandle(forCreatingIfNotExistsAtPath: toPath, on: client)
        var shouldContinue = true
        var batchingSupported = true
        let total = UInt64(size)
        var offset: UInt64 = 0
        while offset < total, shouldContinue {
            var chunks: [IOCtl.SrvCopyChunk] = []
            var batchEnd = offset
            while chunks.count < (batchingSupported ? maxChunksPerBatch : 1), batchEnd < total {
                // min in UInt64 first: converting the remaining length straight
                // to UInt32 traps for files of 4 GiB or larger.
                let length = UInt32(min(total - batchEnd, chunkSize))
                chunks.append(
                    IOCtl.SrvCopyChunk(sourceOffset: batchEnd, targetOffset: batchEnd, length: length)
                )
                batchEnd += UInt64(length)
            }

            do {
                let chunkCopy = IOCtl.SrvCopyChunkCopy(sourceKey: sourceKey.resumeKey, chunks: chunks)
                try fileDest.fcntl(command: .srvCopyChunk, args: chunkCopy)
            } catch let error as POSIXError where batchingSupported && chunks.count > 1 && error.code == .EINVAL {
                // Server enforces stricter chunk-count/size limits than the
                // protocol defaults; redo this range one chunk at a time.
                batchingSupported = false
                continue
            }

            if let progress {
                shouldContinue = progress(Int64(batchEnd - offset), Int64(batchEnd), size) != nil
            }
            offset = batchEnd
        }
        return shouldContinue ? size : nil
    }

    private func copyContentsOfFile(
        client: SMB2Client, fromPath path: String, toPath: String, progress: CopyProgressHandler
    ) throws -> Int64? {
        let fileRead = try SMB2FileHandle(forReadingAtPath: path, on: client)
        let size = try Int64(fileRead.fstat().smb2_size)
        let fileWrite = try SMB2FileHandle(forCreatingIfNotExistsAtPath: toPath, on: client)
        var shouldContinue = true
        var written = 0
        while shouldContinue {
            let data = try fileRead.read()
            written += try fileWrite.write(data: data)
            let offset = try fileRead.seek(offset: 0, from: .current)
            if let progress {
                shouldContinue = progress(Int64(written), offset, size) != nil
            }
            shouldContinue = shouldContinue && !data.isEmpty
        }
        try fileWrite.fsync()
        return shouldContinue ? Int64(written) : nil
    }

    private func removeDirectory(
        client: SMB2Client, path: String, recursive: Bool,
        token: SMB2CancellationToken? = nil
    ) throws {
        if recursive {
            // To delete directory recursively, first we list directory contents recursively,
            // Then sort path descending which will put child files before containing directory,
            // Then we will unlink/rmdir every entry.
            //
            // This block will only delete children of directory, the path itself will removed after if block.
            let list = try listDirectory(client: client, path: path, recursive: true, token: token)
                .sortedByPath(.orderedDescending)

            for item in list {
                try token?.checkCancellation()
                let itemPath = try item.path.unwrap()
                if item.isDirectory {
                    try client.rmdir(itemPath)
                } else {
                    try client.unlink(itemPath)
                }
            }
        }

        try client.rmdir(path)
    }

    /// The server ended the file before the size it had reported, e.g. because
    /// it was truncated meanwhile. Must not pass for a complete transfer.
    private static func unexpectedEndOfFile(at offset: Int64, of size: Int64) -> POSIXError {
        POSIXError(.ioError, description: "File ended after \(offset) of \(size) bytes.")
    }

    private func readData(
        client: SMB2Client, path: String, range: Range<Int64>, progress: ReadProgressHandler,
        token: SMB2CancellationToken? = nil
    ) throws -> Data {
        let file = try SMB2FileHandle(forReadingAtPath: path, on: client)
        let filesize = try Int64(file.fstat().smb2_size)
        let length = range.upperBound - range.lowerBound
        let size = max(0, min(length, filesize - range.lowerBound))

        var collected = Data(capacity: Int(size))
        try file.seek(offset: range.lowerBound, from: .start)
        var shouldContinue = true
        while shouldContinue {
            try token?.checkCancellation()
            let prefCount = Int(min(Int64(file.optimizedReadSize), size - Int64(collected.count)))
            guard prefCount > 0 else {
                break
            }

            let data = try file.read(length: prefCount)
            if data.isEmpty {
                throw Self.unexpectedEndOfFile(at: range.lowerBound + Int64(collected.count), of: filesize)
            }
            collected.append(data)
            shouldContinue = progress?(Int64(collected.count), size) ?? true
        }
        return collected
    }

    private func read(
        client: SMB2Client, path: String, range: Range<Int64> = 0..<Int64.max,
        to stream: OutputStream, progress: ReadProgressHandler,
        token: SMB2CancellationToken? = nil
    ) throws {
        let file = try SMB2FileHandle(forReadingAtPath: path, on: client)
        let filesize = try Int64(file.fstat().smb2_size)
        let length = range.upperBound - range.lowerBound
        let size = min(length, filesize - range.lowerBound)

        try stream.withOpenStream {
            var shouldContinue = true
            var sent: Int64 = 0
            try file.seek(offset: range.lowerBound, from: .start)
            while shouldContinue {
                try token?.checkCancellation()
                let prefCount = Int(min(Int64(file.optimizedReadSize), Int64(size - sent)))
                guard prefCount > 0 else {
                    break
                }

                let data = try file.read(length: prefCount)
                if data.isEmpty {
                    throw Self.unexpectedEndOfFile(at: range.lowerBound + sent, of: filesize)
                }
                let written = try stream.write(data)
                guard written == data.count else {
                    throw POSIXError(
                        .ioError, description: "Inconsistency in reading from SMB file handle."
                    )
                }
                sent += Int64(written)
                shouldContinue = progress?(sent, size) ?? true
            }
        }
    }

    private func write(
        client: SMB2Client, from stream: InputStream, toPath: String,
        offset: Int64? = nil, chunkSize: Int = 0, progress: WriteProgressHandler,
        token: SMB2CancellationToken? = nil
    ) throws {
        let file: SMB2FileHandle
        if let offset {
            try client.resize(toPath, to: .init(offset))
            file = try SMB2FileHandle(forOutputAtPath: toPath, on: client)
            try file.seek(offset: offset, from: .start)
        } else {
            file = try SMB2FileHandle(forCreatingIfNotExistsAtPath: toPath, on: client)
        }
        let chunkSize = chunkSize > 0 ? chunkSize : file.optimizedWriteSize
        guard chunkSize > 0 else {
            throw POSIXError(.socketNotConnected, description: "SMB2 server not connected.")
        }
        var totalWritten: UInt64 = 0

        try stream.withOpenStream {
            while true {
                try token?.checkCancellation()
                let segment = try stream.readData(maxLength: chunkSize)
                if segment.isEmpty {
                    break
                }
                let written = try file.write(toAbsoluteOffset: UInt64(offset ?? 0) + totalWritten, data: segment)
                if written != segment.count {
                    throw POSIXError(
                        .ioError, description: "Inconsistency in writing to SMB file handle."
                    )
                }

                totalWritten += UInt64(segment.count)
                if let shouldContinue = progress?(Int64(totalWritten)), !shouldContinue {
                    break
                }
            }
        }

        try file.fsync()
    }
}

/// A single failed item from a batch operation; the batch itself continues
/// past failures and reports them collectively.
public struct SMB2BatchFailure: @unchecked Sendable {
    /// Source path of the item that failed.
    public let path: String
    /// The error thrown while processing this item.
    public let error: any Error
}
