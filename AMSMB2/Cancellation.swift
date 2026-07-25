//
//  Cancellation.swift
//  AMSMB2
//
//  Created by AMSMB2 contributors on 7/25/26.
//  Copyright © 2026 Mousavian. Distributed under MIT license.
//  All rights reserved.
//

import Foundation

/// A token that allows an in-flight operation to be cancelled cooperatively.
///
/// Pass a token to a long-running operation's completion-handler API and call
/// ``cancel()`` from any thread; the operation stops between chunks and fails
/// with `CancellationError`. The `async` variants of transfer APIs create and
/// wire a token automatically, so cancelling the surrounding `Task` cancels
/// the operation — no token handling required.
///
/// - Note: Cancellation is checked between chunks (about every 1 MiB), not
///   during an individual network wait, so a hung server can still delay the
///   actual stop until the connection timeout fires.
public final class SMB2CancellationToken: @unchecked Sendable {
    private let lock = NSLock()
    private var _isCancelled = false

    public init() {}

    public var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return _isCancelled
    }

    /// Requests cancellation; safe to call from any thread, idempotent.
    public func cancel() {
        lock.lock()
        defer { lock.unlock() }
        _isCancelled = true
    }

    func checkCancellation() throws {
        if isCancelled {
            throw CancellationError()
        }
    }
}
