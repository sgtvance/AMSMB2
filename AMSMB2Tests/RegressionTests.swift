//
//  RegressionTests.swift
//  AMSMB2
//
//  Copyright © 2026 Mousavian. Distributed under MIT license.
//  All rights reserved.
//

import Foundation
import XCTest
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
@testable import AMSMB2

/// Tests which don't need an SMB server.
final class RegressionTests: XCTestCase {
    private func manager(port: UInt16 = 1) throws -> SMB2Manager {
        let url = try XCTUnwrap(URL(string: "smb://127.0.0.1:\(port)"))
        return try XCTUnwrap(SMB2Manager(url: url, credential: nil))
    }

    private func connectError(_ manager: SMB2Manager) async -> POSIXError? {
        do {
            try await manager.connectShare(name: "share")
            return nil
        } catch {
            return error as? POSIXError
        }
    }

    // MARK: Shares

    func testShareTypeIgnoresFlags() {
        XCTAssertEqual(ShareProperties(rawValue: 0).type, .diskTree)
        XCTAssertEqual(ShareProperties(rawValue: 1).type, .printQueue)
        // Cluster, scale-out and DFS shares.
        XCTAssertEqual(ShareProperties(rawValue: 0x0200_0000).type, .diskTree)
        XCTAssertEqual(ShareProperties(rawValue: 0x0400_0000).type, .diskTree)
        XCTAssertEqual(ShareProperties(rawValue: 0x0800_0000).type, .diskTree)

        let hiddenIPC = ShareProperties(rawValue: 0x8000_0003)
        XCTAssertEqual(hiddenIPC.type, .ipc)
        XCTAssertTrue(hiddenIPC.isHidden)
        XCTAssertFalse(hiddenIPC.isTemporary)
        XCTAssertTrue(ShareProperties(rawValue: 0x4000_0000).isTemporary)
    }

    // MARK: Manager

    func testBatchesAcceptDuplicateSources() async throws {
        let smb = try manager()
        let items = [(atPath: "a", toPath: "b"), (atPath: "a", toPath: "c")]
        do {
            try await smb.moveItems(items)
            XCTFail("Expected a not connected error.")
        } catch let error as POSIXError {
            XCTAssertEqual(error.code, .ENOTCONN)
        }
        do {
            try await smb.copyItems(items, recursive: false)
            XCTFail("Expected a not connected error.")
        } catch let error as POSIXError {
            XCTAssertEqual(error.code, .ENOTCONN)
        }
    }

    func testCopyKeepsConnectionOptions() throws {
        let smb = try manager()
        smb.autoReconnect = true
        smb.useDedicatedTransferConnections = true
        let copy = try XCTUnwrap(smb.copy() as? SMB2Manager)
        XCTAssertTrue(copy.autoReconnect)
        XCTAssertTrue(copy.useDedicatedTransferConnections)
    }

    func testDecodingRejectsURLWithoutHost() {
        let json = Data(#"{"url":"smb:///share"}"#.utf8)
        XCTAssertThrowsError(try JSONDecoder().decode(SMB2Manager.self, from: json))
    }

    // MARK: Timeout

    func testTimeoutConversion() throws {
        XCTAssertEqual(SMB2Client.wholeSeconds(60), 60)
        XCTAssertEqual(SMB2Client.wholeSeconds(0.5), 1)
        for disabled in [0, -1, .infinity, -.infinity, .nan, .greatestFiniteMagnitude] as [TimeInterval] {
            XCTAssertEqual(SMB2Client.wholeSeconds(disabled), 0)
        }

        let client = try SMB2Client()
        for timeout in [0.5, -1, .infinity] as [TimeInterval] {
            client.timeout = timeout
            XCTAssertEqual(client.timeout, timeout)
        }
    }

    func testSubsecondTimeoutExpires() async throws {
        let server = try TCPListener(closesConnections: false)
        let smb = try manager(port: server.port)
        smb.timeout = 0.5
        let start = Date()
        let error = await connectError(smb)
        XCTAssertEqual(error?.code, .ETIMEDOUT)
        let elapsed = Date().timeIntervalSince(start)
        XCTAssertGreaterThanOrEqual(elapsed, 0.5)
        XCTAssertLessThan(elapsed, 5)
    }

    // MARK: Connection errors

    func testDroppedConnectionReportsConnectionReset() async throws {
        let server = try TCPListener(closesConnections: true)
        let error = await connectError(try manager(port: server.port))
        XCTAssertEqual(error?.code, .ECONNRESET)
    }

    func testRefusedConnectionReportsConnectionRefused() async throws {
        // Nothing listens on the port once its listener is gone.
        let port = try TCPListener(closesConnections: true).port
        let error = await connectError(try manager(port: port))
        XCTAssertEqual(error?.code, .ECONNREFUSED)
    }

    func testCallbackStatusMapping() {
        func code(_ result: Int32) -> POSIXErrorCode? {
            do {
                try SMB2Client.throwIfFailed(result, description: nil)
                return nil
            } catch {
                return (error as? POSIXError)?.code
            }
        }
        XCTAssertNil(code(0))
        XCTAssertNil(code(4096))
        XCTAssertEqual(code(-ENOENT), .ENOENT)
        // STATUS_IO_TIMEOUT, STATUS_ACCESS_DENIED
        XCTAssertEqual(code(Int32(bitPattern: 0xC000_00B5)), .ETIMEDOUT)
        XCTAssertEqual(code(Int32(bitPattern: 0xC000_0022)), .EACCES)
        // Must not overflow when negated.
        XCTAssertNotNil(code(.min))
    }

    /// The payload of these is an error structure, not the expected reply.
    func testFailureStatusDetection() {
        XCTAssertFalse(NTStatus.success.isFailure)
        // STATUS_NOTIFY_ENUM_DIR, STATUS_NO_MORE_FILES
        XCTAssertFalse(NTStatus(rawValue: 0x0000_010C as UInt32).isFailure)
        XCTAssertFalse(NTStatus(rawValue: 0x8000_0006 as UInt32).isFailure)
        // STATUS_STOPPED_ON_SYMLINK, STATUS_INVALID_PARAMETER
        XCTAssertTrue(NTStatus(rawValue: 0x8000_002D as UInt32).isFailure)
        XCTAssertTrue(NTStatus(rawValue: 0xC000_000D as UInt32).isFailure)
        XCTAssertTrue(NTStatus(rawValue: -EIO).isFailure)
    }

    // MARK: Concurrency

    /// Creating and destroying clients on several threads used to corrupt a
    /// list libsmb2 kept of all contexts.
    func testParallelClientLifecycle() {
        DispatchQueue.concurrentPerform(iterations: 8) { _ in
            for _ in 0..<2000 {
                let client = try? SMB2Client()
                XCTAssertEqual(client?.isActive, false)
            }
        }
    }
}

/// Accepts TCP connections on a loopback port, then either closes them right
/// away or keeps them open without ever answering.
private final class TCPListener: @unchecked Sendable {
    let port: UInt16
    private let descriptor: Int32

    init(closesConnections: Bool) throws {
        #if canImport(Darwin)
        let streamType = SOCK_STREAM
        #else
        let streamType = Int32(SOCK_STREAM.rawValue)
        #endif
        let descriptor = socket(AF_INET, streamType, 0)
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let isListening = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(descriptor, $0, length) == 0 && listen(descriptor, 4) == 0
                    && getsockname(descriptor, $0, &length) == 0
            }
        }
        guard isListening else {
            close(descriptor)
            throw POSIXError(.EADDRNOTAVAIL)
        }
        self.descriptor = descriptor
        self.port = UInt16(bigEndian: address.sin_port)
        Thread.detachNewThread {
            var connections = [Int32]()
            while true {
                let connection = accept(descriptor, nil, nil)
                guard connection >= 0 else { break }
                if closesConnections {
                    close(connection)
                } else {
                    connections.append(connection)
                }
            }
            connections.forEach { _ = close($0) }
        }
    }

    deinit {
        // Closing alone doesn't wake `accept` up on Linux.
        shutdown(descriptor, Int32(SHUT_RDWR))
        close(descriptor)
    }
}
