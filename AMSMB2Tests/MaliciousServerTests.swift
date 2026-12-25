//
//  MaliciousServerTests.swift
//  AMSMB2
//
//  Replies a well-behaved server never sends must not make the client read
//  outside of its buffers, and encryption demanded by the caller must stay
//  mandatory. Run with `--sanitize address` to also catch small over-reads.
//
//  Distributed under MIT license.
//

import SMB2
import SMB2.Internal
import XCTest
@testable import AMSMB2

final class MaliciousServerTests: XCTestCase {
    /// CVE-2026-110712: `FileNameLength` larger than the reply.
    func testFileAllInfoWithOversizedNameStaysInBounds() throws {
        let client = try SMB2Client()
        let length = 104
        let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: length)
        defer { buffer.deallocate() }
        buffer.update(repeating: 0x41, count: length)
        UnsafeMutableRawPointer(buffer).storeBytes(
            of: UInt32(0x0001_0000).littleEndian, toByteOffset: 96, as: UInt32.self
        )

        try client.withThreadSafeContext { context in
            let info = try smb2_alloc_init(context, MemoryLayout<smb2_file_all_info>.size).unwrap()
            defer { smb2_free_data(context, info) }
            var vector = smb2_iovec()
            vector.buf = buffer
            vector.len = length
            let info64 = info.assumingMemoryBound(to: smb2_file_all_info.self)
            if smb2_decode_file_all_info(context, info, info64, &vector) == 0,
               let name = info64.pointee.name
            {
                // Two UTF-16 units are really there, at most three UTF-8 bytes each.
                XCTAssertLessThanOrEqual(strlen(UnsafeRawPointer(name).assumingMemoryBound(to: CChar.self)), 6)
            }
        }
    }

    /// libsmb2 decodes these replies into small structures of its own, whatever
    /// `output_count` the server claimed.
    func testIoctlReplyIsNotReadPastDecodedStructure() throws {
        for (code, size) in [
            (SMB2_FSCTL_SRV_REQUEST_RESUME_KEY, 24), (SMB2_FSCTL_SRV_COPYCHUNK_WRITE, 12),
        ] {
            let client = try SMB2Client()
            var reply = smb2_ioctl_reply()
            reply.ctl_code = UInt32(code)
            reply.output_count = 60000
            reply.output = try client.withThreadSafeContext { context in
                try smb2_alloc_init(context, size).unwrap()
            }
            let decoded = try withUnsafeMutablePointer(to: &reply) {
                try RawReply(client, UnsafeMutableRawPointer($0))
            }
            XCTAssertEqual(decoded.data.count, size)
        }
    }

    func testRequiredEncryptionIsMandatoryAndOptionalStaysAvailable() throws {
        let client = try SMB2Client()
        XCTAssertFalse(client.isSealRequired)
        client.seal = true
        XCTAssertTrue(client.isSealRequired)
        XCTAssertEqual(client.context?.pointee.seal_requested, Int8(SMB2_SEAL_MUST))
        client.seal = false
        // Not SMB2_SEAL_NONE, which would refuse servers that insist on encryption.
        XCTAssertEqual(client.context?.pointee.seal_requested, Int8(SMB2_SEAL_MAYBE))
    }
}

private struct RawReply: DecodableResponse {
    let data: Data

    init(data: Data) throws {
        self.data = data
    }
}

final class FileDateTests: XCTestCase {
    /// What libsmb2 makes of a FILETIME in a directory listing.
    private func values(fileTime: UInt64) -> [URLResourceKey: any Sendable] {
        var time = smb2_timeval()
        smb2_win_to_timeval(fileTime, &time)
        var stat = smb2_stat_64()
        // The same implicit conversion to unsigned as in C.
        let seconds = UInt64(bitPattern: Int64(time.tv_sec))
        let nanoseconds = UInt64(time.tv_usec) * 1000
        stat.smb2_btime = seconds
        stat.smb2_btime_nsec = nanoseconds
        stat.smb2_atime = seconds
        stat.smb2_atime_nsec = nanoseconds
        stat.smb2_mtime = seconds
        stat.smb2_mtime_nsec = nanoseconds
        stat.smb2_ctime = seconds
        stat.smb2_ctime_nsec = nanoseconds
        var result = [URLResourceKey: any Sendable]()
        stat.populateResourceValue(&result)
        return result
    }

    /// One such file used to crash the client whenever its folder was listed.
    func testDatesBefore1970() {
        let epoch: UInt64 = 116_444_736_000_000_000
        for (seconds, expected) in [(-1.5, -1.5), (-315_619_200, -315_619_200), (0, 0), (1_700_000_000, 1_700_000_000)] {
            let fileTime = UInt64(Int64(epoch) + Int64(seconds * 10_000_000))
            let dates = values(fileTime: fileTime)
            for key in [URLResourceKey.contentModificationDateKey, .creationDateKey, .contentAccessDateKey, .attributeModificationDateKey] {
                XCTAssertEqual((dates[key] as? Date)?.timeIntervalSince1970 ?? .nan, expected, accuracy: 0.001)
            }
        }
    }

    /// Servers send 0 for a date they don't know.
    func testEmptyDateIsNoDate() {
        let dates = values(fileTime: 0)
        XCTAssertNil(dates[.contentModificationDateKey])
        XCTAssertNil(dates[.creationDateKey])
        XCTAssertNotNil(dates[.fileSizeKey])
    }

    /// Every value the server can send, not only sensible ones.
    func testExtremeDatesDoNotTrap() {
        for fileTime in [10, 116_444_735_999_999_999, UInt64(Int64.max), UInt64(Int64.max) + 1, .max] {
            XCTAssertNotNil(values(fileTime: fileTime)[.contentModificationDateKey])
        }
    }

    func testDatesBefore1970AreWrittenBack() {
        let time = timespec(Date(timeIntervalSince1970: -1.5))
        XCTAssertEqual(time.tv_sec, -2)
        XCTAssertEqual(time.tv_nsec, 500_000_000)
    }
}
