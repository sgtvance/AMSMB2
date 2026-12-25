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
