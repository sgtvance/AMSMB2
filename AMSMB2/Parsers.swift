//
//  Parsers.swift
//  AMSMB2
//
//  Created by Amir Abbas on 10/29/19.
//  Copyright © 2019 Mousavian. Distributed under MIT license.
//  All rights reserved.
//

import Foundation
import SMB2
import SMB2.Raw

struct EmptyReply: DecodableResponse {
    init(data _: Data) throws {}
    init(_: SMB2Client, _: UnsafeMutableRawPointer?) throws {}
}

extension String {
    init(_: SMB2Client, _ dataPtr: UnsafeMutableRawPointer?) throws {
        self = try String(cString: dataPtr.unwrap().assumingMemoryBound(to: Int8.self))
    }
}

extension Array where Element == SMB2Share {
    init(_ client: SMB2Client, _ dataPtr: UnsafeMutableRawPointer?) throws {
        defer { smb2_free_data(client.context, dataPtr) }
        let reply = try dataPtr.unwrap().assumingMemoryBound(to: smb2_share_enum_reply.self).pointee
        guard reply.level == SMB2_SHARE_INFO_1.rawValue else {
            throw POSIXError(.badMessage, description: "Unexpected share info level.")
        }
        self = UnsafeBufferPointer(
            start: reply.share_info.info_1, count: Int(reply.entries_read)
        ).map {
            // A NULL unique pointer on the wire is imported as nil (e.g. a share
            // with no remark); don't crash on it.
            SMB2Share(
                name: $0.netname.map { String(cString: $0) } ?? "",
                props: .init(rawValue: $0.type),
                comment: $0.remark.map { String(cString: $0) } ?? ""
            )
        }
    }
}

extension Array where Element == SMB2FileChangeInfo {
    init(_ client: SMB2Client, _ dataPtr: UnsafeMutableRawPointer?) throws {
        var result = [SMB2FileChangeInfo]()
        if let dataPtr {
            let head = dataPtr.assumingMemoryBound(to: smb2_file_notify_change_information.self)
            // libsmb2's notify_change_cb allocates the list and transfers ownership
            // to this callback; it must be released with the matching free function.
            defer { free_smb2_file_notify_change_information(client.context, head) }
            var node: UnsafeMutablePointer<smb2_file_notify_change_information>? = head
            while let current = node {
                if current.pointee.name != nil {
                    result.append(.init(current.pointee))
                }
                node = current.pointee.next
            }
        }
        self = result
    }
}

extension OpaquePointer {
    init(_: SMB2Client, _ dataPtr: UnsafeMutableRawPointer?) throws {
        self = try OpaquePointer(dataPtr.unwrap())
    }
}

struct SMB2FileID: RawRepresentable {
    let rawValue: smb2_file_id
    
    init?(rawValue: smb2_file_id) {
        self.rawValue = rawValue
    }
    
    init(_: SMB2Client, _ dataPtr: UnsafeMutableRawPointer?) throws {
        self.rawValue = try dataPtr.unwrap().assumingMemoryBound(to: smb2_create_reply.self).pointee
            .file_id
    }
}

extension DecodableResponse {
    init(_ client: SMB2Client, _ dataPtr: UnsafeMutableRawPointer?) throws {
        let reply = try dataPtr.unwrap().assumingMemoryBound(to: smb2_ioctl_reply.self).pointee
        guard reply.output_count > 0, let output = reply.output else {
            self = try Self(data: .init())
            return
        }
// Check memory validity in order to prevent crash on invalid pointers
#if canImport(Darwin)
        let pageSize = sysconf(_SC_PAGESIZE)
        let base = UnsafeMutableRawPointer(bitPattern: (size_t(bitPattern: output) / pageSize) * pageSize)
        if msync(base, pageSize, MS_ASYNC) != 0 {
            // The pointer is not backed by mapped memory: freeing it would
            // crash exactly like reading it (smb2_free_data dereferences a
            // header derived from it), so deliberately leak on this path.
            self = try Self(data: .init())
            return
        }
#endif
        defer { smb2_free_data(client.context, output) }
        // `output_count` is what the server put on the wire, but for these requests
        // libsmb2 hands out a decoded struct of its own instead of the wire bytes.
        // Never read past it.
        let available: Int
        switch reply.ctl_code {
        case UInt32(SMB2_FSCTL_SRV_REQUEST_RESUME_KEY):
            available = MemoryLayout<smb2_srv_copychunk_resume_key>.size
        case UInt32(SMB2_FSCTL_SRV_COPYCHUNK), UInt32(SMB2_FSCTL_SRV_COPYCHUNK_WRITE):
            available = MemoryLayout<smb2_srv_copychunk_reply>.size
        case UInt32(SMB2_FSCTL_GET_REPARSE_POINT):
            // Holds pointers, not the reparse buffer; use readlink() for the target.
            throw POSIXError(.notSupported, description: "Raw reparse data is not available.")
        default:
            available = Int(reply.output_count)
        }
        let data = Data(bytes: output, count: min(available, Int(reply.output_count)))
        self = try Self(data: data)
    }
}
