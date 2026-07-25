//
//  DirectoryQuery.swift
//  AMSMB2
//
//  Created by AMSMB2 contributors on 7/25/26.
//  Copyright © 2026 Mousavian. Distributed under MIT license.
//  All rights reserved.
//

import Foundation
import SMB2
import SMB2.Raw

extension NTStatus {
    static let noMoreFiles = Self(rawValue: SMB2_STATUS_NO_MORE_FILES)
}

/// One decoded FILE_ID_BOTH_DIRECTORY_INFORMATION entry (MS-FSCC 2.4.17).
struct SMB2DirectoryEntry {
    let name: String
    let fileAttributes: UInt32
    let size: UInt64
    let allocationSize: UInt64
    let creationTime: Date?
    let lastAccessTime: Date?
    let lastWriteTime: Date?
    let changeTime: Date?
    let fileId: UInt64

    var isDirectory: Bool {
        fileAttributes & UInt32(SMB2_FILE_ATTRIBUTE_DIRECTORY) != 0
    }

    private var resourceType: URLFileResourceType {
        if fileAttributes & UInt32(SMB2_FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return .symbolicLink
        }
        return isDirectory ? .directory : .regular
    }

    var resourceDictionary: [URLResourceKey: any Sendable] {
        var result = [URLResourceKey: any Sendable]()
        result[.nameKey] = name
        result[.fileSizeKey] = NSNumber(value: size)
        result[.fileAllocatedSizeKey] = NSNumber(value: allocationSize)
        result[.documentIdentifierKey] = NSNumber(value: fileId)
        result[.fileResourceTypeKey] = resourceType
        result[.isDirectoryKey] = NSNumber(value: resourceType == .directory)
        result[.isRegularFileKey] = NSNumber(value: resourceType == .regular)
        result[.isSymbolicLinkKey] = NSNumber(value: resourceType == .symbolicLink)
        result[.isHiddenKey] = NSNumber(value: fileAttributes & UInt32(SMB2_FILE_ATTRIBUTE_HIDDEN) != 0)
        result[.creationDateKey] = creationTime
        result[.contentAccessDateKey] = lastAccessTime
        result[.contentModificationDateKey] = lastWriteTime
        result[.attributeModificationDateKey] = changeTime
        return result
    }

    /// Parses the raw entry list of a QUERY_DIRECTORY reply.
    static func parseList(_ data: Data) -> [SMB2DirectoryEntry] {
        // Fixed part is 104 bytes, followed by the UTF-16LE name (MS-FSCC 2.4.17).
        let headerLength = Int(SMB2_FILEID_BOTH_DIRECTORY_INFORMATION_SIZE)
        var entries = [SMB2DirectoryEntry]()
        var offset = 0
        while offset >= 0, offset + headerLength <= data.count {
            let entry = data.dropFirst(offset)
            guard
                let nextOffset = entry.scanInt(offset: 0, as: UInt32.self),
                let nameLength = entry.scanInt(offset: 60, as: UInt32.self),
                headerLength + nameLength <= entry.count
            else {
                break
            }
            let nameData = entry.dropFirst(headerLength).prefix(nameLength)
            if let name = String(data: nameData, encoding: .utf16LittleEndian) {
                entries.append(
                    SMB2DirectoryEntry(
                        name: name,
                        fileAttributes: entry.scanValue(offset: 56, as: UInt32.self) ?? 0,
                        size: entry.scanValue(offset: 40, as: UInt64.self) ?? 0,
                        allocationSize: entry.scanValue(offset: 48, as: UInt64.self) ?? 0,
                        creationTime: Date(filetime: entry.scanValue(offset: 8, as: UInt64.self) ?? 0),
                        lastAccessTime: Date(filetime: entry.scanValue(offset: 16, as: UInt64.self) ?? 0),
                        lastWriteTime: Date(filetime: entry.scanValue(offset: 24, as: UInt64.self) ?? 0),
                        changeTime: Date(filetime: entry.scanValue(offset: 32, as: UInt64.self) ?? 0),
                        fileId: entry.scanValue(offset: 96, as: UInt64.self) ?? 0
                    )
                )
            }
            guard nextOffset > 0 else { break }
            offset += nextOffset
        }
        return entries
    }
}

extension Date {
    /// Converts a Windows FILETIME (100 ns ticks since 1601-01-01) to `Date`;
    /// zero means "not set".
    fileprivate init?(filetime: UInt64) {
        guard filetime > 0 else { return nil }
        self.init(
            timeIntervalSince1970: Double(filetime) / 10_000_000 - 11_644_473_600
        )
    }
}

/// Copies the raw output buffer of a QUERY_DIRECTORY reply; the buffer points
/// into the incoming pdu and is only valid during the callback.
private struct QueryDirectoryRawReply {
    let data: Data

    init(_: SMB2Client, _ dataPtr: UnsafeMutableRawPointer?) throws {
        guard let dataPtr else {
            self.data = Data()
            return
        }
        let reply = dataPtr.assumingMemoryBound(to: smb2_query_directory_reply.self).pointee
        guard reply.output_buffer_length > 0, let buffer = reply.output_buffer else {
            self.data = Data()
            return
        }
        self.data = Data(bytes: buffer, count: Int(reply.output_buffer_length))
    }
}

extension SMB2FileHandle {
    /// Fetches the next page of directory entries whose names match `pattern`
    /// (`*` and `?` wildcards, matched by the server). Returns `nil` once the
    /// server reports no more files. The handle must be an open directory.
    func queryDirectory(pattern: String) throws -> [SMB2DirectoryEntry]? {
        let (status, reply) = try pattern.withCString { pattern in
            try client.async_await_pdu(dataHandler: QueryDirectoryRawReply.init) {
                context, cbPtr -> UnsafeMutablePointer<smb2_pdu>? in
                var req = smb2_query_directory_request()
                req.file_information_class = .init(SMB2_FILE_ID_BOTH_DIRECTORY_INFORMATION)
                req.flags = 0
                req.file_id = fileId.uuid
                req.output_buffer_length = 65535
                // The name is converted into the pdu synchronously by libsmb2.
                req.name = pattern
                return smb2_cmd_query_directory_async(context, &req, SMB2Client.generic_handler, cbPtr)
            }
        }
        if NTStatus(rawValue: status) == .noMoreFiles {
            return nil
        }
        return SMB2DirectoryEntry.parseList(reply.data)
    }
}
