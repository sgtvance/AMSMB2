//
//  Directory.swift
//  AMSMB2
//
//  Created by Amir Abbas on 5/20/18.
//  Copyright © 2018 Mousavian. Distributed under MIT license.
//  All rights reserved.
//

import Foundation
import SMB2

/// The entries of a directory.
///
/// They are copied while the reply is being handled: libsmb2 frees an open
/// directory together with its context, which any other operation on the same
/// connection can trigger when the connection drops.
struct SMB2Directory: RandomAccessCollection {
    struct Entry {
        let name: String
        let st: smb2_stat_64
    }

    private let entries: [Entry]

    init(_ path: String, on client: SMB2Client) throws {
        let (_, result) = try client.async_await(dataHandler: Self.read) { context, cbPtr -> Int32 in
            smb2_opendir_async(context, path, SMB2Client.generic_handler, cbPtr)
        }
        self.entries = result.entries
        // Without a context the directory is already gone.
        try? client.withThreadSafeContext { context in
            smb2_closedir(context, .init(result.handle))
        }
    }

    private static func read(
        _: SMB2Client, _ dataPtr: UnsafeMutableRawPointer?
    ) throws -> (handle: OpaquePointer, entries: [Entry]) {
        let handle = try OpaquePointer(dataPtr.unwrap())
        var entries = [Entry]()
        while let entry = smb2_readdir(nil, .init(handle))?.pointee {
            entries.append(Entry(name: String(cString: entry.name), st: entry.st))
        }
        return (handle, entries)
    }

    var startIndex: Int { entries.startIndex }
    var endIndex: Int { entries.endIndex }
    subscript(index: Int) -> Entry { entries[index] }
}
