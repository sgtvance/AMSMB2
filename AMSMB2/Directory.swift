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

/// A snapshot of a directory's entries.
struct SMB2Directory: RandomAccessCollection {
    struct Entry {
        let name: String
        let st: smb2_stat_64
    }

    private let entries: [Entry]

    init(_ path: String, on client: SMB2Client) throws {
        // `opendir` already fetches the whole listing. Copy it out and close the
        // directory before releasing the context: libsmb2 frees open directories
        // along with the context, which another thread's request may cause.
        self.entries = try client.withThreadSafeContext { context in
            let (_, handle) = try client.async_await(dataHandler: OpaquePointer.init) { context, cbPtr -> Int32 in
                smb2_opendir_async(context, path, SMB2Client.generic_handler, cbPtr)
            }
            let directory = UnsafeMutablePointer<smb2dir>(handle)
            defer { smb2_closedir(context, directory) }

            var entries = [Entry]()
            while let entry = smb2_readdir(context, directory)?.pointee {
                entries.append(Entry(name: String(cString: entry.name), st: entry.st))
            }
            return entries
        }
    }

    var startIndex: Int {
        entries.startIndex
    }

    var endIndex: Int {
        entries.endIndex
    }

    subscript(index: Int) -> Entry {
        entries[index]
    }
}
