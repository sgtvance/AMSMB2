//
//  AMSMB2+Verification.swift
//  AMSMB2
//
//  Created by AMSMB2 contributors on 7/25/26.
//  Copyright © 2026 Mousavian. Distributed under MIT license.
//  All rights reserved.
//

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#endif

/// How thoroughly ``SMB2Manager/verifyItem(atPath:against:method:)`` compares
/// the remote item with the local file.
public enum SMB2VerificationMethod: Sendable {
    /// Compares file sizes only — no extra data transfer.
    case size
    /// Compares sizes, then SHA-256 digests of both contents. The remote file
    /// is read back in full to hash it, so this costs a second download.
    /// Unavailable on platforms without CryptoKit.
    case sizeAndSHA256
}

extension SMB2Manager {
    /**
     Verifies that the remote item at `path` and the local file at `url` have
     the same contents, throwing a descriptive error on mismatch.

     Use after an upload or download when integrity matters more than time:
     `.size` is free; `.sizeAndSHA256` re-reads the remote file to hash it.

     - Parameters:
       - atPath: path of the remote file.
       - against: url of the local file to compare with.
       - method: how thoroughly to compare; default is `.size`.
     */
    public func verifyItem(
        atPath path: String, against url: URL, method: SMB2VerificationMethod = .size
    ) async throws {
        guard url.isFileURL else {
            throw POSIXError(.ioError, description: "Given URL is not a local file.")
        }
        let attributes = try await attributesOfItem(atPath: path)
        let remoteSize = (attributes[.fileSizeKey] as? NSNumber)?.int64Value ?? -1
        let localSize = (try? FileManager.default.attributesOfItem(atPath: url.path)[.size] as? NSNumber)?
            .int64Value ?? -1
        guard remoteSize == localSize, remoteSize >= 0 else {
            throw POSIXError(
                .ioError,
                description: "Verification failed: remote size (\(remoteSize)) does not match local size (\(localSize))."
            )
        }

        guard method == .sizeAndSHA256 else { return }
#if canImport(CryptoKit)
        var remoteHasher = SHA256()
        for try await chunk in contents(atPath: path, range: Range<UInt64>?.none) {
            remoteHasher.update(data: chunk)
        }
        let remoteDigest = remoteHasher.finalize()

        var localHasher = SHA256()
        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }
        while let chunk = try file.read(upToCount: 1_048_576), !chunk.isEmpty {
            localHasher.update(data: chunk)
        }
        let localDigest = localHasher.finalize()

        guard remoteDigest == localDigest else {
            throw POSIXError(
                .ioError,
                description: "Verification failed: SHA-256 digests do not match."
            )
        }
#else
        throw POSIXError(
            .notSupported,
            description: "Hash verification requires CryptoKit, unavailable on this platform."
        )
#endif
    }
}
