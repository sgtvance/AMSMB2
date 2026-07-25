//
//  AMSMB2+Progress.swift
//  AMSMB2
//
//  Created by AMSMB2 contributors on 7/25/26.
//  Copyright © 2026 Mousavian. Distributed under MIT license.
//  All rights reserved.
//

import Foundation

/// `Progress` is documented thread-safe; the box only exists to carry it into
/// `@Sendable` progress callbacks.
private final class ProgressBox: @unchecked Sendable {
    let value: Progress

    init(_ value: Progress) {
        self.value = value
    }
}

extension SMB2Manager {
    /**
     Downloads file contents to a local url, driving a Foundation `Progress`.

     The progress object's unit counts are byte counts; cancelling it (or the
     surrounding task) cancels the download. Composes with parent progress via
     `Progress.addChild(_:withPendingUnitCount:)` for SwiftUI `ProgressView`.

     - Parameters:
       - atPath: path of file to be downloaded from.
       - at: url of a local file to be written to.
       - resuming: continues from the local partial file's size when `true`.
       - progress: a `Progress` object updated with byte counts as the download runs.
     */
    public func downloadItem(
        atPath path: String, to url: URL, resuming: Bool = false, progress: Progress
    ) async throws {
        let token = SMB2CancellationToken()
        let box = ProgressBox(progress)
        progress.kind = .file
        progress.fileOperationKind = .downloading
        progress.cancellationHandler = { token.cancel() }
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                downloadItem(
                    atPath: path, to: url, resuming: resuming,
                    progress: { bytes, total in
                        if box.value.totalUnitCount != total {
                            box.value.totalUnitCount = total
                        }
                        box.value.completedUnitCount = bytes
                        return !box.value.isCancelled
                    },
                    cancellationToken: token,
                    completionHandler: asyncHandler(continuation)
                )
            }
        } onCancel: {
            token.cancel()
        }
    }

    /**
     Uploads local file contents to a new location, driving a Foundation `Progress`.

     The progress object's unit counts are byte counts; cancelling it (or the
     surrounding task) cancels the upload.

     - Parameters:
       - at: url of a local file to be uploaded from.
       - toPath: path of new file to be uploaded to.
       - resuming: continues from the remote file's current size when `true`.
       - progress: a `Progress` object updated with byte counts as the upload runs.
     */
    public func uploadItem(
        at url: URL, toPath path: String, resuming: Bool = false, progress: Progress
    ) async throws {
        let token = SMB2CancellationToken()
        let box = ProgressBox(progress)
        progress.kind = .file
        if #available(macOS 12.0, iOS 15.0, tvOS 15.0, watchOS 8.0, *) {
            progress.fileOperationKind = .uploading
        }
        progress.cancellationHandler = { token.cancel() }
        if let localSize = (try? FileManager.default.attributesOfItem(atPath: url.path)[.size] as? NSNumber)?.int64Value {
            progress.totalUnitCount = localSize
        }
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                uploadItem(
                    at: url, toPath: path, resuming: resuming,
                    progress: { bytes in
                        box.value.completedUnitCount = bytes
                        return !box.value.isCancelled
                    },
                    cancellationToken: token,
                    completionHandler: asyncHandler(continuation)
                )
            }
        } onCancel: {
            token.cancel()
        }
    }

    /**
     Fetches data contents of a file, driving a Foundation `Progress`.

     - Parameters:
       - atPath: path of file to be fetched.
       - progress: a `Progress` object updated with byte counts as the read runs.
     - Returns: a `Data` object which contains file contents.
     */
    public func contents(atPath path: String, progress: Progress) async throws -> Data {
        let token = SMB2CancellationToken()
        let box = ProgressBox(progress)
        progress.kind = .file
        progress.fileOperationKind = .downloading
        progress.cancellationHandler = { token.cancel() }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                contents(
                    atPath: path, range: Range<UInt64>?.none,
                    progress: { bytes, total in
                        if box.value.totalUnitCount != total {
                            box.value.totalUnitCount = total
                        }
                        box.value.completedUnitCount = bytes
                        return !box.value.isCancelled
                    },
                    cancellationToken: token,
                    completionHandler: asyncHandler(continuation)
                )
            }
        } onCancel: {
            token.cancel()
        }
    }

    /**
     Copies a file or directory server-side, driving a Foundation `Progress`.

     - Parameters:
       - atPath: path of file to be copied from.
       - toPath: path of new file to be copied to.
       - recursive: copies directory structure and files if path is directory.
       - progress: a `Progress` object updated with byte counts as the copy runs.
     */
    public func copyItem(
        atPath path: String, toPath: String, recursive: Bool, progress: Progress
    ) async throws {
        let token = SMB2CancellationToken()
        let box = ProgressBox(progress)
        progress.kind = .file
        progress.fileOperationKind = .copying
        progress.cancellationHandler = { token.cancel() }
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                copyItem(
                    atPath: path, toPath: toPath, recursive: recursive,
                    progress: { bytes, total in
                        if box.value.totalUnitCount != total {
                            box.value.totalUnitCount = total
                        }
                        box.value.completedUnitCount = bytes
                        return !box.value.isCancelled
                    },
                    cancellationToken: token,
                    completionHandler: asyncHandler(continuation)
                )
            }
        } onCancel: {
            token.cancel()
        }
    }
}
