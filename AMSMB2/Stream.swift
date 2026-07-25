//
//  Stream.swift
//  AMSMB2
//
//  Created by Amir Abbas on 10/14/24.
//  Copyright © 2024 Mousavian. Distributed under MIT license.
//  All rights reserved.
//

import Foundation

extension Stream {
    func withOpenStream(_ handler: () throws -> Void) rethrows {
        let shouldCloseStream = streamStatus == .notOpen
        if streamStatus == .notOpen {
            open()
        }
        defer {
            if shouldCloseStream {
                close()
            }
        }
        try handler()
    }
    
    func withOpenStream(_ handler: () async throws -> Void) async rethrows {
        let shouldCloseStream = streamStatus == .notOpen
        if streamStatus == .notOpen {
            open()
        }
        defer {
            if shouldCloseStream {
                close()
            }
        }
        try await handler()
    }
}

extension InputStream {
    func readData(maxLength length: Int) throws -> Data {
        var buffer = [UInt8](repeating: 0, count: length)
        let result = read(&buffer, maxLength: buffer.count)
        if result < 0 {
            throw streamError ?? POSIXError(.ioError, description: "Unknown stream error.")
        } else {
            return Data(buffer.prefix(result))
        }
    }
}

extension OutputStream {
    func write<DataType: DataProtocol>(_ data: DataType) throws -> Int {
        let buffer = data as? Data ?? Data(data)
        guard !buffer.isEmpty else { return 0 }
        let result = buffer.withUnsafeBytes { raw in
            write(raw.bindMemory(to: UInt8.self).baseAddress!, maxLength: raw.count)
        }
        if result < 0 {
            throw streamError ?? POSIXError(.ioError, description: "Unknown stream error.")
        } else {
            return result
        }
    }
}

extension AsyncThrowingStream where Element == Data, Failure == any Error {
    init(url: URL, offset: UInt64 = 0, chunkSize: Int = 1_048_576) {
        self.init { continuation in
            // Read in a task so constructing the stream doesn't synchronously
            // read (and buffer) the entire file on the calling thread.
            let task = Task {
                do {
                    let fileHandle = try FileHandle(forReadingFrom: url)
                    defer {
                        try? fileHandle.close()
                    }
                    if offset > 0 {
                        if #available(macOS 10.15.4, iOS 13.4, watchOS 6.2, tvOS 13.4, *) {
                            try fileHandle.seek(toOffset: offset)
                        } else {
                            fileHandle.seek(toFileOffset: offset)
                        }
                    }

                    while !Task.isCancelled {
                        let data: Data?
                        if #available(macOS 10.15.4, iOS 13.4, watchOS 6.2, tvOS 13.4, *) {
                            data = try fileHandle.read(upToCount: chunkSize)
                        } else {
                            data = fileHandle.readData(ofLength: chunkSize)
                        }
                        if let data = data, !data.isEmpty {
                            continuation.yield(data)
                        } else {
                            break
                        }
                    }
                    continuation.finish()
                } catch {
                    continuation.finish(throwing: error)
                }
            }
            continuation.onTermination = { _ in task.cancel() }
        }
    }
    
    func write(toFileAt file: URL) async throws {
        guard let stream = OutputStream(url: file, append: false) else {
            throw POSIXError(.noSuchFileOrDirectory, description: nil)
        }
        try await stream.withOpenStream {
            for try await data in self {
                _ = try stream.write(data)
            }
        }
    }
}

public class AsyncInputStream<Seq>: InputStream, @unchecked Sendable where Seq: AsyncSequence, Seq.Element: DataProtocol, Seq: SendableMetatype, Seq.Element: SendableMetatype, Seq.AsyncIterator: SendableMetatype {
    /// Producer stops fetching ahead once this many bytes are buffered.
    private static var maxBufferedBytes: Int { 8 * 1_048_576 }

    private var stream: Seq
    private var iterator: Seq.AsyncIterator
    private var buffer = Data()
    private var isProducerFinished = false
    private var _streamError: (any Error)?
    private var _streamStatus: Stream.Status = .notOpen
    private let condition = NSCondition()
    private var producerTask: Task<Void, Never>?

    init(stream: Seq) {
        self.stream = stream
        self.iterator = stream.makeAsyncIterator()
        super.init(data: Data())
        prefetchData()
    }

    deinit {
        producerTask?.cancel()
    }

    override public var streamStatus: Stream.Status {
        condition.lock()
        defer { condition.unlock() }
        return _streamStatus
    }

    override public func open() {
        condition.lock()
        defer { condition.unlock() }
        _streamStatus = .open
    }

    override public func close() {
        condition.lock()
        _streamStatus = .closed
        // Wake a producer waiting for buffer space so it can exit.
        condition.broadcast()
        condition.unlock()
        producerTask?.cancel()
    }

    override public var streamError: (any Error)? {
        condition.lock()
        defer { condition.unlock() }
        return _streamError
    }

    override public func read(_ outBuffer: UnsafeMutablePointer<UInt8>, maxLength len: Int) -> Int {
        condition.lock()
        defer { condition.unlock() }

        switch _streamStatus {
        case .notOpen, .closed, .error, .opening:
            return -1
        case .atEnd:
            return 0
        case .open, .reading, .writing:
            break
        @unknown default:
            break
        }

        // "No data buffered yet" is not EOF or an error: block until the
        // producer yields more bytes, finishes, or fails.
        while buffer.isEmpty, !isProducerFinished, _streamError == nil, _streamStatus != .closed {
            condition.wait()
        }

        if _streamError != nil {
            _streamStatus = .error
            return -1
        }
        guard _streamStatus != .closed else { return -1 }
        if buffer.isEmpty {
            _streamStatus = .atEnd
            return 0
        }

        let bytesToCopy = min(len, buffer.count)
        buffer.copyBytes(to: outBuffer, from: 0..<bytesToCopy)
        buffer.removeSubrange(0..<bytesToCopy)

        if buffer.isEmpty, isProducerFinished {
            _streamStatus = .atEnd
        }

        // Wake a producer waiting for buffer space.
        condition.broadcast()
        return bytesToCopy
    }

    override public var hasBytesAvailable: Bool {
        condition.lock()
        defer { condition.unlock() }
        return !buffer.isEmpty || !isProducerFinished
    }

    private func prefetchData() {
        producerTask = Task { @Sendable [weak self] in
            do {
                while true {
                    guard let self else { return }
                    guard let data = try await self.iterator.next() else { break }
                    guard self.produce(Data(data)) else { return }
                }
                self?.finishProducing(error: nil)
            } catch {
                self?.finishProducing(error: error)
            }
        }
    }

    /// Appends produced data, waiting while the buffer is full.
    /// Returns `false` when the stream was closed and production should stop.
    private func produce(_ data: Data) -> Bool {
        condition.lock()
        defer { condition.unlock() }
        while buffer.count >= Self.maxBufferedBytes, _streamStatus != .closed {
            condition.wait()
        }
        guard _streamStatus != .closed else { return false }
        buffer.append(data)
        condition.broadcast()
        return true
    }

    private func finishProducing(error: (any Error)?) {
        condition.lock()
        defer { condition.unlock() }
        isProducerFinished = true
        if let error {
            _streamError = error
            _streamStatus = .error
        }
        condition.broadcast()
    }
}
