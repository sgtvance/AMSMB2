//
//  Discovery.swift
//  AMSMB2
//
//  Created by AMSMB2 contributors on 7/25/26.
//  Copyright © 2026 Mousavian. Distributed under MIT license.
//  All rights reserved.
//

#if canImport(Network)
import Foundation
import Network

/// An SMB server advertised on the local network via Bonjour (`_smb._tcp`).
public struct SMB2DiscoveredServer: Hashable, Sendable {
    /// The advertised service name, e.g. "John's NAS".
    public let name: String
    /// The Bonjour domain, usually `local.`.
    public let domain: String

    /// Best-effort mDNS hostname (`Johns-NAS.local`), derived from the service
    /// name by the common naming convention. Most devices advertise a service
    /// name matching their hostname, but this is not guaranteed — treat it as
    /// a default the user can edit, not a resolved address.
    public var presumedHost: String {
        let sanitized = name
            .replacingOccurrences(of: "'", with: "")
            .replacingOccurrences(of: " ", with: "-")
        return sanitized + ".local"
    }

    public init(name: String, domain: String) {
        self.name = name
        self.domain = domain
    }
}

extension SMB2Manager {
    /**
     Discovers SMB servers advertised on the local network via Bonjour.

     Yields the complete current set of discovered servers whenever it
     changes; iterate and update your "Add Server" UI with each snapshot.
     Ending iteration (or cancelling the task) stops browsing.

     - Important: On iOS 14+, browsing the local network requires the
       `NSLocalNetworkUsageDescription` and `NSBonjourServices`
       (`_smb._tcp`) keys in the app's Info.plist.

     - Returns: an async stream of snapshots of the discovered servers,
       sorted by name.
     */
    public static func discoverServers() -> AsyncThrowingStream<[SMB2DiscoveredServer], any Error> {
        let (stream, continuation) = AsyncThrowingStream<[SMB2DiscoveredServer], any Error>
            .makeStream(bufferingPolicy: .bufferingNewest(1))
        let browser = NWBrowser(
            for: .bonjour(type: "_smb._tcp", domain: nil), using: .tcp
        )
        browser.browseResultsChangedHandler = { results, _ in
            let servers = results
                .compactMap { result -> SMB2DiscoveredServer? in
                    guard case .service(let name, _, let domain, _) = result.endpoint else {
                        return nil
                    }
                    return SMB2DiscoveredServer(name: name, domain: domain)
                }
                .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
            continuation.yield(servers)
        }
        browser.stateUpdateHandler = { state in
            switch state {
            case .failed(let error):
                continuation.finish(throwing: error)
            case .cancelled:
                continuation.finish()
            default:
                break
            }
        }
        continuation.onTermination = { _ in
            browser.cancel()
        }
        browser.start(queue: DispatchQueue(label: "smb2_discovery"))
        return stream
    }
}
#endif
