import Foundation
import Network

struct PortCheckResult: Identifiable {
    var id: Int { port }
    let port: Int
    let reachable: Bool
    let latencyMs: Int
}

final class DohDotTransport {
    static let shared = DohDotTransport()
    private let session: URLSession
    private init() {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.urlCache = nil
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        session = URLSession(configuration: cfg)
    }

    func forward(dnsQuery: Data,
                 upstream: DnsUpstream,
                 tlsFragmentEnabled: Bool,
                 tlsFragmentSize: Int,
                 timeout: TimeInterval = 4.5) async -> Data? {
        switch upstream.protocolType {
        case .doh:
            return await forwardDoh(dnsQuery: dnsQuery, upstream: upstream, timeout: timeout)
        case .dot:
            return await forwardDot(dnsQuery: dnsQuery, upstream: upstream, timeout: timeout)
        case .system:
            return nil
        }
    }

    private func forwardDoh(dnsQuery: Data, upstream: DnsUpstream, timeout: TimeInterval = 4.5) async -> Data? {
        guard let url = URL(string: upstream.endpoint) else { return nil }
        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.httpMethod = "POST"
        request.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
        request.setValue("application/dns-message", forHTTPHeaderField: "Accept")
        request.httpBody = dnsQuery

        do {
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse, http.statusCode == 200 else { return nil }
            return data
        } catch {
            return nil
        }
    }

    private func forwardDot(dnsQuery: Data, upstream: DnsUpstream, timeout: TimeInterval = 4.5) async -> Data? {
        let host = upstream.bootstrapIp.isEmpty
            ? upstream.endpoint.replacingOccurrences(of: "tls://", with: "")
            : upstream.bootstrapIp
        let portValue = UInt16(clamping: upstream.port)
        guard let port = NWEndpoint.Port(rawValue: portValue) else { return nil }

        return await withCheckedContinuation { continuation in
            let conn = NWConnection(host: NWEndpoint.Host(host), port: port, using: .tls)
            let queue = DispatchQueue(label: "dev.shelt33r.veildns.dot")
            var resumed = false
            let finish: (Data?) -> Void = { data in
                guard !resumed else { return }
                resumed = true
                conn.stateUpdateHandler = nil
                conn.cancel()
                continuation.resume(returning: data)
            }

            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    var framed = Data(capacity: 2 + dnsQuery.count)
                    framed.append(UInt8((dnsQuery.count >> 8) & 0xFF))
                    framed.append(UInt8(dnsQuery.count & 0xFF))
                    framed.append(dnsQuery)
                    conn.send(content: framed, completion: .contentProcessed { err in
                        if err != nil { finish(nil); return }
                        conn.receive(minimumIncompleteLength: 2, maximumLength: 2048) { data, _, _, rerr in
                            guard rerr == nil, let data = data, data.count >= 2 else { finish(nil); return }
                            let len = (Int(data[0]) << 8) | Int(data[1])
                            if data.count >= 2 + len {
                                finish(data.subdata(in: 2..<(2 + len)))
                            } else {
                                finish(nil)
                            }
                        }
                    })
                case .failed, .cancelled:
                    finish(nil)
                default:
                    break
                }
            }
            conn.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout) { finish(nil) }
        }
    }

    func testPorts(for upstream: DnsUpstream) async -> [PortCheckResult] {
        let host = !upstream.bootstrapIp.isEmpty
            ? upstream.bootstrapIp
            : (URL(string: upstream.endpoint)?.host ?? upstream.endpoint)
        let ports = [443, 8443, 853]
        var results: [PortCheckResult] = []
        for port in ports {
            let start = Date()
            let ok = await tcpProbe(host: host, port: UInt16(port))
            let ms = Int(Date().timeIntervalSince(start) * 1000)
            results.append(PortCheckResult(port: port, reachable: ok, latencyMs: ms))
        }
        return results
    }

    func pingServer(_ upstream: DnsUpstream, tlsFragmentEnabled: Bool, tlsFragmentSize: Int) async -> Int? {
        guard upstream.protocolType != .system else { return nil }
        // Minimal A-record query for chatgpt.com
        let query = Data([
            0x13, 0x37, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x07, 0x63, 0x68, 0x61, 0x74, 0x67, 0x70, 0x74, 0x03, 0x63, 0x6f, 0x6d, 0x00,
            0x00, 0x01, 0x00, 0x01
        ])
        let start = Date()
        guard let resp = await forward(
            dnsQuery: query,
            upstream: upstream,
            tlsFragmentEnabled: tlsFragmentEnabled,
            tlsFragmentSize: tlsFragmentSize,
            timeout: 3.0
        ), resp.count >= 12 else { return nil }
        return max(1, Int(Date().timeIntervalSince(start) * 1000))
    }

    private func tcpProbe(host: String, port: UInt16) async -> Bool {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { return false }
        return await withCheckedContinuation { continuation in
            let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
            let queue = DispatchQueue(label: "dev.shelt33r.veildns.probe")
            var resumed = false
            let finish: (Bool) -> Void = { ok in
                guard !resumed else { return }
                resumed = true
                conn.stateUpdateHandler = nil
                conn.cancel()
                continuation.resume(returning: ok)
            }
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready: finish(true)
                case .failed, .cancelled: finish(false)
                default: break
                }
            }
            conn.start(queue: queue)
            queue.asyncAfter(deadline: .now() + 2.5) { finish(false) }
        }
    }
}
