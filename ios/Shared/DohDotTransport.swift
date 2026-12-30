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
    private let dohQueue = DispatchQueue(label: "dev.shelt33r.veildns.doh", qos: .userInitiated)
    private let dotQueue = DispatchQueue(label: "dev.shelt33r.veildns.dot", qos: .userInitiated)
    private let probeQueue = DispatchQueue(label: "dev.shelt33r.veildns.probe", qos: .utility)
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
                 timeout: TimeInterval = 4.5,
                 allowUrlSessionFallback: Bool = false) async -> Data? {
        switch upstream.protocolType {
        case .doh:
            return await forwardDoh(
                dnsQuery: dnsQuery,
                upstream: upstream,
                timeout: timeout,
                allowUrlSessionFallback: allowUrlSessionFallback
            )
        case .dot:
            return await forwardDot(dnsQuery: dnsQuery, upstream: upstream, timeout: timeout)
        case .system:
            return nil
        }
    }

    private static func isHttp200(_ hdrStr: String) -> Bool {
        let firstLine = hdrStr.split(whereSeparator: { $0 == "\r" || $0 == "\n" }).first ?? Substring(hdrStr)
        let parts = firstLine.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        return parts.count >= 2 && parts[0].hasPrefix("HTTP/") && parts[1] == "200"
    }

    private static func decodeChunked(_ body: Data) -> Data? {
        let crlf = Data("\r\n".utf8)
        var out = Data()
        var pos = body.startIndex
        while pos < body.endIndex {
            guard let lineEnd = body[pos...].range(of: crlf) else { return nil }
            let sizeStr = String(data: body[pos..<lineEnd.lowerBound], encoding: .ascii)?
                .split(separator: ";").first?.trimmingCharacters(in: .whitespaces) ?? ""
            guard let chunkSize = Int(sizeStr, radix: 16) else { return nil }
            if chunkSize == 0 { return out.count >= 12 ? out : nil }
            let dataStart = lineEnd.upperBound
            guard dataStart + chunkSize <= body.endIndex else { return nil }
            out.append(body[dataStart..<(dataStart + chunkSize)])
            pos = dataStart + chunkSize
            if pos + 2 <= body.endIndex, body[pos..<(pos + 2)] == crlf {
                pos += 2
            }
        }
        return nil
    }

    private func forwardDoh(dnsQuery: Data,
                            upstream: DnsUpstream,
                            timeout: TimeInterval = 4.5,
                            allowUrlSessionFallback: Bool = false) async -> Data? {
        guard let url = URL(string: upstream.endpoint), let sniHost = url.host, !sniHost.isEmpty else { return nil }
        let path = url.path.isEmpty ? "/dns-query" : (url.query.map { "\(url.path)?\($0)" } ?? url.path)

        // When bootstrapIp is provided, connect directly by IP with TLS SNI so
        // NEPacketTunnelProvider never deadlocks resolving the DoH hostname through itself.
        if !upstream.bootstrapIp.isEmpty {
            let portVal = UInt16(clamping: url.port ?? (upstream.port > 0 ? upstream.port : 443))
            if let port = NWEndpoint.Port(rawValue: portVal) {
                let tlsOptions = NWProtocolTLS.Options()
                sec_protocol_options_set_tls_server_name(tlsOptions.securityProtocolOptions, sniHost)
                sec_protocol_options_add_tls_application_protocol(tlsOptions.securityProtocolOptions, "http/1.1")
                let params = NWParameters(tls: tlsOptions, tcp: NWProtocolTCP.Options())
                let directTimeout = allowUrlSessionFallback ? min(timeout, 2.0) : timeout
                let directResult: Data? = await withCheckedContinuation { continuation in
                    let conn = NWConnection(host: NWEndpoint.Host(upstream.bootstrapIp), port: port, using: params)
                    let queue = self.dohQueue
                    var resumed = false
                    var recvBuf = Data()
                    let finish: (Data?) -> Void = { data in
                        guard !resumed else { return }
                        resumed = true
                        conn.stateUpdateHandler = nil
                        conn.cancel()
                        continuation.resume(returning: data)
                    }
                    let sep = Data("\r\n\r\n".utf8)
                    func readMore() {
                        conn.receive(minimumIncompleteLength: 1, maximumLength: 8192) { data, _, isComplete, rerr in
                            if rerr != nil { finish(nil); return }
                            if let data = data, !data.isEmpty { recvBuf.append(data) }
                            if let range = recvBuf.range(of: sep) {
                                let hdrStr = String(data: recvBuf[..<range.lowerBound], encoding: .ascii) ?? ""
                                if Self.isHttp200(hdrStr) {
                                    let body = Data(recvBuf[range.upperBound...])
                                    let hdrLower = hdrStr.lowercased()
                                    if let clRange = hdrLower.range(of: "content-length:") {
                                        let tail = hdrLower[clRange.upperBound...].split(whereSeparator: { $0 == "\r" || $0 == "\n" }).first?.trimmingCharacters(in: .whitespaces) ?? ""
                                        if let cl = Int(tail), body.count >= cl {
                                            finish(Data(body.prefix(cl)))
                                            return
                                        }
                                    } else if hdrLower.contains("transfer-encoding:") && hdrLower.contains("chunked") {
                                        if let decoded = Self.decodeChunked(body) {
                                            finish(decoded)
                                            return
                                        }
                                    } else if isComplete && body.count >= 12 {
                                        finish(body)
                                        return
                                    }
                                } else {
                                    finish(nil)
                                    return
                                }
                            }
                            if isComplete { finish(nil) } else { readMore() }
                        }
                    }
                    conn.stateUpdateHandler = { state in
                        switch state {
                        case .ready:
                            let header = "POST \(path) HTTP/1.1\r\nHost: \(sniHost)\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: \(dnsQuery.count)\r\nConnection: close\r\n\r\n"
                            var req = Data(header.utf8)
                            req.append(dnsQuery)
                            conn.send(content: req, completion: .contentProcessed { err in
                                if err != nil { finish(nil); return }
                                readMore()
                            })
                        case .failed, .cancelled:
                            finish(nil)
                        default:
                            break
                        }
                    }
                    conn.start(queue: queue)
                    queue.asyncAfter(deadline: .now() + directTimeout) { finish(nil) }
                }
                if let directResult = directResult {
                    return directResult
                }
                if !allowUrlSessionFallback {
                    return nil
                }
            }
        }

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
        let sniHost = upstream.endpoint
            .replacingOccurrences(of: "tls://", with: "")
            .components(separatedBy: "/").first ?? ""
        let connectHost = upstream.bootstrapIp.isEmpty ? sniHost : upstream.bootstrapIp
        let portValue = UInt16(clamping: upstream.port)
        guard !connectHost.isEmpty, let port = NWEndpoint.Port(rawValue: portValue) else { return nil }

        let tlsOptions = NWProtocolTLS.Options()
        if !sniHost.isEmpty {
            sec_protocol_options_set_tls_server_name(tlsOptions.securityProtocolOptions, sniHost)
        }
        let params = NWParameters(tls: tlsOptions, tcp: NWProtocolTCP.Options())

        return await withCheckedContinuation { continuation in
            let conn = NWConnection(host: NWEndpoint.Host(connectHost), port: port, using: params)
            let queue = self.dotQueue
            var resumed = false
            var recvBuf = Data()
            let finish: (Data?) -> Void = { data in
                guard !resumed else { return }
                resumed = true
                conn.stateUpdateHandler = nil
                conn.cancel()
                continuation.resume(returning: data)
            }

            func readMore() {
                conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, isComplete, rerr in
                    if rerr != nil { finish(nil); return }
                    if let data = data, !data.isEmpty {
                        recvBuf.append(data)
                    }
                    if recvBuf.count >= 2 {
                        let len = (Int(recvBuf[0]) << 8) | Int(recvBuf[1])
                        if recvBuf.count >= 2 + len {
                            finish(recvBuf.subdata(in: 2..<(2 + len)))
                            return
                        }
                    }
                    if isComplete {
                        finish(nil)
                    } else {
                        readMore()
                    }
                }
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
                        readMore()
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
        return await pingServerDetail(
            upstream,
            tlsFragmentEnabled: tlsFragmentEnabled,
            tlsFragmentSize: tlsFragmentSize
        ).ms
    }

    func pingServerDetail(_ upstream: DnsUpstream, tlsFragmentEnabled: Bool, tlsFragmentSize: Int) async -> (ms: Int?, err: String?) {
        guard upstream.protocolType != .system else { return (nil, nil) }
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
            timeout: 5.0,
            allowUrlSessionFallback: true
        ), resp.count >= 12 else {
            let elapsed = Int(Date().timeIntervalSince(start) * 1000)
            return (nil, elapsed >= 4500 ? "TIMEOUT" : "ERR")
        }
        return (max(1, Int(Date().timeIntervalSince(start) * 1000)), nil)
    }

    private func tcpProbe(host: String, port: UInt16) async -> Bool {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { return false }
        return await withCheckedContinuation { continuation in
            let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
            let queue = self.probeQueue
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
