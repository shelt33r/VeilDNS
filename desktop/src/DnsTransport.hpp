#pragma once

#include "DesktopConfig.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace desktop {

struct PortProbeResult {
    int port = 0;
    std::string host;
    bool reachable = false;
    long long latencyMs = 0;
};

struct DiagnosticSummary {
    bool ok = false;
    long long latencyMs = 0;
    std::string message;
};

class DnsTransport {
public:
    static bool forward(const uint8_t* dnsQuery,
                        size_t queryLen,
                        const DnsUpstream& upstream,
                        bool verifyTlsCert,
                        bool tlsFragmentEnabled,
                        int tlsFragmentSize,
                        std::vector<uint8_t>& outResp);

    // Returns round-trip latency in ms, or -1 on error / system DNS.
    static long long pingServer(const DnsUpstream& upstream,
                                bool verifyTlsCert,
                                bool tlsFragmentEnabled,
                                int tlsFragmentSize);

    static std::vector<PortProbeResult> testPorts(const DnsUpstream& upstream);

    static DiagnosticSummary diagnose(const DnsUpstream& upstream,
                                      bool verifyTlsCert,
                                      bool tlsFragmentEnabled,
                                      int tlsFragmentSize);

    static std::vector<uint8_t> buildTestQuery(const std::string& domain);
    static std::string extractAnswerIps(const uint8_t* dnsResp, size_t len);
};

} // namespace desktop
