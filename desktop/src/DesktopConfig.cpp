#include "DesktopConfig.hpp"
#include "DnsCore/SplitRouter.hpp"

#include <windows.h>
#include <shlobj.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>

namespace desktop {
namespace {

const char* kV2FlyBase = "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/";

std::string trim(const std::string& s) {
    size_t a = 0;
    while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    size_t b = s.size();
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

std::string base64Encode(const std::string& in) {
    static const char kTab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((in.size() + 2) / 3) * 4);
    int val = 0;
    int valb = -6;
    for (unsigned char c : in) {
        val = (val << 8) + c;
        valb += 8;
        while (valb >= 0) {
            out.push_back(kTab[(val >> valb) & 0x3F]);
            valb -= 6;
        }
    }
    if (valb > -6) out.push_back(kTab[((val << 8) >> (valb + 8)) & 0x3F]);
    while (out.size() % 4) out.push_back('=');
    return out;
}

std::string base64Decode(const std::string& in) {
    static int T[256];
    static bool init = false;
    if (!init) {
        for (int i = 0; i < 256; ++i) T[i] = -1;
        const char* kTab = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (int i = 0; i < 64; ++i) T[static_cast<unsigned char>(kTab[i])] = i;
        init = true;
    }
    std::string out;
    int val = 0;
    int valb = -8;
    for (unsigned char c : in) {
        if (std::isspace(c)) continue;
        if (c == '=') break;
        if (T[c] == -1) continue;
        val = (val << 6) + T[c];
        valb += 6;
        if (valb >= 0) {
            out.push_back(static_cast<char>((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    return out;
}

size_t findKeyColon(const std::string& json, const std::string& key, size_t start = 0) {
    const std::string needle = "\"" + key + "\"";
    size_t pos = json.find(needle, start);
    while (pos != std::string::npos) {
        size_t colon = pos + needle.size();
        while (colon < json.size() && std::isspace(static_cast<unsigned char>(json[colon]))) ++colon;
        if (colon < json.size() && json[colon] == ':') {
            return colon + 1;
        }
        pos = json.find(needle, pos + 1);
    }
    return std::string::npos;
}

bool parseJsonStringAt(const std::string& json, size_t& pos, std::string& out) {
    while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) ++pos;
    if (pos >= json.size() || json[pos] != '"') return false;
    ++pos;
    out.clear();
    while (pos < json.size()) {
        char c = json[pos++];
        if (c == '"') return true;
        if (c == '\\' && pos < json.size()) {
            char e = json[pos++];
            switch (e) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                default: out.push_back(e); break;
            }
        } else {
            out.push_back(c);
        }
    }
    return false;
}

bool extractStringArray(const std::string& json, const std::string& key, std::vector<std::string>& out) {
    size_t pos = findKeyColon(json, key);
    if (pos == std::string::npos) return false;
    while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) ++pos;
    if (pos >= json.size() || json[pos] != '[') return false;
    ++pos;
    out.clear();
    while (pos < json.size()) {
        while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) ++pos;
        if (pos < json.size() && json[pos] == ']') return true;
        std::string item;
        if (!parseJsonStringAt(json, pos, item)) break;
        std::string t = trim(item);
        if (!t.empty()) out.push_back(t);
        while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) ++pos;
        if (pos < json.size() && json[pos] == ',') ++pos;
    }
    return true;
}

bool extractObjectBlock(const std::string& json, const std::string& key, std::string& outBlock) {
    size_t pos = findKeyColon(json, key);
    if (pos == std::string::npos) return false;
    while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) ++pos;
    if (pos >= json.size() || json[pos] != '{') return false;
    size_t start = pos;
    int depth = 0;
    bool inStr = false;
    for (; pos < json.size(); ++pos) {
        char c = json[pos];
        if (inStr) {
            if (c == '\\') { ++pos; continue; }
            if (c == '"') inStr = false;
        } else {
            if (c == '"') inStr = true;
            else if (c == '{') ++depth;
            else if (c == '}') {
                if (--depth == 0) {
                    outBlock = json.substr(start, pos - start + 1);
                    return true;
                }
            }
        }
    }
    return false;
}

std::string upstreamToJson(const DnsUpstream& u) {
    std::ostringstream oss;
    oss << "{\"id\":\"" << jsonEscape(u.id)
        << "\",\"name\":\"" << jsonEscape(u.name)
        << "\",\"protocol\":\"" << jsonEscape(u.protocol)
        << "\",\"endpoint\":\"" << jsonEscape(u.endpoint)
        << "\",\"bootstrapIp\":\"" << jsonEscape(u.bootstrapIp)
        << "\",\"port\":" << u.port
        << ",\"isCustom\":" << (u.isCustom ? "true" : "false") << "}";
    return oss.str();
}

void parseUpstreamFromBlock(const std::string& block, DnsUpstream& u) {
    jsonExtractString(block, "id", u.id);
    jsonExtractString(block, "name", u.name);
    jsonExtractString(block, "protocol", u.protocol);
    jsonExtractString(block, "endpoint", u.endpoint);
    jsonExtractString(block, "bootstrapIp", u.bootstrapIp);
    jsonExtractInt(block, "port", u.port);
    jsonExtractBool(block, "isCustom", u.isCustom);
    if (u.port < 1 || u.port > 65535) u.port = 443;
}

std::string stringVecToJson(const std::vector<std::string>& vec) {
    std::ostringstream oss;
    oss << "[";
    for (size_t i = 0; i < vec.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "\"" << jsonEscape(vec[i]) << "\"";
    }
    oss << "]";
    return oss.str();
}

std::string listSourceVecToJson(const std::vector<ListSource>& vec) {
    std::ostringstream oss;
    oss << "[";
    for (size_t i = 0; i < vec.size(); ++i) {
        if (i > 0) oss << ",";
        oss << "{\"id\":\"" << jsonEscape(vec[i].id)
            << "\",\"name\":\"" << jsonEscape(vec[i].name)
            << "\",\"url\":\"" << jsonEscape(vec[i].url)
            << "\",\"enabled\":" << (vec[i].enabled ? "true" : "false") << "}";
    }
    oss << "]";
    return oss.str();
}

void parseListSourceEnabledMap(const std::string& json, const std::string& key, std::vector<ListSource>& vec) {
    size_t pos = findKeyColon(json, key);
    if (pos == std::string::npos) return;
    while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) ++pos;
    if (pos >= json.size() || json[pos] != '[') return;
    size_t endBracket = json.find(']', pos);
    if (endBracket == std::string::npos) return;
    size_t cur = pos + 1;
    while (cur < endBracket) {
        size_t ob = json.find('{', cur);
        if (ob == std::string::npos || ob > endBracket) break;
        size_t cb = json.find('}', ob);
        if (cb == std::string::npos || cb > endBracket) break;
        std::string obj = json.substr(ob, cb - ob + 1);
        std::string id;
        bool en = false;
        if (jsonExtractString(obj, "id", id) && jsonExtractBool(obj, "enabled", en)) {
            for (auto& src : vec) {
                if (src.id == id) {
                    src.enabled = en;
                    break;
                }
            }
        }
        cur = cb + 1;
    }
}

} // namespace

std::string jsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned char>(c));
                    out += buf;
                } else {
                    out.push_back(c);
                }
                break;
        }
    }
    return out;
}

bool jsonExtractString(const std::string& json, const std::string& key, std::string& out) {
    size_t pos = findKeyColon(json, key);
    if (pos == std::string::npos) return false;
    return parseJsonStringAt(json, pos, out);
}

bool jsonExtractBool(const std::string& json, const std::string& key, bool& out) {
    size_t pos = findKeyColon(json, key);
    if (pos == std::string::npos) return false;
    while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) ++pos;
    if (json.compare(pos, 4, "true") == 0) { out = true; return true; }
    if (json.compare(pos, 5, "false") == 0) { out = false; return true; }
    return false;
}

bool jsonExtractInt(const std::string& json, const std::string& key, int& out) {
    size_t pos = findKeyColon(json, key);
    if (pos == std::string::npos) return false;
    while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) ++pos;
    char* endPtr = nullptr;
    long v = std::strtol(json.c_str() + pos, &endPtr, 10);
    if (endPtr == json.c_str() + pos) return false;
    out = static_cast<int>(v);
    return true;
}

const std::vector<DnsUpstream>& DesktopConfig::aiUpstreams() {
    static const std::vector<DnsUpstream> kList = {
        {"magicdns", "MagicDNS (DoH)", "doh", "https://dns.magicdns.ru/dns-query", "217.144.190.216", 443, false},
        {"adguard_unfiltered", "AdGuard Unfiltered", "doh", "https://unfiltered.adguard-dns.com/dns-query", "94.140.14.140", 443, false},
        {"controld", "ControlD Uncensored", "doh", "https://freedns.controld.com/p0", "76.76.2.0", 443, false},
        {"magicinfo", "MagicInfo DNS", "doh", "https://api.magicinfo.art/dns-query", "217.144.190.216", 443, false},
        {"zombiez", "Zombiez DNS", "doh", "https://dns.zombiez.ru/dns-query", "186.243.168.31", 443, false},
        {"geohide", "GeoHide EU", "doh", "https://eu.geohide.ru/dns-query", "143.20.64.192", 443, false},
        {"geodema", "GeoDema DNS", "doh", "https://dns.geodema.love/dns-query", "2.27.169.10", 443, false},
        {"wlrus", "WLRus DNS", "doh", "https://dns.wlrus.cfd/dns-query", "95.85.240.254", 443, false},
        {"zapret", "Zapret.moe DNS", "doh", "https://dns.zapret.moe/dns-query", "172.67.164.60", 443, false},
        {"shecan", "Shecan Free DNS", "doh", "https://free.shecan.ir/dns-query", "185.51.200.2", 443, false},
        {"bezmezhau", "Bezmezhau DNS", "doh", "https://dns.bezmezhau.com/dns-query", "143.20.64.55", 443, false},
        {"semqka", "Semqka DNS", "doh", "https://dns.semqka.xyz/dns-query", "2.27.106.187", 443, false},
        {"dagami", "Dagami DNS", "doh", "https://dns.dagami.ru/dns-query", "91.218.247.249", 443, false},
        {"lunemi", "Lunemi DNS", "doh", "https://lunemi.ru/dns-query", "2.26.229.27", 443, false}
    };
    return kList;
}

const std::vector<DnsUpstream>& DesktopConfig::defaultUpstreams() {
    static const std::vector<DnsUpstream> kList = {
        {"cloudflare", "Cloudflare (1.1.1.1)", "doh", "https://cloudflare-dns.com/dns-query", "1.1.1.1", 443, false},
        {"google", "Google (8.8.8.8)", "doh", "https://dns.google/dns-query", "8.8.8.8", 443, false},
        {"quad9", "Quad9 (9.9.9.9)", "doh", "https://dns.quad9.net/dns-query", "9.9.9.9", 443, false},
        {"system", "System DNS", "system", "system", "1.1.1.1", 53, false}
    };
    return kList;
}

const char* DesktopConfig::baselineAdBlockRules() {
    return "||doubleclick.net^\n"
           "||googlesyndication.com^\n"
           "||googleadservices.com^\n"
           "||adservice.google.com^\n"
           "||app-measurement.com^\n"
           "||analytics.google.com^\n"
           "||ads.facebook.com^\n"
           "||an.facebook.com^\n"
           "||ads.twitter.com^\n"
           "||ads.tiktok.com^\n"
           "||mc.yandex.ru^\n"
           "||an.yandex.ru^\n"
           "||appmetrica.yandex.net^\n"
           "||taboola.com^\n"
           "||outbrain.com^\n";
}

DesktopConfig DesktopConfig::makeDefault() {
    DesktopConfig c;
    size_t count = 0;
    const char* const* list = veildns::SplitRouter::defaultAiDomains(count);
    for (size_t i = 0; i < count; ++i) {
        c.aiDomains.emplace_back(list[i]);
    }
    c.aiCategories = {
        {"openai", "OpenAI / ChatGPT", std::string(kV2FlyBase) + "openai", true},
        {"anthropic", "Anthropic / Claude", std::string(kV2FlyBase) + "anthropic", true},
        {"google-deepmind", "Google Gemini / DeepMind", std::string(kV2FlyBase) + "google-deepmind", true},
        {"perplexity", "Perplexity AI", std::string(kV2FlyBase) + "perplexity", true},
        {"xai", "xAI / Grok", std::string(kV2FlyBase) + "xai", true},
        {"cursor", "Cursor IDE", std::string(kV2FlyBase) + "cursor", true},
        {"github-copilot", "GitHub Copilot", std::string(kV2FlyBase) + "github-copilot", true},
        {"windsurf", "Windsurf / Codeium", std::string(kV2FlyBase) + "windsurf", false},
        {"huggingface", "Hugging Face", std::string(kV2FlyBase) + "huggingface", false},
        {"poe", "Poe", std::string(kV2FlyBase) + "poe", false},
        {"groq", "Groq", std::string(kV2FlyBase) + "groq", false},
        {"preset-dev", "Dev & GitHub / Maven", "builtin://dev", false},
        {"preset-google", "Google & YouTube", "builtin://google", false},
        {"preset-cdn", "Foreign CDN / Media", "builtin://cdn", false}
    };
    c.adBlockLists = {
        {"adguard", "AdGuard DNS Filter", "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt", true},
        {"oisd_small", "OISD Small", "https://small.oisd.nl/", false},
        {"stevenblack", "StevenBlack Hosts", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", false}
    };
    return c;
}

DnsUpstream DesktopConfig::activeAiUpstream() const {
    if (aiUpstreamId == "custom_ai") return customAiUpstream;
    for (const auto& u : aiUpstreams()) {
        if (u.id == aiUpstreamId) return u;
    }
    return aiUpstreams().front();
}

DnsUpstream DesktopConfig::activeDefaultUpstream() const {
    if (defaultUpstreamId == "custom_default") return customDefaultUpstream;
    for (const auto& u : defaultUpstreams()) {
        if (u.id == defaultUpstreamId) return u;
    }
    return defaultUpstreams().front();
}

std::string configToJson(const DesktopConfig& cfg) {
    std::ostringstream oss;
    oss << "{\n"
        << "  \"version\": " << cfg.version << ",\n"
        << "  \"language\": \"" << jsonEscape(cfg.language) << "\",\n"
        << "  \"oledMode\": " << (cfg.oledMode ? "true" : "false") << ",\n"
        << "  \"adBlockEnabled\": " << (cfg.adBlockEnabled ? "true" : "false") << ",\n"
        << "  \"aiSplitEnabled\": " << (cfg.aiSplitEnabled ? "true" : "false") << ",\n"
        << "  \"antiLeakEnabled\": " << (cfg.antiLeakEnabled ? "true" : "false") << ",\n"
        << "  \"tlsFragmentEnabled\": " << (cfg.tlsFragmentEnabled ? "true" : "false") << ",\n"
        << "  \"tlsFragmentSize\": " << cfg.tlsFragmentSize << ",\n"
        << "  \"loggingEnabled\": " << (cfg.loggingEnabled ? "true" : "false") << ",\n"
        << "  \"connectionMode\": \"" << jsonEscape(cfg.connectionMode) << "\",\n"
        << "  \"selectedAdapter\": \"" << jsonEscape(cfg.selectedAdapter) << "\",\n"
        << "  \"verifyTlsCert\": " << (cfg.verifyTlsCert ? "true" : "false") << ",\n"
        << "  \"disableBrowserDoh\": " << (cfg.disableBrowserDoh ? "true" : "false") << ",\n"
        << "  \"blockWebRtcLeak\": " << (cfg.blockWebRtcLeak ? "true" : "false") << ",\n"
        << "  \"dnsRebindingProtection\": " << (cfg.dnsRebindingProtection ? "true" : "false") << ",\n"
        << "  \"blockQuicFirewall\": " << (cfg.blockQuicFirewall ? "true" : "false") << ",\n"
        << "  \"minimizeToTray\": " << (cfg.minimizeToTray ? "true" : "false") << ",\n"
        << "  \"autostart\": " << (cfg.autostart ? "true" : "false") << ",\n"
        << "  \"warpEnabled\": " << (cfg.warpEnabled ? "true" : "false") << ",\n"
        << "  \"warpRoutingMode\": \"" << jsonEscape(cfg.warpRoutingMode) << "\",\n"
        << "  \"warpMtu\": " << cfg.warpMtu << ",\n"
        << "  \"wgProvider\": \"" << jsonEscape(cfg.wgProvider) << "\",\n"
        << "  \"customWireGuard\": {\n"
        << "    \"privateKey\": \"" << jsonEscape(cfg.customWireGuard.privateKey) << "\",\n"
        << "    \"address\": \"" << jsonEscape(cfg.customWireGuard.address) << "\",\n"
        << "    \"publicKey\": \"" << jsonEscape(cfg.customWireGuard.publicKey) << "\",\n"
        << "    \"presharedKey\": \"" << jsonEscape(cfg.customWireGuard.presharedKey) << "\",\n"
        << "    \"endpoint\": \"" << jsonEscape(cfg.customWireGuard.endpoint) << "\",\n"
        << "    \"allowedIps\": \"" << jsonEscape(cfg.customWireGuard.allowedIps) << "\",\n"
        << "    \"mtu\": " << cfg.customWireGuard.mtu << "\n"
        << "  },\n"
        << "  \"aiUpstreamId\": \"" << jsonEscape(cfg.aiUpstreamId) << "\",\n"
        << "  \"customAiUpstream\": " << upstreamToJson(cfg.customAiUpstream) << ",\n"
        << "  \"defaultUpstreamId\": \"" << jsonEscape(cfg.defaultUpstreamId) << "\",\n"
        << "  \"customDefaultUpstream\": " << upstreamToJson(cfg.customDefaultUpstream) << ",\n"
        << "  \"aiDomains\": " << stringVecToJson(cfg.aiDomains) << ",\n"
        << "  \"aiCategories\": " << listSourceVecToJson(cfg.aiCategories) << ",\n"
        << "  \"whitelistDomains\": " << stringVecToJson(cfg.whitelistDomains) << ",\n"
        << "  \"customAdBlockRules\": " << stringVecToJson(cfg.customAdBlockRules) << ",\n"
        << "  \"adBlockLists\": " << listSourceVecToJson(cfg.adBlockLists) << ",\n"
        << "  \"excludedPackages\": " << stringVecToJson(cfg.excludedPackages) << "\n"
        << "}";
    return oss.str();
}

std::string configToBase64(const DesktopConfig& cfg) {
    return "veildns://" + base64Encode(configToJson(cfg));
}

bool configFromJson(const std::string& json, DesktopConfig& outCfg) {
    if (trim(json).empty() || json.find('{') == std::string::npos) return false;
    DesktopConfig c = outCfg;
    jsonExtractInt(json, "version", c.version);
    jsonExtractString(json, "language", c.language);
    jsonExtractBool(json, "oledMode", c.oledMode);
    jsonExtractBool(json, "adBlockEnabled", c.adBlockEnabled);
    jsonExtractBool(json, "aiSplitEnabled", c.aiSplitEnabled);
    jsonExtractBool(json, "antiLeakEnabled", c.antiLeakEnabled);
    jsonExtractBool(json, "tlsFragmentEnabled", c.tlsFragmentEnabled);
    jsonExtractInt(json, "tlsFragmentSize", c.tlsFragmentSize);
    c.tlsFragmentSize = std::max(1, std::min(32, c.tlsFragmentSize));
    jsonExtractBool(json, "loggingEnabled", c.loggingEnabled);

    jsonExtractString(json, "connectionMode", c.connectionMode);
    jsonExtractString(json, "selectedAdapter", c.selectedAdapter);
    jsonExtractBool(json, "verifyTlsCert", c.verifyTlsCert);
    jsonExtractBool(json, "disableBrowserDoh", c.disableBrowserDoh);
    jsonExtractBool(json, "blockWebRtcLeak", c.blockWebRtcLeak);
    jsonExtractBool(json, "dnsRebindingProtection", c.dnsRebindingProtection);
    jsonExtractBool(json, "blockQuicFirewall", c.blockQuicFirewall);
    jsonExtractBool(json, "minimizeToTray", c.minimizeToTray);
    jsonExtractBool(json, "autostart", c.autostart);
    jsonExtractBool(json, "warpEnabled", c.warpEnabled);
    jsonExtractString(json, "warpRoutingMode", c.warpRoutingMode);
    if (c.warpRoutingMode != "split" && c.warpRoutingMode != "global" && c.warpRoutingMode != "warp_only") {
        c.warpRoutingMode = "split";
    }
    jsonExtractInt(json, "warpMtu", c.warpMtu);
    if (c.warpMtu < 1200 || c.warpMtu > 1500) c.warpMtu = 1280;
    jsonExtractString(json, "wgProvider", c.wgProvider);
    if (c.wgProvider != "custom") c.wgProvider = "warp";

    jsonExtractString(json, "aiUpstreamId", c.aiUpstreamId);
    if (c.aiUpstreamId == "comss" || c.aiUpstreamId.empty()) {
        c.aiUpstreamId = "magicdns";
    }
    jsonExtractString(json, "defaultUpstreamId", c.defaultUpstreamId);

    std::string block;
    if (extractObjectBlock(json, "customAiUpstream", block)) {
        parseUpstreamFromBlock(block, c.customAiUpstream);
        if (c.customAiUpstream.endpoint == "udp://100.100.100.100:53" ||
            c.customAiUpstream.bootstrapIp == "100.100.100.100" ||
            c.customAiUpstream.endpoint == "https://dns.comss.one/dns-query") {
            c.customAiUpstream.protocol = "doh";
            c.customAiUpstream.endpoint = "https://dns.magicdns.ru/dns-query";
            c.customAiUpstream.bootstrapIp = "217.144.190.216";
            c.customAiUpstream.port = 443;
        }
    }
    if (extractObjectBlock(json, "customDefaultUpstream", block)) {
        parseUpstreamFromBlock(block, c.customDefaultUpstream);
    }
    if (extractObjectBlock(json, "customWireGuard", block)) {
        jsonExtractString(block, "privateKey", c.customWireGuard.privateKey);
        jsonExtractString(block, "address", c.customWireGuard.address);
        jsonExtractString(block, "publicKey", c.customWireGuard.publicKey);
        jsonExtractString(block, "presharedKey", c.customWireGuard.presharedKey);
        jsonExtractString(block, "endpoint", c.customWireGuard.endpoint);
        jsonExtractString(block, "allowedIps", c.customWireGuard.allowedIps);
        jsonExtractInt(block, "mtu", c.customWireGuard.mtu);
        if (c.customWireGuard.mtu < 1200 || c.customWireGuard.mtu > 1500) {
            c.customWireGuard.mtu = 1280;
        }
    }

    std::vector<std::string> arr;
    if (extractStringArray(json, "aiDomains", arr) && !arr.empty()) c.aiDomains = arr;
    if (extractStringArray(json, "whitelistDomains", arr)) c.whitelistDomains = arr;
    if (extractStringArray(json, "customAdBlockRules", arr)) c.customAdBlockRules = arr;
    if (extractStringArray(json, "excludedPackages", arr)) c.excludedPackages = arr;

    parseListSourceEnabledMap(json, "aiCategories", c.aiCategories);
    parseListSourceEnabledMap(json, "adBlockLists", c.adBlockLists);

    outCfg = std::move(c);
    return true;
}

bool configDecodeAny(const std::string& raw, DesktopConfig& outCfg) {
    std::string t = trim(raw);
    if (t.empty()) return false;
    std::string json;
    if (t.rfind("veildns://", 0) == 0 || t.rfind("VEILDNS://", 0) == 0) {
        json = base64Decode(t.substr(10));
    } else if (t.front() == '{') {
        json = t;
    } else {
        json = base64Decode(t);
    }
    return configFromJson(json, outCfg);
}

std::string dataDirectoryPath() {
    char path[MAX_PATH] = {};
    if (SUCCEEDED(SHGetFolderPathA(nullptr, CSIDL_APPDATA, nullptr, 0, path))) {
        std::string dir = std::string(path) + "\\VeilDNS";
        CreateDirectoryA(dir.c_str(), nullptr);
        return dir;
    }
    CreateDirectoryA(".\\VeilDNS", nullptr);
    return ".\\VeilDNS";
}

std::string configFilePath() {
    return dataDirectoryPath() + "\\config.json";
}

bool loadConfigFromDisk(DesktopConfig& outCfg) {
    outCfg = DesktopConfig::makeDefault();
    std::ifstream ifs(configFilePath(), std::ios::binary);
    if (!ifs.is_open()) return false;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return configFromJson(oss.str(), outCfg);
}

bool saveConfigToDisk(const DesktopConfig& cfg) {
    const std::string target = configFilePath();
    const std::string tmp = target + ".tmp";
    const std::string json = configToJson(cfg);
    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) return false;
        ofs.write(json.data(), static_cast<std::streamsize>(json.size()));
        ofs.flush();
        if (!ofs.good()) return false;
    }
    return MoveFileExA(tmp.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0;
}

} // namespace desktop
