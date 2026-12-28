#include "DnsCore/RadixFilter.hpp"

#include <algorithm>
#include <cctype>

namespace veildns {
namespace {

inline bool isSpaceChar(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

std::string_view trimWhitespace(std::string_view sv) {
    while (!sv.empty() && isSpaceChar(sv.front())) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && isSpaceChar(sv.back())) {
        sv.remove_suffix(1);
    }
    return sv;
}

bool isIpToken(std::string_view sv) {
    return sv == "0.0.0.0" || sv == "127.0.0.1" || sv == "::1" || sv == "::";
}

} // namespace

void RadixFilter::clear() {
    arena_.clear();
    entries_.clear();
    finalized_ = true;
}

bool RadixFilter::normalizeDomain(std::string_view input, char* outBuf, size_t outCap, size_t& outLen) {
    input = trimWhitespace(input);
    if (input.empty()) {
        return false;
    }

    // Strip leading wildcard "*." or "."
    if (input.size() >= 2 && input[0] == '*' && input[1] == '.') {
        input.remove_prefix(2);
    }
    while (!input.empty() && input.front() == '.') {
        input.remove_prefix(1);
    }
    while (!input.empty() && input.back() == '.') {
        input.remove_suffix(1);
    }

    if (input.empty() || input.size() >= outCap || input.size() > 253) {
        return false;
    }

    bool hasInvalid = false;
    for (size_t i = 0; i < input.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(input[i]);
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<unsigned char>(c - 'A' + 'a');
        }
        const bool ok = (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') ||
                        c == '.' || c == '-' || c == '_';
        if (!ok) {
            hasInvalid = true;
            break;
        }
        outBuf[i] = static_cast<char>(c);
    }

    if (hasInvalid || outBuf[0] == '-' || input.back() == '-') {
        return false;
    }
    if (input == "localhost" || input == "localhost.localdomain" || input == "local") {
        return false;
    }

    outBuf[input.size()] = '\0';
    outLen = input.size();
    return true;
}

void RadixFilter::addRule(std::string_view rule, bool matchSubdomains) {
    rule = trimWhitespace(rule);
    if (rule.empty() || rule.front() == '#' || rule.front() == '!') {
        return;
    }

    // Strip v2fly attributes like "example.com @cn"
    const size_t attrPos = rule.find('@');
    if (attrPos != std::string_view::npos && !(rule.size() > 1 && rule[0] == '@' && rule[1] == '@')) {
        rule = trimWhitespace(rule.substr(0, attrPos));
        if (rule.empty()) {
            return;
        }
    }

    // Handle v2fly/domain-list-community prefixes
    if (rule.rfind("include:", 0) == 0 ||
        rule.rfind("regexp:", 0) == 0 ||
        rule.rfind("keyword:", 0) == 0) {
        return;
    }

    bool effectiveSub = matchSubdomains;
    if (rule.rfind("full:", 0) == 0) {
        effectiveSub = false;
        rule.remove_prefix(5);
    } else if (rule.rfind("domain:", 0) == 0) {
        effectiveSub = true;
        rule.remove_prefix(7);
    } else if (rule.size() >= 2 && rule[0] == '*' && rule[1] == '.') {
        effectiveSub = true;
        rule.remove_prefix(2);
    } else if (rule.size() >= 2 && rule[0] == '|' && rule[1] == '|') {
        rule.remove_prefix(2);
        const size_t caret = rule.find('^');
        if (caret != std::string_view::npos) {
            rule = rule.substr(0, caret);
        }
        const size_t dollar = rule.find('$');
        if (dollar != std::string_view::npos) {
            rule = rule.substr(0, dollar);
        }
        effectiveSub = true;
    } else if (rule.front() == '@' && rule.size() > 2 && rule[1] == '@') {
        // Exception syntax is handled separately by caller whitelist; skip here.
        return;
    }

    // Ignore URL paths or regex rules
    if (rule.find('/') != std::string_view::npos || rule.find('*') != std::string_view::npos) {
        return;
    }

    char normalized[256];
    size_t normLen = 0;
    if (!normalizeDomain(rule, normalized, sizeof(normalized), normLen)) {
        return;
    }

    const uint32_t offset = static_cast<uint32_t>(arena_.size());
    arena_.append(normalized, normLen);

    DomainSpan span;
    span.offset = offset;
    span.length = static_cast<uint16_t>(normLen);
    span.flags = effectiveSub ? kFlagMatchSubdomains : 0u;
    entries_.push_back(span);
    finalized_ = false;
}

size_t RadixFilter::addRawRulesText(std::string_view text, bool matchSubdomains) {
    size_t added = 0;
    size_t pos = 0;
    while (pos < text.size()) {
        const size_t nl = text.find('\n', pos);
        const size_t end = (nl == std::string_view::npos) ? text.size() : nl;
        std::string_view line = trimWhitespace(text.substr(pos, end - pos));
        pos = (nl == std::string_view::npos) ? text.size() : (nl + 1);

        if (line.empty() || line.front() == '#' || line.front() == '!' || line.front() == '[') {
            continue;
        }

        // Strip inline comments
        const size_t hashPos = line.find('#');
        if (hashPos != std::string_view::npos) {
            line = trimWhitespace(line.substr(0, hashPos));
            if (line.empty()) {
                continue;
            }
        }

        // Handle hosts format: "0.0.0.0 domain.com" or "127.0.0.1 domain.com"
        const size_t wsPos = line.find_first_of(" \t");
        if (wsPos != std::string_view::npos) {
            const std::string_view firstTok = line.substr(0, wsPos);
            if (isIpToken(firstTok)) {
                std::string_view rest = trimWhitespace(line.substr(wsPos + 1));
                const size_t nextWs = rest.find_first_of(" \t");
                if (nextWs != std::string_view::npos) {
                    rest = rest.substr(0, nextWs);
                }
                const size_t before = entries_.size();
                addRule(rest, matchSubdomains);
                if (entries_.size() > before) {
                    ++added;
                }
                continue;
            }
        }

        // Comma/semicolon separated plain list support
        const size_t before = entries_.size();
        addRule(line, matchSubdomains);
        if (entries_.size() > before) {
            ++added;
        }
    }
    return added;
}

std::string_view RadixFilter::spanView(const DomainSpan& span) const {
    return std::string_view(arena_.data() + span.offset, span.length);
}

void RadixFilter::finalize() {
    if (finalized_) {
        return;
    }

    auto cmp = [this](const DomainSpan& a, const DomainSpan& b) {
        return spanView(a) < spanView(b);
    };
    std::sort(entries_.begin(), entries_.end(), cmp);

    // Deduplicate while OR-ing flags so wildcard wins if duplicated
    size_t writeIdx = 0;
    for (size_t i = 0; i < entries_.size(); ++i) {
        if (writeIdx > 0 && spanView(entries_[writeIdx - 1]) == spanView(entries_[i])) {
            entries_[writeIdx - 1].flags |= entries_[i].flags;
        } else {
            entries_[writeIdx++] = entries_[i];
        }
    }
    entries_.resize(writeIdx);
    entries_.shrink_to_fit();
    arena_.shrink_to_fit();
    finalized_ = true;
}

bool RadixFilter::findExact(std::string_view normalized, bool requireSubdomainFlag) const {
    auto it = std::lower_bound(entries_.begin(), entries_.end(), normalized,
        [this](const DomainSpan& span, std::string_view key) {
            return spanView(span) < key;
        });

    if (it == entries_.end() || spanView(*it) != normalized) {
        return false;
    }
    if (requireSubdomainFlag && ((it->flags & kFlagMatchSubdomains) == 0)) {
        return false;
    }
    return true;
}

bool RadixFilter::matches(std::string_view domain) const {
    if (entries_.empty() || !finalized_) {
        return false;
    }

    char normalized[256];
    size_t normLen = 0;
    if (!normalizeDomain(domain, normalized, sizeof(normalized), normLen)) {
        return false;
    }

    std::string_view view(normalized, normLen);
    if (findExact(view, false)) {
        return true;
    }

    // Check every parent domain suffix for wildcard/subdomain rules.
    size_t dot = view.find('.');
    while (dot != std::string_view::npos && dot + 1 < view.size()) {
        std::string_view suffix = view.substr(dot + 1);
        if (findExact(suffix, true)) {
            return true;
        }
        dot = view.find('.', dot + 1);
    }

    return false;
}

size_t RadixFilter::searchRules(std::string_view query,
                                size_t offset,
                                size_t limit,
                                std::string& outLines) const {
    outLines.clear();
    if (!finalized_ || entries_.empty()) {
        return 0;
    }

    char qNorm[256];
    size_t qLen = 0;
    std::string_view trimmed = trimWhitespace(query);
    for (size_t i = 0; i < trimmed.size() && qLen + 1 < sizeof(qNorm); ++i) {
        char c = trimmed[i];
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
        qNorm[qLen++] = c;
    }
    const std::string_view qView(qNorm, qLen);

    size_t totalMatches = 0;
    size_t emitted = 0;
    for (size_t i = 0; i < entries_.size(); ++i) {
        const std::string_view dom = spanView(entries_[i]);
        if (!qView.empty() && dom.find(qView) == std::string_view::npos) {
            continue;
        }
        if (totalMatches >= offset && emitted < limit) {
            if (!outLines.empty()) outLines.push_back('\n');
            outLines.append(dom.data(), dom.size());
            ++emitted;
        }
        ++totalMatches;
    }
    return totalMatches;
}

size_t RadixFilter::memoryUsageBytes() const {
    return arena_.capacity() + entries_.capacity() * sizeof(DomainSpan);
}

} // namespace veildns
