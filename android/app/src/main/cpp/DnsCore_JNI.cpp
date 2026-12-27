#include <jni.h>
#include <cstdint>
#include <cstring>
#include <string>

#include "DnsCore/DnsCore_CAPI.h"

namespace {

VeilDnsHandle fromPtr(jlong ptr) {
    return reinterpret_cast<VeilDnsHandle>(static_cast<uintptr_t>(ptr));
}

} // namespace

extern "C" {

JNIEXPORT jlong JNICALL
Java_dev_shelt33r_veildns_vpn_NativeDnsCore_nativeCreate(JNIEnv*, jobject, jint cacheCapacity) {
    const size_t cap = cacheCapacity > 0 ? static_cast<size_t>(cacheCapacity) : 2048;
    VeilDnsHandle h = veildns_create(cap);
    return static_cast<jlong>(reinterpret_cast<uintptr_t>(h));
}

JNIEXPORT void JNICALL
Java_dev_shelt33r_veildns_vpn_NativeDnsCore_nativeDestroy(JNIEnv*, jobject, jlong handle) {
    veildns_destroy(fromPtr(handle));
}

JNIEXPORT void JNICALL
Java_dev_shelt33r_veildns_vpn_NativeDnsCore_nativeSetFlags(
        JNIEnv*, jobject, jlong handle,
        jboolean adBlockEnabled,
        jboolean aiSplitEnabled,
        jboolean antiLeakEnabled,
        jboolean tlsFragmentEnabled,
        jint tlsFragmentSize) {
    veildns_set_flags(
        fromPtr(handle),
        adBlockEnabled ? 1 : 0,
        aiSplitEnabled ? 1 : 0,
        antiLeakEnabled ? 1 : 0,
        tlsFragmentEnabled ? 1 : 0,
        tlsFragmentSize > 0 ? static_cast<uint16_t>(tlsFragmentSize) : 3);
}

JNIEXPORT void JNICALL
Java_dev_shelt33r_veildns_vpn_NativeDnsCore_nativeSetLoggingEnabled(
        JNIEnv*, jobject, jlong handle, jboolean enabled) {
    veildns_set_logging_enabled(fromPtr(handle), enabled ? 1 : 0);
}

JNIEXPORT void JNICALL
Java_dev_shelt33r_veildns_vpn_NativeDnsCore_nativeSetAiDomainsText(
        JNIEnv* env, jobject, jlong handle, jstring text) {
    if (!text) return;
    const char* chars = env->GetStringUTFChars(text, nullptr);
    if (chars) {
        veildns_set_ai_domains_text(fromPtr(handle), chars);
        env->ReleaseStringUTFChars(text, chars);
    }
}

JNIEXPORT void JNICALL
Java_dev_shelt33r_veildns_vpn_NativeDnsCore_nativeSetWhitelistText(
        JNIEnv* env, jobject, jlong handle, jstring text) {
    if (!text) return;
    const char* chars = env->GetStringUTFChars(text, nullptr);
    if (chars) {
        veildns_set_whitelist_text(fromPtr(handle), chars);
        env->ReleaseStringUTFChars(text, chars);
    }
}

JNIEXPORT void JNICALL
Java_dev_shelt33r_veildns_vpn_NativeDnsCore_nativeClearAdBlock(JNIEnv*, jobject, jlong handle) {
    veildns_clear_adblock_domains(fromPtr(handle));
}

JNIEXPORT jint JNICALL
Java_dev_shelt33r_veildns_vpn_NativeDnsCore_nativeAddAdBlockRulesText(
        JNIEnv* env, jobject, jlong handle, jstring text) {
    if (!text) return 0;
    const char* chars = env->GetStringUTFChars(text, nullptr);
    jint added = 0;
    if (chars) {
        added = static_cast<jint>(veildns_add_adblock_rules_text(fromPtr(handle), chars));
        env->ReleaseStringUTFChars(text, chars);
    }
    return added;
}

JNIEXPORT void JNICALL
Java_dev_shelt33r_veildns_vpn_NativeDnsCore_nativeFinalizeAdBlock(JNIEnv*, jobject, jlong handle) {
    veildns_finalize_adblock(fromPtr(handle));
}

JNIEXPORT void JNICALL
Java_dev_shelt33r_veildns_vpn_NativeDnsCore_nativeAddQuickRule(
        JNIEnv* env, jobject, jlong handle, jint listType, jstring domain) {
    if (!domain) return;
    const char* chars = env->GetStringUTFChars(domain, nullptr);
    if (chars) {
        veildns_add_quick_rule(fromPtr(handle), static_cast<int32_t>(listType), chars);
        env->ReleaseStringUTFChars(domain, chars);
    }
}

JNIEXPORT jint JNICALL
Java_dev_shelt33r_veildns_vpn_NativeDnsCore_nativeProcessIpPacket(
        JNIEnv* env, jobject, jlong handle,
        jbyteArray inPacket, jint inLen, jlong nowSec,
        jbyteArray outPacket, jintArray outMeta) {
    if (!inPacket || !outPacket || inLen <= 0) return VEILDNS_ACTION_DROP;

    jbyte* inPtr = env->GetByteArrayElements(inPacket, nullptr);
    jbyte* outPtr = env->GetByteArrayElements(outPacket, nullptr);
    const jsize outCap = env->GetArrayLength(outPacket);
    if (!inPtr || !outPtr) {
        if (inPtr) env->ReleaseByteArrayElements(inPacket, inPtr, JNI_ABORT);
        if (outPtr) env->ReleaseByteArrayElements(outPacket, outPtr, JNI_ABORT);
        return VEILDNS_ACTION_DROP;
    }

    size_t produced = 0;
    char domain[256] = {};
    uint16_t qtype = 0;
    const int32_t action = veildns_process_ip_packet(
        fromPtr(handle),
        reinterpret_cast<const uint8_t*>(inPtr),
        static_cast<size_t>(inLen),
        static_cast<uint64_t>(nowSec),
        reinterpret_cast<uint8_t*>(outPtr),
        static_cast<size_t>(outCap),
        &produced,
        domain,
        sizeof(domain),
        &qtype);

    env->ReleaseByteArrayElements(inPacket, inPtr, JNI_ABORT);
    env->ReleaseByteArrayElements(outPacket, outPtr, 0);

    if (outMeta && env->GetArrayLength(outMeta) >= 2) {
        jint meta[2] = { static_cast<jint>(produced), static_cast<jint>(qtype) };
        env->SetIntArrayRegion(outMeta, 0, 2, meta);
    }

    return static_cast<jint>(action);
}

JNIEXPORT jboolean JNICALL
Java_dev_shelt33r_veildns_vpn_NativeDnsCore_nativeCachePut(
        JNIEnv* env, jobject, jlong handle,
        jstring domain, jint qtype, jint qclass,
        jbyteArray dnsResp, jint dnsRespLen, jint ttlSec, jlong nowSec) {
    if (!domain || !dnsResp || dnsRespLen <= 0) return JNI_FALSE;
    const char* domChars = env->GetStringUTFChars(domain, nullptr);
    jbyte* respPtr = env->GetByteArrayElements(dnsResp, nullptr);
    int32_t ok = 0;
    if (domChars && respPtr) {
        ok = veildns_cache_put(
            fromPtr(handle),
            domChars,
            static_cast<uint16_t>(qtype),
            static_cast<uint16_t>(qclass),
            reinterpret_cast<const uint8_t*>(respPtr),
            static_cast<size_t>(dnsRespLen),
            static_cast<uint32_t>(ttlSec),
            static_cast<uint64_t>(nowSec));
    }
    if (domChars) env->ReleaseStringUTFChars(domain, domChars);
    if (respPtr) env->ReleaseByteArrayElements(dnsResp, respPtr, JNI_ABORT);
    return ok != 0 ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL
Java_dev_shelt33r_veildns_vpn_NativeDnsCore_nativeCacheClear(JNIEnv*, jobject, jlong handle) {
    veildns_cache_clear(fromPtr(handle));
}

JNIEXPORT jlongArray JNICALL
Java_dev_shelt33r_veildns_vpn_NativeDnsCore_nativeGetStats(JNIEnv* env, jobject, jlong handle) {
    VeilDnsStatsC s{};
    veildns_get_stats(fromPtr(handle), &s);
    jlong arr[11] = {
        static_cast<jlong>(s.total_queries),
        static_cast<jlong>(s.ads_blocked),
        static_cast<jlong>(s.ai_routed),
        static_cast<jlong>(s.antileak_blocked),
        static_cast<jlong>(s.cache_hits),
        static_cast<jlong>(s.whitelist_hits),
        static_cast<jlong>(s.domain_count),
        static_cast<jlong>(s.ai_domain_count),
        static_cast<jlong>(s.whitelist_count),
        static_cast<jlong>(s.memory_bytes),
        static_cast<jlong>(s.cache_entries)
    };
    jlongArray out = env->NewLongArray(11);
    if (out) env->SetLongArrayRegion(out, 0, 11, arr);
    return out;
}

JNIEXPORT jstring JNICALL
Java_dev_shelt33r_veildns_vpn_NativeDnsCore_nativeGetRecentLogsJson(
        JNIEnv* env, jobject, jlong handle, jint maxEntries) {
    constexpr size_t kCap = 200;
    VeilDnsLogEntryC entries[kCap]{};
    const size_t limit = (maxEntries > 0 && static_cast<size_t>(maxEntries) < kCap)
        ? static_cast<size_t>(maxEntries) : kCap;
    const size_t n = veildns_get_recent_logs(fromPtr(handle), entries, limit);

    std::string json;
    json.reserve(n * 80 + 4);
    json.push_back('[');
    for (size_t i = 0; i < n; ++i) {
        if (i > 0) json.push_back(',');
        json.append("{\"t\":");
        json.append(std::to_string(entries[i].timestamp_sec));
        json.append(",\"q\":");
        json.append(std::to_string(entries[i].qtype));
        json.append(",\"a\":");
        json.append(std::to_string(entries[i].action));
        json.append(",\"d\":\"");
        for (const char* p = entries[i].domain; *p; ++p) {
            if (*p == '"' || *p == '\\') {
                json.push_back('\\');
            }
            json.push_back(*p);
        }
        json.append("\"}");
    }
    json.push_back(']');
    return env->NewStringUTF(json.c_str());
}

JNIEXPORT void JNICALL
Java_dev_shelt33r_veildns_vpn_NativeDnsCore_nativeClearLogs(JNIEnv*, jobject, jlong handle) {
    veildns_clear_logs(fromPtr(handle));
}

} // extern "C"
