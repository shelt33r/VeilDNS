#include <jni.h>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <memory>
#include <sys/random.h>

#include "DnsCore/WarpCrypto.hpp"
#include "DnsCore/WarpSession.hpp"

namespace {

using veildns::warp::WarpSession;

void fillRandom(uint8_t* buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        const ssize_t r = getrandom(buf + off, len - off, 0);
        if (r > 0) {
            off += static_cast<size_t>(r);
        } else {
            break;
        }
    }
}

WarpSession* fromPtr(jlong ptr) {
    return reinterpret_cast<WarpSession*>(static_cast<uintptr_t>(ptr));
}

} // namespace

extern "C" {

JNIEXPORT jbyteArray JNICALL
Java_dev_shelt33r_veildns_vpn_WarpNative_nativeGenerateKeypair(JNIEnv* env, jobject) {
    uint8_t priv[32] = {};
    uint8_t pub[32] = {};
    fillRandom(priv, 32);
    veildns::warp::x25519Clamp(priv);
    veildns::warp::x25519Base(pub, priv);

    jbyteArray out = env->NewByteArray(64);
    if (out) {
        env->SetByteArrayRegion(out, 0, 32, reinterpret_cast<const jbyte*>(priv));
        env->SetByteArrayRegion(out, 32, 32, reinterpret_cast<const jbyte*>(pub));
    }
    veildns::warp::secureZero(priv, sizeof(priv));
    return out;
}

JNIEXPORT jlong JNICALL
Java_dev_shelt33r_veildns_vpn_WarpNative_nativeCreateSession(
        JNIEnv* env, jobject,
        jbyteArray privKey, jbyteArray peerPubKey, jbyteArray reserved3) {
    if (!privKey || !peerPubKey) return 0;
    if (env->GetArrayLength(privKey) != 32 || env->GetArrayLength(peerPubKey) != 32) return 0;

    uint8_t priv[32], peer[32], res[3] = {0, 0, 0};
    env->GetByteArrayRegion(privKey, 0, 32, reinterpret_cast<jbyte*>(priv));
    env->GetByteArrayRegion(peerPubKey, 0, 32, reinterpret_cast<jbyte*>(peer));
    if (reserved3 && env->GetArrayLength(reserved3) >= 3) {
        env->GetByteArrayRegion(reserved3, 0, 3, reinterpret_cast<jbyte*>(res));
    }

    auto* session = new (std::nothrow) WarpSession(priv, peer, res);
    veildns::warp::secureZero(priv, sizeof(priv));
    return static_cast<jlong>(reinterpret_cast<uintptr_t>(session));
}

JNIEXPORT void JNICALL
Java_dev_shelt33r_veildns_vpn_WarpNative_nativeDestroySession(JNIEnv*, jobject, jlong handle) {
    delete fromPtr(handle);
}

JNIEXPORT jint JNICALL
Java_dev_shelt33r_veildns_vpn_WarpNative_nativeBuildHandshakeInit(
        JNIEnv* env, jobject, jlong handle, jbyteArray outPacket) {
    WarpSession* s = fromPtr(handle);
    if (!s || !outPacket || env->GetArrayLength(outPacket) < static_cast<jsize>(WarpSession::kHandshakeInitSize)) {
        return 0;
    }
    uint8_t ephPriv[32] = {};
    uint32_t senderIdx = 0;
    fillRandom(ephPriv, 32);
    fillRandom(reinterpret_cast<uint8_t*>(&senderIdx), sizeof(senderIdx));
    if (senderIdx == 0) senderIdx = 1;

    struct timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    uint8_t pkt[WarpSession::kHandshakeInitSize];
    const bool ok = s->buildHandshakeInit(
        pkt, ephPriv, senderIdx,
        static_cast<uint64_t>(ts.tv_sec),
        static_cast<uint32_t>(ts.tv_nsec));
    veildns::warp::secureZero(ephPriv, sizeof(ephPriv));
    if (!ok) return 0;

    env->SetByteArrayRegion(outPacket, 0, static_cast<jsize>(WarpSession::kHandshakeInitSize),
                            reinterpret_cast<const jbyte*>(pkt));
    return static_cast<jint>(WarpSession::kHandshakeInitSize);
}

JNIEXPORT jboolean JNICALL
Java_dev_shelt33r_veildns_vpn_WarpNative_nativeProcessHandshakeResp(
        JNIEnv* env, jobject, jlong handle, jbyteArray inPacket, jint inLen) {
    WarpSession* s = fromPtr(handle);
    if (!s || !inPacket || inLen < static_cast<jint>(WarpSession::kHandshakeRespSize)) return JNI_FALSE;
    if (inLen > env->GetArrayLength(inPacket)) return JNI_FALSE;

    uint8_t buf[WarpSession::kHandshakeRespSize];
    env->GetByteArrayRegion(inPacket, 0, static_cast<jsize>(WarpSession::kHandshakeRespSize),
                            reinterpret_cast<jbyte*>(buf));
    return s->processHandshakeResponse(buf, WarpSession::kHandshakeRespSize) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jint JNICALL
Java_dev_shelt33r_veildns_vpn_WarpNative_nativeEncryptTransport(
        JNIEnv* env, jobject, jlong handle,
        jbyteArray inIp, jint inLen, jbyteArray outPacket) {
    WarpSession* s = fromPtr(handle);
    if (!s || !inIp || !outPacket || inLen < 0) return 0;
    if (inLen > env->GetArrayLength(inIp)) return 0;

    jbyte* inPtr = env->GetByteArrayElements(inIp, nullptr);
    jbyte* outPtr = env->GetByteArrayElements(outPacket, nullptr);
    const jsize outCap = env->GetArrayLength(outPacket);
    size_t produced = 0;
    if (inPtr && outPtr) {
        produced = s->encryptTransport(
            reinterpret_cast<const uint8_t*>(inPtr),
            static_cast<size_t>(inLen),
            reinterpret_cast<uint8_t*>(outPtr),
            static_cast<size_t>(outCap));
    }
    if (inPtr) env->ReleaseByteArrayElements(inIp, inPtr, JNI_ABORT);
    if (outPtr) env->ReleaseByteArrayElements(outPacket, outPtr, 0);
    return static_cast<jint>(produced);
}

JNIEXPORT jint JNICALL
Java_dev_shelt33r_veildns_vpn_WarpNative_nativeDecryptTransport(
        JNIEnv* env, jobject, jlong handle,
        jbyteArray inPacket, jint inLen, jbyteArray outIp) {
    WarpSession* s = fromPtr(handle);
    if (!s || !inPacket || !outIp || inLen <= 0) return -1;
    if (inLen > env->GetArrayLength(inPacket)) return -1;

    jbyte* inPtr = env->GetByteArrayElements(inPacket, nullptr);
    jbyte* outPtr = env->GetByteArrayElements(outIp, nullptr);
    const jsize outCap = env->GetArrayLength(outIp);
    int32_t decoded = -1;
    if (inPtr && outPtr) {
        decoded = s->decryptTransport(
            reinterpret_cast<const uint8_t*>(inPtr),
            static_cast<size_t>(inLen),
            reinterpret_cast<uint8_t*>(outPtr),
            static_cast<size_t>(outCap));
    }
    if (inPtr) env->ReleaseByteArrayElements(inPacket, inPtr, JNI_ABORT);
    if (outPtr) env->ReleaseByteArrayElements(outIp, outPtr, 0);
    return static_cast<jint>(decoded);
}

JNIEXPORT jint JNICALL
Java_dev_shelt33r_veildns_vpn_WarpNative_nativeBuildKeepalive(
        JNIEnv* env, jobject, jlong handle, jbyteArray outPacket) {
    WarpSession* s = fromPtr(handle);
    if (!s || !outPacket) return 0;
    uint8_t pkt[64];
    const size_t n = s->buildKeepalive(pkt, sizeof(pkt));
    if (n > 0 && static_cast<jsize>(n) <= env->GetArrayLength(outPacket)) {
        env->SetByteArrayRegion(outPacket, 0, static_cast<jsize>(n), reinterpret_cast<const jbyte*>(pkt));
        return static_cast<jint>(n);
    }
    return 0;
}

JNIEXPORT jboolean JNICALL
Java_dev_shelt33r_veildns_vpn_WarpNative_nativeIsEstablished(JNIEnv*, jobject, jlong handle) {
    WarpSession* s = fromPtr(handle);
    return (s && s->isEstablished()) ? JNI_TRUE : JNI_FALSE;
}

} // extern "C"
