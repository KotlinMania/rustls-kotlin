// port-lint: tests tls13/key_schedule.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.tls13.keyschedule

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.crypto.awslcrs.tls13.TLS13_AES_128_GCM_SHA256
import io.github.kotlinmania.rustls.crypto.awslcrs.tls13.TLS13_AES_256_GCM_SHA384
import io.github.kotlinmania.rustls.keylog.KeyLog
import io.github.kotlinmania.rustls.msgs.enums.HashAlgorithm
import io.github.kotlinmania.rustls.test.Bencher
import io.github.kotlinmania.rustls.tls13.AES_128_GCM
import io.github.kotlinmania.rustls.tls13.Aad
import io.github.kotlinmania.rustls.tls13.LessSafeKey
import io.github.kotlinmania.rustls.tls13.NONCE_LEN
import io.github.kotlinmania.rustls.tls13.Nonce
import io.github.kotlinmania.rustls.tls13.UnboundKey
import io.github.kotlinmania.rustls.tls13.keyschedule.SecretKind.*
import io.github.kotlinmania.rustls.tls13.provider.tls13.TLS13_AES_128_GCM_SHA256_INTERNAL
import io.github.kotlinmania.rustls.tls13.provider.tls13.TLS13_CHACHA20_POLY1305_SHA256_INTERNAL

// Key schedule maintenance for TLS1.3

public fun assertTrafficSecret(ks: KeySchedule, kind: SecretKind, hash: List<UByte>, expectedTrafficSecret: List<UByte>, expectedKey: List<UByte>, expectedIv: List<UByte>) {
    open class Log(
        public var value: List<UByte>,
    ) : KeyLog {
        public var field0: List<UByte>
            get() = value
            set(v) {
                value = v
            }

        public override fun log(label: String, clientRandom: List<UByte>, secret: List<UByte>) {
            check(this.value == secret)
        }
    }
    val log = Log(expectedTrafficSecret)
    val trafficSecret = ks.deriveLoggedSecret(kind, hash, log, List(32) { 0 })
    // Since we can't test key equality, we test the output of sealing with the key instead.
    val aeadAlg = AES_128_GCM
    val expander = TLS13_AES_128_GCM_SHA256_INTERNAL.hkdfProvider.expanderForOkm(trafficSecret)
    val key = deriveTrafficKey(expander.asRef(), TLS13_AES_128_GCM_SHA256_INTERNAL.aeadAlg)
    val key1 = UnboundKey.new(aeadAlg, key.asRef()).unwrap()
    val sealOutput = sealZeroes(key1)
    val expectedKey1 = UnboundKey.new(aeadAlg, expectedKey).unwrap()
    val expectedSealOutput = sealZeroes(expectedKey1)
    check(sealOutput == expectedSealOutput)
    check(sealOutput.size >= 48)
    // Sanity check.
    val iv = deriveTrafficIv(expander.asRef())
    check(iv.asRef() == expectedIv)
}

public fun sealZeroes(key: UnboundKey): List<UByte> {
    val key1 = LessSafeKey.new(key)
    val sealOutput = MutableList(32) { 0 }
    key1.sealInPlaceAppendTag(Nonce.assumeUniqueForKey(List((NONCE_LEN).toInt()) { 0 }), Aad.empty(), sealOutput).unwrap()
    return sealOutput
}

public class KeyScheduleInlineTests {
    @kotlin.test.Test
    public fun emptyHash() {
        val sha256 = TLS13_AES_128_GCM_SHA256.tls13().unwrap().common.hashProvider
        val sha384 = TLS13_AES_256_GCM_SHA384.tls13().unwrap().common.hashProvider
        check(sha256.start().finish().asRef() == HashAlgorithm.Sha256.hashForEmptyInput().unwrap().asRef())
        check(sha384.start().finish().asRef() == HashAlgorithm.Sha384.hashForEmptyInput().unwrap().asRef())
        // a theoretical example of unsupported hash
        check(HashAlgorithm.Sha1.hashForEmptyInput() == null)
    }

    @kotlin.test.Test
    public fun testVectors() {
        // These test vectors generated with OpenSSL.
        val hsStartHash = listOf(0xec, 0x14, 0x7a, 0x06, 0xde, 0xa3, 0xc8, 0x84, 0x6c, 0x02, 0xb2, 0x23, 0x8e, 0x41, 0xbd, 0xdc, 0x9d, 0x89, 0xf9, 0xae, 0xa1, 0x7b, 0x5e, 0xfd, 0x4d, 0x74, 0x82, 0xaf, 0x75, 0x88, 0x1c, 0x0a)
        val hsFullHash = listOf(0x75, 0x1a, 0x3d, 0x4a, 0x14, 0xdf, 0xab, 0xeb, 0x68, 0xe9, 0x2c, 0xa5, 0x91, 0x8e, 0x24, 0x08, 0xb9, 0xbc, 0xb0, 0x74, 0x89, 0x82, 0xec, 0x9c, 0x32, 0x30, 0xac, 0x30, 0xbb, 0xeb, 0x23, 0xe2)
        val ecdheSecret = listOf(0xe7, 0xb8, 0xfe, 0xf8, 0x90, 0x3b, 0x52, 0x0c, 0xb9, 0xa1, 0x89, 0x71, 0xb6, 0x9d, 0xd4, 0x5d, 0xca, 0x53, 0xce, 0x2f, 0x12, 0xbf, 0x3b, 0xef, 0x93, 0x15, 0xe3, 0x12, 0x71, 0xdf, 0x4b, 0x40)
        val clientHts = listOf(0x61, 0x7b, 0x35, 0x07, 0x6b, 0x9d, 0x0e, 0x08, 0xcf, 0x73, 0x1d, 0x94, 0xa8, 0x66, 0x14, 0x78, 0x41, 0x09, 0xef, 0x25, 0x55, 0x51, 0x92, 0x1d, 0xd4, 0x6e, 0x04, 0x01, 0x35, 0xcf, 0x46, 0xab)
        val clientHtsKey = listOf(0x62, 0xd0, 0xdd, 0x00, 0xf6, 0x96, 0x19, 0xd3, 0xb8, 0x19, 0x3a, 0xb4, 0xa0, 0x95, 0x85, 0xa7)
        val clientHtsIv = listOf(0xff, 0xf7, 0x5d, 0xf5, 0xad, 0x35, 0xd5, 0xcb, 0x3c, 0x53, 0xf3, 0xa9)
        val serverHts = listOf(0xfc, 0xf7, 0xdf, 0xe6, 0x4f, 0xa2, 0xc0, 0x4f, 0x62, 0x35, 0x38, 0x7f, 0x43, 0x4e, 0x01, 0x42, 0x23, 0x36, 0xd9, 0xc0, 0x39, 0xde, 0x68, 0x47, 0xa0, 0xb9, 0xdd, 0xcf, 0x29, 0xa8, 0x87, 0x59)
        val serverHtsKey = listOf(0x04, 0x67, 0xf3, 0x16, 0xa8, 0x05, 0xb8, 0xc4, 0x97, 0xee, 0x67, 0x04, 0x7b, 0xbc, 0xbc, 0x54)
        val serverHtsIv = listOf(0xde, 0x83, 0xa7, 0x3e, 0x9d, 0x81, 0x4b, 0x04, 0xc4, 0x8b, 0x78, 0x09)
        val clientAts = listOf(0xc1, 0x4a, 0x6d, 0x79, 0x76, 0xd8, 0x10, 0x2b, 0x5a, 0x0c, 0x99, 0x51, 0x49, 0x3f, 0xee, 0x87, 0xdc, 0xaf, 0xf8, 0x2c, 0x24, 0xca, 0xb2, 0x14, 0xe8, 0xbe, 0x71, 0xa8, 0x20, 0x6d, 0xbd, 0xa5)
        val clientAtsKey = listOf(0xcc, 0x9f, 0x5f, 0x98, 0x0b, 0x5f, 0x10, 0x30, 0x6c, 0xba, 0xd7, 0xbe, 0x98, 0xd7, 0x57, 0x2e)
        val clientAtsIv = listOf(0xb8, 0x09, 0x29, 0xe8, 0xd0, 0x2c, 0x70, 0xf6, 0x11, 0x62, 0xed, 0x6b)
        val serverAts = listOf(0x2c, 0x90, 0x77, 0x38, 0xd3, 0xf8, 0x37, 0x02, 0xd1, 0xe4, 0x59, 0x8f, 0x48, 0x48, 0x53, 0x1d, 0x9f, 0x93, 0x65, 0x49, 0x1b, 0x9f, 0x7f, 0x52, 0xc8, 0x22, 0x29, 0x0d, 0x4c, 0x23, 0x21, 0x92)
        val serverAtsKey = listOf(0x0c, 0xb2, 0x95, 0x62, 0xd8, 0xd8, 0x8f, 0x48, 0xb0, 0x2c, 0xbf, 0xbe, 0xd7, 0xe6, 0x2b, 0xb3)
        val serverAtsIv = listOf(0x0d, 0xb2, 0x8f, 0x98, 0x85, 0x86, 0xa1, 0xb7, 0xe4, 0xd5, 0xc6, 0x9c)
        val ks = KeySchedule.newWithEmptySecret(TLS13_CHACHA20_POLY1305_SHA256_INTERNAL)
        ks.inputSecret(ecdheSecret)
        assertTrafficSecret(ks, SecretKind.ClientHandshakeTrafficSecret, hsStartHash, clientHts, clientHtsKey, clientHtsIv)
        assertTrafficSecret(ks, SecretKind.ServerHandshakeTrafficSecret, hsStartHash, serverHts, serverHtsKey, serverHtsIv)
        ks.inputEmpty()
        assertTrafficSecret(ks, SecretKind.ClientApplicationTrafficSecret, hsFullHash, clientAts, clientAtsKey, clientAtsIv)
        assertTrafficSecret(ks, SecretKind.ServerApplicationTrafficSecret, hsFullHash, serverAts, serverAtsKey, serverAtsIv)
    }
}

public fun benchSha256(b: Bencher) {
    fun extractTrafficSecret(ks: KeySchedule, kind: SecretKind) {
        open class Log : KeyLog {
            public override fun log(label: String, clientRandom: List<UByte>, secret: List<UByte>) {}
        }
        val hash = UByteArray(32) { 0u.toUByte() }
        val trafficSecret = ks.deriveLoggedSecret(kind, hash, Log(), UByteArray(32) { 0u.toUByte() })
        val trafficSecretExpander = TLS13_CHACHA20_POLY1305_SHA256_INTERNAL.hkdfProvider.expanderForOkm(trafficSecret)
        blackBox(deriveTrafficKey(trafficSecretExpander.asRef(), TLS13_CHACHA20_POLY1305_SHA256_INTERNAL.aeadAlg))
        blackBox(deriveTrafficIv(trafficSecretExpander.asRef()))
    }
    b.iter({
        var ks = KeySchedule.newWithEmptySecret(TLS13_CHACHA20_POLY1305_SHA256_INTERNAL)
        ks.inputSecret(UByteArray(32) { 0u.toUByte() })
        extractTrafficSecret(ks, SecretKind.ClientHandshakeTrafficSecret)
        extractTrafficSecret(ks, SecretKind.ServerHandshakeTrafficSecret)
        ks.inputEmpty()
        extractTrafficSecret(ks, SecretKind.ClientApplicationTrafficSecret)
        extractTrafficSecret(ks, SecretKind.ServerApplicationTrafficSecret)
    })
}
