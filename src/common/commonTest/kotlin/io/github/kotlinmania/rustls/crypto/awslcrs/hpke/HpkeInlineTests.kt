// port-lint: tests crypto/aws_lc_rs/hpke.rs
package io.github.kotlinmania.rustls.crypto.awslcrs.hpke

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.crypto.hpke.EncapsulatedSecret
import io.github.kotlinmania.rustls.crypto.hpke.Hpke
import io.github.kotlinmania.rustls.crypto.hpke.HpkePrivateKey
import io.github.kotlinmania.rustls.crypto.hpke.HpkePublicKey
import io.github.kotlinmania.rustls.crypto.hpke.HpkeSealer
import io.github.kotlinmania.rustls.crypto.hpke.HpkeSuite
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.msgs.enums.HpkeAead
import io.github.kotlinmania.rustls.msgs.enums.HpkeKdf
import io.github.kotlinmania.rustls.msgs.enums.HpkeKem
import io.github.kotlinmania.rustls.msgs.handshake.HpkeSymmetricCipherSuite

public class HpkeInlineTests {
    @kotlin.test.Test
    public fun smokeTest() {
        for (suite in ALL_SUPPORTED_SUITES) {
            "$suite"
            // HpkeAwsLcRs suites should be Debug.
            // We should be able to generate a random keypair.
            val (pk, sk) = suite.generateKeyPair().unwrap()
            // Info value corresponds to the first RFC 9180 base mode test vector.
            val info = listOf(0x4f, 0x64, 0x65, 0x20, 0x6f, 0x6e, 0x20, 0x61, 0x20, 0x47, 0x72, 0x65, 0x63, 0x69, 0x61, 0x6e, 0x20, 0x55, 0x72, 0x6e)
            // We should be able to set up a sealer.
            var (enc, sealer) = suite.setupSealer(info, pk).unwrap()
            "$sealer"
            // Sealer should be Debug.
            // Setting up a sealer with an invalid public key should fail.
            val badSetupRes = suite.setupSealer(info, HpkePublicKey(mutableListOf()))
            check(when (val matchVal = badSetupRes.unwrapErr()) {
                is Error.Other -> true
                else -> false
            })
            // We should be able to seal some plaintext.
            val aad = listOf(0xC0, 0xFF, 0xEE)
            val pt = listOf(0xF0, 0x0D)
            val ct = sealer.seal(aad, pt).unwrap()
            // We should be able to set up an opener.
            val opener = suite.setupOpener(enc, info, sk).unwrap()
            "$opener"
            // Opener should be Debug.
            // Setting up an opener with an invalid private key should fail.
            val badKeyRes = suite.setupOpener(enc, info, HpkePrivateKey.from(mutableListOf()))
            check(when (val matchVal1 = badKeyRes.unwrapErr()) {
                is Error.Other -> true
                else -> false
            })
            // Opening the plaintext should work with the correct opener and aad.
            val ptPrime = opener.open(aad, ct).unwrap()
            check(ptPrime == pt)
            // Opening the plaintext with the correct opener and wrong aad should fail.
            val openRes = opener.open(listOf(0x0), ct)
            check(when (val matchVal2 = openRes.unwrapErr()) {
                is Error.Other -> true
                else -> false
            })
            // Opening the plaintext with the wrong opener should fail.
            val skRmPrime = sk.secretBytes().toVec()
            skRmPrime[10] = skRmPrime[10] xor 0xFF
            // Corrupt a byte of the private key.
            val openerTwo = suite.setupOpener(enc, info, HpkePrivateKey.from(skRmPrime)).unwrap()
            val openRes1 = openerTwo.open(aad, ct)
            check(when (val matchVal3 = openRes1.unwrapErr()) {
                is Error.Other -> true
                else -> false
            })
        }
    }

    // Ensure all supported suites are available to test.
    @kotlin.test.Test
    public fun testFips() {
        val testcases: List<Pair<Hpke, Boolean>> = listOf(Pair(DH_KEM_P256_HKDF_SHA256_AES_128, true), Pair(DH_KEM_P256_HKDF_SHA256_AES_256, true), Pair(DH_KEM_P384_HKDF_SHA384_AES_128, true), Pair(DH_KEM_P384_HKDF_SHA384_AES_256, true), Pair(DH_KEM_P521_HKDF_SHA512_AES_128, true), Pair(DH_KEM_P521_HKDF_SHA512_AES_256, true), Pair(DH_KEM_P256_HKDF_SHA256_CHACHA20_POLY1305, false), Pair(DH_KEM_P384_HKDF_SHA384_CHACHA20_POLY1305, false), Pair(DH_KEM_P521_HKDF_SHA512_CHACHA20_POLY1305, false), Pair(DH_KEM_X25519_HKDF_SHA256_AES_128, false), Pair(DH_KEM_X25519_HKDF_SHA256_AES_256, false), Pair(DH_KEM_X25519_HKDF_SHA256_CHACHA20_POLY1305, false))
        for ((suite, expected) in testcases) {
            check(suite.fips() == expected)
        }
    }
}

public interface TestHpke : Hpke {
    public fun setupTestSealer(info: List<UByte>, pubKey: HpkePublicKey, skEm: List<UByte>): Result<Pair<EncapsulatedSecret, HpkeSealer>, Error>
}

public fun HpkeAwsLcRs.setupTestSealer(info: List<UByte>, pubKey: HpkePublicKey, skEm: List<UByte>, keySize: Int = 0, kdfSize: Int = 0): Result<Pair<EncapsulatedSecret, HpkeSealer>, Error> {
    val (encap, sealer) = when (val tryResult = Sealer.testOnlyNew(this, info, pubKey, skEm)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<EncapsulatedSecret, HpkeSealer>, Error>(tryResult.errValue()) }
    return Result.Ok<Pair<EncapsulatedSecret, HpkeSealer>, Error>(Pair(encap, sealer))
}

public var TEST_SUITES: List<TestHpke> = listOf(DH_KEM_P256_HKDF_SHA256_AES_128, DH_KEM_P256_HKDF_SHA256_AES_256, DH_KEM_P256_HKDF_SHA256_CHACHA20_POLY1305, DH_KEM_P384_HKDF_SHA384_AES_128, DH_KEM_P384_HKDF_SHA384_AES_256, DH_KEM_P384_HKDF_SHA384_CHACHA20_POLY1305, DH_KEM_P521_HKDF_SHA512_AES_128, DH_KEM_P521_HKDF_SHA512_AES_256, DH_KEM_P521_HKDF_SHA512_CHACHA20_POLY1305, DH_KEM_X25519_HKDF_SHA256_AES_128, DH_KEM_X25519_HKDF_SHA256_AES_256, DH_KEM_X25519_HKDF_SHA256_CHACHA20_POLY1305)

public open class TestVector(
    public var mode: UByte,
    public var kemId: UShort,
    public var kdfId: UShort,
    public var aeadId: UShort,
    public var info: String,
    public var pkRm: String,
    public var skRm: String,
    public var skEm: String,
    public var enc: String,
    public var encryptions: List<TestEncryption>,
) {
    public open fun suite(): HpkeSuite = HpkeSuite(kem = HpkeKem.from(this.kemId), sym = HpkeSymmetricCipherSuite(kdfId = HpkeKdf.from(this.kdfId), aeadId = HpkeAead.from(this.aeadId)))

    public open fun applicable(): TestHpke? {
        // Only base mode test vectors for supported suites are applicable.
        if (this.mode != 0u.toUByte()) {
            return null
        }
        return TestVector.lookupSuite(this.suite(), TEST_SUITES)
    }

    public companion object {
        public fun lookupSuite(suite: HpkeSuite, supported: List<TestHpke>): TestHpke? = supported.indexOf({ s -> s.suite() == suite }).takeIf { it >= 0 }
    }
}

public open class TestEncryption(
    public var aad: String,
    public var pt: String,
    public var ct: String,
) {
    public companion object
}

public fun testVectors(): List<TestVector> = fromReader(File.open("../rustls-provider-test/tests/rfc-9180-test-vectors.json").expect("failed to open test vectors data file")).expect("failed to deserialize test vectors")

public class HpkeRfcTestsInlineTests {
    /**
     * Confirm open/seal operations work using the test vectors from [RFC 9180 Appendix A].
     *
     * [RFC 9180 Appendix A]: https://www.rfc-editor.org/rfc/rfc9180#TestVectors
     */
    @kotlin.test.Test
    public fun checkTestVectors() {
        for ((idx, vec) in testVectors().mapIndexed { index, item -> Pair(index, item) }) {
            val hpke = vec.applicable() ?: run {
                println("skipping inapplicable vector $idx")
                continue
            }
            println("testing vector $idx")
            val pkR = HpkePublicKey(decode(vec.pkRm).unwrap())
            val skR = HpkePrivateKey.from(decode(vec.skRm).unwrap())
            val skEm = decode(vec.skEm).unwrap()
            val info = decode(vec.info).unwrap()
            val expectedEnc = decode(vec.enc).unwrap()
            var (enc, sealer) = hpke.setupTestSealer(info, pkR, skEm).unwrap()
            check(enc.first == expectedEnc)
            val opener = hpke.setupOpener(enc, info, skR).unwrap()
            for (testEncryption in vec.encryptions) {
                val aad = decode(testEncryption.aad).unwrap()
                val pt = decode(testEncryption.pt).unwrap()
                val expectedCt = decode(testEncryption.ct).unwrap()
                val ciphertext = sealer.seal(aad, pt).unwrap()
                check(ciphertext == expectedCt)
                val plaintext = opener.open(aad, ciphertext).unwrap()
                check(plaintext == pt)
            }
        }
    }
}
