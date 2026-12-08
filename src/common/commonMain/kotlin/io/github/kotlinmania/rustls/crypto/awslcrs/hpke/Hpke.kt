// port-lint: source crypto/aws_lc_rs/hpke.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.crypto.awslcrs.hpke

import io.github.kotlinmania.rustlang.core.U128
import io.github.kotlinmania.rustlang.core.convert.num.from
import io.github.kotlinmania.rustlang.core.fmt.DebugStruct
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.CHACHA20_POLY1305
import io.github.kotlinmania.rustls.ECDH_P256
import io.github.kotlinmania.rustls.ECDH_P384
import io.github.kotlinmania.rustls.ECDH_P521
import io.github.kotlinmania.rustls.PrivateKey
import io.github.kotlinmania.rustls.UnparsedPublicKey
import io.github.kotlinmania.rustls.agree
import io.github.kotlinmania.rustls.awslcrs.aead
import io.github.kotlinmania.rustls.awslcrs.aead.Aad
import io.github.kotlinmania.rustls.awslcrs.aead.NonceSequence
import io.github.kotlinmania.rustls.awslcrs.aead.OpeningKey
import io.github.kotlinmania.rustls.awslcrs.aead.SealingKey
import io.github.kotlinmania.rustls.awslcrs.aead.UnboundKey
import io.github.kotlinmania.rustls.awslcrs.encoding.Curve25519SeedBin
import io.github.kotlinmania.rustls.awslcrs.encoding.EcPrivateKeyBin
import io.github.kotlinmania.rustls.crypto.awslcrs.AwsLcRs
import io.github.kotlinmania.rustls.crypto.awslcrs.tls12.aes128Gcm
import io.github.kotlinmania.rustls.crypto.awslcrs.tls12.aes256Gcm
import io.github.kotlinmania.rustls.crypto.awslcrs.unspecifiedErr
import io.github.kotlinmania.rustls.crypto.cipher.NONCE_LEN
import io.github.kotlinmania.rustls.crypto.cipher.Nonce
import io.github.kotlinmania.rustls.crypto.hpke.EncapsulatedSecret
import io.github.kotlinmania.rustls.crypto.hpke.Hpke
import io.github.kotlinmania.rustls.crypto.hpke.HpkeOpener
import io.github.kotlinmania.rustls.crypto.hpke.HpkePrivateKey
import io.github.kotlinmania.rustls.crypto.hpke.HpkePublicKey
import io.github.kotlinmania.rustls.crypto.hpke.HpkeSealer
import io.github.kotlinmania.rustls.crypto.hpke.HpkeSuite
import io.github.kotlinmania.rustls.crypto.ring.hmac.HMAC_SHA256
import io.github.kotlinmania.rustls.crypto.ring.hmac.HMAC_SHA384
import io.github.kotlinmania.rustls.crypto.ring.hmac.HMAC_SHA512
import io.github.kotlinmania.rustls.crypto.ring.kx.X25519
import io.github.kotlinmania.rustls.crypto.tls13.HkdfExpander
import io.github.kotlinmania.rustls.crypto.tls13.HkdfPrkExtract
import io.github.kotlinmania.rustls.crypto.tls13.HkdfUsingHmac
import io.github.kotlinmania.rustls.crypto.tls13.expand
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.error.OtherError
import io.github.kotlinmania.rustls.msgs.enums.HpkeAead
import io.github.kotlinmania.rustls.msgs.enums.HpkeKdf
import io.github.kotlinmania.rustls.msgs.enums.HpkeKem
import io.github.kotlinmania.rustls.msgs.handshake.HpkeSymmetricCipherSuite
import io.github.kotlinmania.rustls.quic.Algorithm
import kotlin.experimental.xor

/**
 * Default [RFC 9180] Hybrid Public Key Encryption (HPKE) suites supported by aws-lc-rs cryptography.
 */
public var ALL_SUPPORTED_SUITES: List<Hpke> = listOf(DH_KEM_P256_HKDF_SHA256_AES_128, DH_KEM_P256_HKDF_SHA256_AES_256, DH_KEM_P256_HKDF_SHA256_CHACHA20_POLY1305, DH_KEM_P384_HKDF_SHA384_AES_128, DH_KEM_P384_HKDF_SHA384_AES_256, DH_KEM_P384_HKDF_SHA384_CHACHA20_POLY1305, DH_KEM_P521_HKDF_SHA512_AES_128, DH_KEM_P521_HKDF_SHA512_AES_256, DH_KEM_P521_HKDF_SHA512_CHACHA20_POLY1305, DH_KEM_X25519_HKDF_SHA256_AES_128, DH_KEM_X25519_HKDF_SHA256_AES_256, DH_KEM_X25519_HKDF_SHA256_CHACHA20_POLY1305)

/**
 * HPKE suite using ECDH P-256 for agreement, HKDF SHA-256 for key derivation, and AEAD AES-128-GCM
 * for symmetric encryption.
 */
public var DH_KEM_P256_HKDF_SHA256_AES_128: HpkeAwsLcRs = HpkeAwsLcRs(suite = HpkeSuite(kem = HpkeKem.DhkemP256HkdfSha256, sym = HpkeSymmetricCipherSuite(kdfId = HpkeKdf.HkdfSha256, aeadId = HpkeAead.Aes128Gcm)), dhKem = DH_KEM_P256_HKDF_SHA256, hkdf = RING_HKDF_HMAC_SHA256, aead = aes128Gcm)

/**
 * HPKE suite using ECDH P-256 for agreement, HKDF SHA-256 for key derivation and AEAD AES-256-GCM
 * for symmetric encryption.
 */
public var DH_KEM_P256_HKDF_SHA256_AES_256: HpkeAwsLcRs = HpkeAwsLcRs(suite = HpkeSuite(kem = HpkeKem.DhkemP256HkdfSha256, sym = HpkeSymmetricCipherSuite(kdfId = HpkeKdf.HkdfSha256, aeadId = HpkeAead.Aes256Gcm)), dhKem = DH_KEM_P256_HKDF_SHA256, hkdf = RING_HKDF_HMAC_SHA256, aead = aes256Gcm)

/**
 * HPKE suite using ECDH P-256 for agreement, HKDF SHA-256 for key derivation, and AEAD
 * CHACHA20-POLY-1305 for symmetric encryption.
 */
public var DH_KEM_P256_HKDF_SHA256_CHACHA20_POLY1305: HpkeAwsLcRs = HpkeAwsLcRs(suite = HpkeSuite(kem = HpkeKem.DhkemP256HkdfSha256, sym = HpkeSymmetricCipherSuite(kdfId = HpkeKdf.HkdfSha256, aeadId = HpkeAead.Chacha20Poly1305)), dhKem = DH_KEM_P256_HKDF_SHA256, hkdf = RING_HKDF_HMAC_SHA256, aead = CHACHA20_POLY1305)

/**
 * HPKE suite using ECDH P-384 for agreement, HKDF SHA-384 for key derivation, and AEAD AES-128-GCM
 * for symmetric encryption.
 */
public var DH_KEM_P384_HKDF_SHA384_AES_128: HpkeAwsLcRs = HpkeAwsLcRs(suite = HpkeSuite(kem = HpkeKem.DhkemP384HkdfSha384, sym = HpkeSymmetricCipherSuite(kdfId = HpkeKdf.HkdfSha384, aeadId = HpkeAead.Aes128Gcm)), dhKem = DH_KEM_P384_HKDF_SHA384, hkdf = RING_HKDF_HMAC_SHA384, aead = aes128Gcm)

/**
 * HPKE suite using ECDH P-384 for agreement, HKDF SHA-384 for key derivation, and AEAD AES-256-GCM
 * for symmetric encryption.
 */
public var DH_KEM_P384_HKDF_SHA384_AES_256: HpkeAwsLcRs = HpkeAwsLcRs(suite = HpkeSuite(kem = HpkeKem.DhkemP384HkdfSha384, sym = HpkeSymmetricCipherSuite(kdfId = HpkeKdf.HkdfSha384, aeadId = HpkeAead.Aes256Gcm)), dhKem = DH_KEM_P384_HKDF_SHA384, hkdf = RING_HKDF_HMAC_SHA384, aead = aes256Gcm)

/**
 * HPKE suite using ECDH P-384 for agreement, HKDF SHA-384 for key derivation, and AEAD
 * CHACHA20-POLY-1305 for symmetric encryption.
 */
public var DH_KEM_P384_HKDF_SHA384_CHACHA20_POLY1305: HpkeAwsLcRs = HpkeAwsLcRs(suite = HpkeSuite(kem = HpkeKem.DhkemP384HkdfSha384, sym = HpkeSymmetricCipherSuite(kdfId = HpkeKdf.HkdfSha384, aeadId = HpkeAead.Chacha20Poly1305)), dhKem = DH_KEM_P384_HKDF_SHA384, hkdf = RING_HKDF_HMAC_SHA384, aead = CHACHA20_POLY1305)

/**
 * HPKE suite using ECDH P-521 for agreement, HKDF SHA-512 for key derivation, and AEAD AES-128-GCM
 * for symmetric encryption.
 */
public var DH_KEM_P521_HKDF_SHA512_AES_128: HpkeAwsLcRs = HpkeAwsLcRs(suite = HpkeSuite(kem = HpkeKem.DhkemP521HkdfSha512, sym = HpkeSymmetricCipherSuite(kdfId = HpkeKdf.HkdfSha512, aeadId = HpkeAead.Aes128Gcm)), dhKem = DH_KEM_P521_HKDF_SHA512, hkdf = RING_HKDF_HMAC_SHA512, aead = aes128Gcm)

/**
 * HPKE suite using ECDH P-521 for agreement, HKDF SHA-512 for key derivation, and AEAD AES-256-GCM
 * for symmetric encryption.
 */
public var DH_KEM_P521_HKDF_SHA512_AES_256: HpkeAwsLcRs = HpkeAwsLcRs(suite = HpkeSuite(kem = HpkeKem.DhkemP521HkdfSha512, sym = HpkeSymmetricCipherSuite(kdfId = HpkeKdf.HkdfSha512, aeadId = HpkeAead.Aes256Gcm)), dhKem = DH_KEM_P521_HKDF_SHA512, hkdf = RING_HKDF_HMAC_SHA512, aead = aes256Gcm)

/**
 * HPKE suite using ECDH P-521 for agreement, HKDF SHA-512 for key derivation, and AEAD
 * CHACHA20-POLY-1305 for symmetric encryption.
 */
public var DH_KEM_P521_HKDF_SHA512_CHACHA20_POLY1305: HpkeAwsLcRs = HpkeAwsLcRs(suite = HpkeSuite(kem = HpkeKem.DhkemP521HkdfSha512, sym = HpkeSymmetricCipherSuite(kdfId = HpkeKdf.HkdfSha512, aeadId = HpkeAead.Chacha20Poly1305)), dhKem = DH_KEM_P521_HKDF_SHA512, hkdf = RING_HKDF_HMAC_SHA512, aead = CHACHA20_POLY1305)

/**
 * HPKE suite using ECDH X25519 for agreement, HKDF SHA-256 for key derivation, and AEAD AES-128-GCM
 * for symmetric encryption.
 */
public var DH_KEM_X25519_HKDF_SHA256_AES_128: HpkeAwsLcRs = HpkeAwsLcRs(suite = HpkeSuite(kem = HpkeKem.DhkemX25519HkdfSha256, sym = HpkeSymmetricCipherSuite(kdfId = HpkeKdf.HkdfSha256, aeadId = HpkeAead.Aes128Gcm)), dhKem = DH_KEM_X25519_HKDF_SHA256, hkdf = RING_HKDF_HMAC_SHA256, aead = aes128Gcm)

/**
 * HPKE suite using ECDH X25519 for agreement, HKDF SHA-256 for key derivation, and AEAD AES-256-GCM
 * for symmetric encryption.
 */
public var DH_KEM_X25519_HKDF_SHA256_AES_256: HpkeAwsLcRs = HpkeAwsLcRs(suite = HpkeSuite(kem = HpkeKem.DhkemX25519HkdfSha256, sym = HpkeSymmetricCipherSuite(kdfId = HpkeKdf.HkdfSha256, aeadId = HpkeAead.Aes256Gcm)), dhKem = DH_KEM_X25519_HKDF_SHA256, hkdf = RING_HKDF_HMAC_SHA256, aead = aes256Gcm)

/**
 * HPKE suite using ECDH X25519 for agreement, HKDF SHA-256 for key derivation, and AEAD
 * CHACHA20-POLY-1305 for symmetric encryption.
 */
public var DH_KEM_X25519_HKDF_SHA256_CHACHA20_POLY1305: HpkeAwsLcRs = HpkeAwsLcRs(suite = HpkeSuite(kem = HpkeKem.DhkemX25519HkdfSha256, sym = HpkeSymmetricCipherSuite(kdfId = HpkeKdf.HkdfSha256, aeadId = HpkeAead.Chacha20Poly1305)), dhKem = DH_KEM_X25519_HKDF_SHA256, hkdf = RING_HKDF_HMAC_SHA256, aead = CHACHA20_POLY1305)

/**
 * `HpkeAwsLcRs` holds the concrete instantiations of the algorithms specified by the [HpkeSuite].
 */
public open class HpkeAwsLcRs(
    public var suite: HpkeSuite,
    public var dhKem: DhKem,
    public var hkdf: HkdfPrkExtract,
    public var aead: Algorithm,
) : Hpke {
    public val keySize: Int = 0

    public val kdfSize: Int = 0

    /**
     * See [RFC 9180 §5.1 "Creating the Encryption Context"][0].
     *
     * [0]: https://www.rfc-editor.org/rfc/rfc9180.html#section-5.1
     */
    public open fun keySchedule(sharedSecret: KemSharedSecret, info: List<UByte>): Result<KeySchedule, Error> {
        // Note: we use an empty IKM for the `pskIdHash` and `secret` labelled extractions because
        // there is no PSK ID in base mode HPKE.
        val suiteId = LabeledSuiteId.Hpke(this.suite)
        val pskIdHash = labeledExtractForPrk(this.hkdf, suiteId, null, Label.PskIdHash, listOf())
        val infoHash = labeledExtractForPrk(this.hkdf, suiteId, null, Label.InfoHash, info)
        val keyScheduleContext = listOf(listOf(0), pskIdHash, infoHash).concat()
        val key = AeadKey(this.keyScheduleLabeledExpand(sharedSecret, keyScheduleContext, Label.Key, keySize))
        val baseNonce = this.keyScheduleLabeledExpand(sharedSecret, keyScheduleContext, Label.BaseNonce, NONCE_LEN)
        return Result.Ok<KeySchedule, Error>(KeySchedule(aead = this.aead, key = key, baseNonce = baseNonce, seqNum = 0u))
    }

    public open fun keyScheduleLabeledExpand(sharedSecret: KemSharedSecret, keyScheduleContext: List<UByte>, label: Label, l: Int = 0): UByteArray {
        val suiteId = LabeledSuiteId.Hpke(this.suite)
        return labeledExpand(suiteId, labeledExtractForExpand(this.hkdf, suiteId, sharedSecret.value, Label.Secret, listOf()), label, keyScheduleContext, l)
    }

    public override fun seal(info: List<UByte>, aad: List<UByte>, plaintext: List<UByte>, pubKey: HpkePublicKey): Result<Pair<EncapsulatedSecret, List<UByte>>, Error> {
        var (encap, sealer) = when (val tryResult = this.setupSealer(info, pubKey)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<EncapsulatedSecret, List<UByte>>, Error>(tryResult.errValue()) }
        return Result.Ok<Pair<EncapsulatedSecret, List<UByte>>, Error>(Pair(encap, when (val tryResult = sealer.seal(aad, plaintext)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()) }))
    }

    public override fun setupSealer(info: List<UByte>, pubKey: HpkePublicKey): Result<Pair<EncapsulatedSecret, HpkeSealer>, Error> {
        val (encap, sealer) = when (val tryResult = Sealer.new(this, info, pubKey, keySize, kdfSize)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<EncapsulatedSecret, HpkeSealer>, Error>(tryResult.errValue()) }
        return Result.Ok<Pair<EncapsulatedSecret, HpkeSealer>, Error>(Pair(encap, sealer))
    }

    public override fun open(enc: EncapsulatedSecret, info: List<UByte>, aad: List<UByte>, ciphertext: List<UByte>, secretKey: HpkePrivateKey): Result<List<UByte>, Error> {
        return when (val tryResult = this.setupOpener(enc, info, secretKey)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<UByte>, Error>(tryResult.errValue()) }.open(aad, ciphertext)
    }

    public override fun setupOpener(enc: EncapsulatedSecret, info: List<UByte>, secretKey: HpkePrivateKey): Result<HpkeOpener, Error> {
        return Result.Ok<HpkeOpener, Error>(when (val tryResult = Opener.new(this, enc, info, secretKey, keySize, kdfSize)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<HpkeOpener, Error>(tryResult.errValue()) })
    }

    public override fun fips(): Boolean =
        run {
            val matchVal = Pair(this.suite.kem, this.suite.sym.aeadId)
            when {
                (matchVal.first == HpkeKem.DhkemP256HkdfSha256 || matchVal.first == HpkeKem.DhkemP384HkdfSha384 || matchVal.first == HpkeKem.DhkemP521HkdfSha512) && (matchVal.second == HpkeAead.Aes128Gcm || matchVal.second == HpkeAead.Aes256Gcm) -> true
                else -> false
            }
        }

    public override fun generateKeyPair(): Result<Pair<HpkePublicKey, HpkePrivateKey>, Error> = (this.dhKem.keyGenerator)()

    public override fun suite(): HpkeSuite = this.suite

    public open fun fmt(f: Formatter) {
        this.suite.fmt(f)
    }

    public companion object
}

/**
 * Adapts a [KeySchedule] and [AeadKey] for the role of a [HpkeSealer].
 */
public open class Sealer(
    public var keySchedule: KeySchedule,
) : HpkeSealer {
    public val keySize: Int = 0

    public val kdfSize: Int = 0

    public override fun seal(aad: List<UByte>, plaintext: List<UByte>): Result<List<UByte>, Error> {
        // def ContextS.Seal(aad, pt):
        // ct = Seal(self.key, self.ComputeNonce(self.seq), aad, pt)
        // self.IncrementSeq()
        // return ct
        val key = when (val tryResult = UnboundKey.new(this.keySchedule.aead, this.keySchedule.key.value).mapErr(unspecifiedErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<UByte>, Error>(tryResult.errValue()) }
        val sealingKey = SealingKey.new(key, this.keySchedule)
        val inOutBuffer = plaintext.toMutableList()
        when (val tryResult = sealingKey.sealInPlaceAppendTag(Aad.from(aad), inOutBuffer).mapErr(unspecifiedErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<UByte>, Error>(tryResult.errValue()) }
        return Result.Ok<List<UByte>, Error>(inOutBuffer)
    }

    public open fun fmt(f: Formatter) {
        DebugStruct(f, "Sealer").finish()
    }

    public companion object {
        /**
         * See [RFC 9180 §5.1.1 "Encryption to a Public Key"][0].
         *
         * [0]: https://www.rfc-editor.org/rfc/rfc9180.html#section-5.1.1
         */
        public fun new(suite: HpkeAwsLcRs, info: List<UByte>, pubKey: HpkePublicKey, keySize: Int = 0, kdfSize: Int = 0): Result<Pair<EncapsulatedSecret, Sealer>, Error> {
            // def SetupBaseS(pkR, info):
            // sharedSecret, enc = Encap(pkR)
            // return enc, KeyScheduleS(modeBase, sharedSecret, info,
            // defaultPsk, defaultPskId)
            val (sharedSecret, enc) = when (val tryResult = suite.dhKem.encap(pubKey)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<EncapsulatedSecret, Sealer>, Error>(tryResult.errValue()) }
            val keySchedule = when (val tryResult = suite.keySchedule(sharedSecret, info)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<EncapsulatedSecret, Sealer>, Error>(tryResult.errValue()) }
            return Result.Ok<Pair<EncapsulatedSecret, Sealer>, Error>(Pair(enc, Sealer(keySchedule = keySchedule)))
        }
    }
}

/**
 * Adapts a [KeySchedule] and [AeadKey] for the role of a [HpkeOpener].
 */
public open class Opener(
    public var keySchedule: KeySchedule,
) : HpkeOpener {
    public val keySize: Int = 0

    public val kdfSize: Int = 0

    public override fun open(aad: List<UByte>, ciphertext: List<UByte>): Result<List<UByte>, Error> {
        // def ContextR.Open(aad, ct):
        // pt = Open(self.key, self.ComputeNonce(self.seq), aad, ct)
        // if pt == OpenError:
        // raise OpenError
        // self.IncrementSeq()
        // return pt
        val key = when (val tryResult = UnboundKey.new(this.keySchedule.aead, this.keySchedule.key.value).mapErr(unspecifiedErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<UByte>, Error>(tryResult.errValue()) }
        val openingKey = OpeningKey.new(key, this.keySchedule)
        val inOutBuffer = ciphertext.toMutableList()
        val plaintext = when (val tryResult = openingKey.openInPlace(Aad.from(aad), inOutBuffer).mapErr(unspecifiedErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<List<UByte>, Error>(tryResult.errValue()) }
        return Result.Ok<List<UByte>, Error>(plaintext.toVec())
    }

    public open fun fmt(f: Formatter) {
        DebugStruct(f, "Opener").finish()
    }

    public companion object {
        /**
         * See [RFC 9180 §5.1.1 "Encryption to a Public Key"][0].
         *
         * [0]: https://www.rfc-editor.org/rfc/rfc9180.html#section-5.1.1
         */
        public fun new(suite: HpkeAwsLcRs, enc: EncapsulatedSecret, info: List<UByte>, secretKey: HpkePrivateKey, keySize: Int = 0, kdfSize: Int = 0): Result<Opener, Error> {
            // def SetupBaseR(enc, skR, info):
            // sharedSecret = Decap(enc, skR)
            // return KeyScheduleR(modeBase, sharedSecret, info,
            // defaultPsk, defaultPskId)
            return Result.Ok<Opener, Error>(Opener(keySchedule = when (val tryResult = suite.keySchedule(when (val tryResult = suite.dhKem.decap(enc, secretKey)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Opener, Error>(tryResult.errValue()) }, info)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Opener, Error>(tryResult.errValue()) }))
        }
    }
}

/**
 * A Diffie-Hellman (DH) based Key Encapsulation Mechanism (KEM).
 *
 * See [RFC 9180 §4.1 "DH-Based KEM (DHKEM)"][0].
 *
 * [0]: https://www.rfc-editor.org/rfc/rfc9180.html#section-4.1
 */
public open class DhKem internal constructor(
    public var id: HpkeKem,
    public var agreementAlgorithm: Algorithm,
    keyGeneratorCtorArg: () -> Result<Pair<HpkePublicKey, HpkePrivateKey>, Error>,
    public var hkdf: HkdfPrkExtract,
) {
    public var keyGenerator: () -> Result<Pair<HpkePublicKey, HpkePrivateKey>, Error> = keyGeneratorCtorArg
        internal set

    public val kdfSize: Int = 0

    /**
     * See [RFC 9180 §4.1 "DH-Based KEM (DHKEM)"][0].
     *
     * [0]: https://www.rfc-editor.org/rfc/rfc9180.html#section-4.1
     */
    public open fun encap(recipient: HpkePublicKey): Result<Pair<KemSharedSecret, EncapsulatedSecret>, Error> {
        // def Encap(pkR):
        // skE, pkE = GenerateKeyPair()
        val skE = when (val tryResult = PrivateKey.generate(this.agreementAlgorithm).mapErr(unspecifiedErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<KemSharedSecret, EncapsulatedSecret>, Error>(tryResult.errValue()) }
        return this.encapImpl(recipient, skE)
    }

    public open fun encapImpl(recipient: HpkePublicKey, skE: PrivateKey): Result<Pair<KemSharedSecret, EncapsulatedSecret>, Error> {
        // def Encap(pkR):
        // skE, pkE = GenerateKeyPair()
        // dh = DH(skE, pkR)
        // enc = SerializePublicKey(pkE)
        //
        // pkRm = SerializePublicKey(pkR)
        // kemContext = concat(enc, pkRm)
        //
        // sharedSecret = ExtractAndExpand(dh, kemContext)
        // return sharedSecret, enc
        val enc = when (val tryResult = skE.computePublicKey().mapErr(unspecifiedErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<KemSharedSecret, EncapsulatedSecret>, Error>(tryResult.errValue()) }
        val pkR = UnparsedPublicKey.new(this.agreementAlgorithm, recipient.value)
        val kemContext = listOf(enc.asRef(), pkR.bytes()).concat()
        val sharedSecret =
            when (val tryResult = agree(skE, pkR, AwsLcRs.Error.Unspecified, { dh ->
                Result.Ok(this.extractAndExpand(dh, kemContext))
            }).mapErr(unspecifiedErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<KemSharedSecret, EncapsulatedSecret>, Error>(tryResult.errValue()) }
        return Result.Ok<Pair<KemSharedSecret, EncapsulatedSecret>, Error>(Pair(KemSharedSecret(sharedSecret), EncapsulatedSecret(enc.asRef().into())))
    }

    /**
     * See [RFC 9180 §4.1 "DH-Based KEM (DHKEM)"][0].
     *
     * [0]: https://www.rfc-editor.org/rfc/rfc9180.html#section-4.1
     */
    public open fun decap(enc: EncapsulatedSecret, recipient: HpkePrivateKey): Result<KemSharedSecret, Error> {
        // def Decap(enc, skR):
        // pkE = DeserializePublicKey(enc)
        // dh = DH(skR, pkE)
        //
        // pkRm = SerializePublicKey(pk(skR))
        // kemContext = concat(enc, pkRm)
        //
        // sharedSecret = ExtractAndExpand(dh, kemContext)
        // return sharedSecret
        val pkE = UnparsedPublicKey.new(this.agreementAlgorithm, enc.value)
        val skR = when (val tryResult = PrivateKey.fromPrivateKey(this.agreementAlgorithm, recipient.secretBytes()).mapErr(::keyRejectedErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<KemSharedSecret, Error>(tryResult.errValue()) }
        val pkRm = when (val tryResult = skR.computePublicKey().mapErr(unspecifiedErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<KemSharedSecret, Error>(tryResult.errValue()) }
        val kemContext = listOf(enc.value, pkRm.asRef()).concat()
        val sharedSecret =
            when (val tryResult = agree(skR, pkE, AwsLcRs.Error.Unspecified, { dh ->
                Result.Ok(this.extractAndExpand(dh, kemContext))
            }).mapErr(unspecifiedErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<KemSharedSecret, Error>(tryResult.errValue()) }
        return Result.Ok<KemSharedSecret, Error>(KemSharedSecret(sharedSecret))
    }

    /**
     * See [RFC 9180 §4.1 "DH-Based KEM (DHKEM)"][0].
     *
     * [0]: https://www.rfc-editor.org/rfc/rfc9180.html#section-4.1
     */
    public open fun extractAndExpand(dh: List<UByte>, kemContext: List<UByte>): UByteArray {
        // def ExtractAndExpand(dh, kemContext):
        // eaePrk = LabeledExtract("", "eaePrk", dh)
        // sharedSecret = LabeledExpand(eaePrk, "sharedSecret",
        // kemContext, Nsecret)
        // return sharedSecret
        val suiteId = LabeledSuiteId.Kem(this.id)
        return labeledExpand(suiteId, labeledExtractForExpand(this.hkdf, suiteId, null, Label.EaePrk, dh), Label.SharedSecret, kemContext)
    }

    public companion object {
        public operator fun invoke(
            id: HpkeKem,
            agreementAlgorithm: Algorithm,
            keyGenerator: () -> Result<Pair<HpkePublicKey, HpkePrivateKey>, Error>,
            hkdf: HkdfPrkExtract,
        ): DhKem = DhKem(
            id = id,
            agreementAlgorithm = agreementAlgorithm,
            keyGeneratorCtorArg = keyGenerator,
            hkdf = hkdf,
        )
    }
}

public var DH_KEM_P256_HKDF_SHA256: DhKem = DhKem(id = HpkeKem.DhkemP256HkdfSha256, agreementAlgorithm = ECDH_P256, keyGenerator = { generatePCurveKeyPair(ECDH_P256) }, hkdf = RING_HKDF_HMAC_SHA256)

public var DH_KEM_P384_HKDF_SHA384: DhKem = DhKem(id = HpkeKem.DhkemP384HkdfSha384, agreementAlgorithm = ECDH_P384, keyGenerator = { generatePCurveKeyPair(ECDH_P384) }, hkdf = RING_HKDF_HMAC_SHA384)

public var DH_KEM_P521_HKDF_SHA512: DhKem = DhKem(id = HpkeKem.DhkemP521HkdfSha512, agreementAlgorithm = ECDH_P521, keyGenerator = { generatePCurveKeyPair(ECDH_P521) }, hkdf = RING_HKDF_HMAC_SHA512)

public var DH_KEM_X25519_HKDF_SHA256: DhKem = DhKem(id = HpkeKem.DhkemX25519HkdfSha256, agreementAlgorithm = X25519, keyGenerator = ::generateX25519KeyPair, hkdf = RING_HKDF_HMAC_SHA256)

/**
 * Generate a NIST P-256, P-384 or P-512 key pair expressed as a raw big-endian fixed-length
 * integer.
 *
 * We must disambiguate the [AsBigEndian] trait in-use and this function uses
 * [AsBigEndian.EcPrivateKeyBin], which does not support [agreement.X25519].
 * For generating X25519 keys see [generateX25519KeyPair].
 */
public fun generatePCurveKeyPair(alg: Algorithm): Result<Pair<HpkePublicKey, HpkePrivateKey>, Error> {
    // We only initialize DH KEM instances that use this function as a key generator
    // for non-X25519 algorithms. Debug assert this just in case since `AsBigEndian<EcPrivateKeyBin>`
    // will panic for this algorithm.
    check(alg != X25519)
    val (publicKey, privateKey) = when (val tryResult = generateKeyPair(alg)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<HpkePublicKey, HpkePrivateKey>, Error>(tryResult.errValue()) }
    val rawPrivateKey: EcPrivateKeyBin = when (val tryResult = privateKey.asBeBytes().mapErr(unspecifiedErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<HpkePublicKey, HpkePrivateKey>, Error>(tryResult.errValue()) }
    return Result.Ok<Pair<HpkePublicKey, HpkePrivateKey>, Error>(Pair(publicKey, HpkePrivateKey.from(rawPrivateKey.asRef().toVec())))
}

/**
 * Generate a X25519 key pair expressed as a raw big-endian fixed-length
 * integer.
 *
 * We must disambiguate the [AsBigEndian] trait in-use and this function uses
 * [AsBigEndian.Curve25519SeedBin], which only supports [agreement.X25519].
 * For generating P-256, P-384 and P-512 keys see [generatePCurveKeyPair].
 */
public fun generateX25519KeyPair(): Result<Pair<HpkePublicKey, HpkePrivateKey>, Error> {
    val (publicKey, privateKey) = when (val tryResult = generateKeyPair(X25519)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<HpkePublicKey, HpkePrivateKey>, Error>(tryResult.errValue()) }
    val rawPrivateKey: Curve25519SeedBin = when (val tryResult = privateKey.asBeBytes().mapErr(unspecifiedErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<HpkePublicKey, HpkePrivateKey>, Error>(tryResult.errValue()) }
    return Result.Ok<Pair<HpkePublicKey, HpkePrivateKey>, Error>(Pair(publicKey, HpkePrivateKey.from(rawPrivateKey.asRef().toVec())))
}

public fun generateKeyPair(alg: Algorithm): Result<Pair<HpkePublicKey, PrivateKey>, Error> {
    val privateKey = when (val tryResult = PrivateKey.generate(alg).mapErr(unspecifiedErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<HpkePublicKey, PrivateKey>, Error>(tryResult.errValue()) }
    val publicKey = HpkePublicKey(when (val tryResult = privateKey.computePublicKey().mapErr(unspecifiedErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<HpkePublicKey, PrivateKey>, Error>(tryResult.errValue()) }.asRef().toVec())
    return Result.Ok<Pair<HpkePublicKey, PrivateKey>, Error>(Pair(publicKey, privateKey))
}

/**
 * KeySchedule holds the derived AEAD key, base nonce, and seq number
 * common to both a [Sealer] and [Opener].
 */
public open class KeySchedule(
    public var aead: Algorithm,
    public var key: AeadKey,
    public var baseNonce: UByteArray,
    public var seqNum: UInt,
) : NonceSequence {
    public val keySize: Int = 0

    /**
     * See [RFC 9180 §5.2 "Encryption and Decryption"][0].
     *
     * [0]: https://www.rfc-editor.org/rfc/rfc9180.html#section-5.2
     */
    public open fun computeNonce(): UByteArray {
        // def Context<ROLE>.ComputeNonce(seq):
        // seqBytes = I2OSP(seq, Nn)
        // return xor(self.baseNonce, seqBytes)
        // Each new N-byte nonce is conceptually two parts:
        // * N-4 bytes of the base nonce (0s in `nonce` to XOR in as-is).
        // * 4 bytes derived from the sequence number XOR the base nonce.
        val nonce = MutableList(NONCE_LEN) { 0 }
        val seqBytes = run { val rawBits = this.seqNum; ubyteArrayOf((rawBits shr 24).toUByte(), (rawBits shr 16).toUByte(), (rawBits shr 8).toUByte(), rawBits.toUByte()) }
        run { val dstTmp0 = nonce; val srcTmp0 = seqBytes; for (idxTmp0 in srcTmp0.indices) dstTmp0[(NONCE_LEN - seqBytes.size) + idxTmp0] = srcTmp0[idxTmp0] }
        for ((n, b) in (ArrayDeque(nonce).zip(this.baseNonce))) {
            n = n xor b
        }
        return nonce
    }

    /**
     * See [RFC 9180 §5.2 "Encryption and Decryption"][0].
     *
     * [0]: https://www.rfc-editor.org/rfc/rfc9180.html#section-5.2
     */
    public open fun incrementSeqNum(): Result<Unit, Unspecified> {
        // def Context<ROLE>.IncrementSeq():
        // if self.seq >= (1 << (8*Nn)) - 1:
        // raise MessageLimitReachedError
        // self.seq += 1
        // Determine the maximum sequence number using the AEAD nonce's length in bits.
        // Do this as an u128 to prevent overflowing.
        val maxSeqNum = (U128(0x0uL, 0x1uL) shl (NONCE_LEN * 8)) - U128(0x0uL, 0x1uL)
        // Promote the u32 sequence number to an u128 and compare against the maximum allowed
        // sequence number.
        if (U128.from(this.seqNum) >= maxSeqNum) {
            return Result.Err<Unit, Unspecified>(AwsLcRs.Error.Unspecified)
        }
        this.seqNum += 1u
        return Result.Ok<Unit, Unspecified>(Unit)
    }

    public open fun advance(): Result<Nonce, Unspecified> {
        val nonce = this.computeNonce()
        when (val tryResult = this.incrementSeqNum()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Nonce, Unspecified>(tryResult.errValue()) }
        return Nonce.tryAssumeUniqueForKey(nonce)
    }

    public companion object
}

/**
 * See [RFC 9180 §4 "Cryptographic Dependencies"][0].
 *
 * [0]: https://www.rfc-editor.org/rfc/rfc9180.html#section-4
 */
public fun labeledExtractForExpand(hkdf: HkdfPrkExtract, suiteId: LabeledSuiteId, salt: List<UByte>?, label: Label, ikm: List<UByte>): HkdfExpander {
    // def LabeledExtract(salt, label, ikm):
    // labeledIkm = concat("HPKE-v1", suiteId, label, ikm)
    // return Extract(salt, labeledIkm)
    val labeledIkm = listOf("HPKE-v1".encodeToByteArray(), suiteId.encoded(), label.asRef(), ikm).concat()
    return hkdf.extractFromSecret(salt, labeledIkm)
}

/**
 * See [RFC 9180 §4 "Cryptographic Dependencies"][0].
 *
 * [0]: https://www.rfc-editor.org/rfc/rfc9180.html#section-4
 */
public fun labeledExtractForPrk(hkdf: HkdfPrkExtract, suiteId: LabeledSuiteId, salt: List<UByte>?, label: Label, ikm: List<UByte>): List<UByte> {
    // def LabeledExtract(salt, label, ikm):
    // labeledIkm = concat("HPKE-v1", suiteId, label, ikm)
    // return Extract(salt, labeledIkm)
    val labeledIkm = listOf("HPKE-v1".encodeToByteArray(), suiteId.encoded(), label.asRef(), ikm).concat()
    return hkdf.extractPrkFromSecret(salt, labeledIkm)
}

/**
 * See [RFC 9180 §4 "Cryptographic Dependencies"][0].
 *
 * [0]: https://www.rfc-editor.org/rfc/rfc9180.html#section-4
 */
public fun labeledExpand(suiteId: LabeledSuiteId, expander: HkdfExpander, label: Label, kemContext: List<UByte>, l: Int = 0): UByteArray {
    // def LabeledExpand(prk, label, info, L):
    // labeledInfo = concat(I2OSP(L, 2), "HPKE-v1", suiteId,
    // label, info)
    // return Expand(prk, labeledInfo, L)
    val outputLen = UShort.toBeBytes(l.toUShort())
    val info = listOf(outputLen, "HPKE-v1".encodeToByteArray(), suiteId.encoded(), label.asRef(), kemContext)
    return expand(expander, info)
}

/**
 * Label describes the possible labels for use with [labeledExtractForExpand] and [labeledExpand].
 */
public sealed class Label : AsRef<List<UByte>> {
    public data object PskIdHash : Label()
    public data object InfoHash : Label()
    public data object Secret : Label()
    public data object Key : Label()
    public data object BaseNonce : Label()
    public data object EaePrk : Label()
    public data object SharedSecret : Label()

    private fun kmDiscriminant(): Int =
        when (this) {
        PskIdHash -> 0
        InfoHash -> 1
        Secret -> 2
        Key -> 3
        BaseNonce -> 4
        EaePrk -> 5
        SharedSecret -> 6
        }

    public fun toByte(): Byte = kmDiscriminant().toByte()

    public fun toUByte(): UByte = kmDiscriminant().toUByte()

    public fun toShort(): Short = kmDiscriminant().toShort()

    public fun toUShort(): UShort = kmDiscriminant().toUShort()

    public fun toInt(): Int = kmDiscriminant()

    public fun toUInt(): UInt = kmDiscriminant().toUInt()

    public fun toLong(): Long = kmDiscriminant().toLong()

    public fun toULong(): ULong = kmDiscriminant().toULong()

    public open fun asRef(): List<UByte> =
        when (this) {
            Label.PskIdHash -> "psk_id_hash".encodeToByteArray()
            Label.InfoHash -> "info_hash".encodeToByteArray()
            Label.Secret -> "secret".encodeToByteArray()
            Label.Key -> "key".encodeToByteArray()
            Label.BaseNonce -> "base_nonce".encodeToByteArray()
            Label.EaePrk -> "eae_prk".encodeToByteArray()
            Label.SharedSecret -> "shared_secret".encodeToByteArray()
        }
}

/**
 * LabeledSuiteId describes the possible suite ID values for use with [labeledExtractForExpand] and
 * [labeledExpand].
 */
public sealed class LabeledSuiteId {
    public data class Hpke(public var value: HpkeSuite) : LabeledSuiteId()
    public data class Kem(public var value: HpkeKem) : LabeledSuiteId()

    /**
     * The suite ID encoding depends on the context of use. In the general HPKE context,
     * we use a "HPKE" prefix and encode the entire ciphersuite. In the KEM context we use a
     * "KEM" prefix and only encode the KEM ID.
     *
     * See the bottom of [RFC 9180 §4](https://www.rfc-editor.org/rfc/rfc9180.html#section-4)
     * for more information.
     */
    public open fun encoded(): List<UByte> =
        when (this) {
            is Hpke -> {
                val (suite) = this as Hpke
                listOf("HPKE".encodeToByteArray(), UShort.from(suite.kem).toBeBytes(), UShort.from(suite.sym.kdfId).toBeBytes(), UShort.from(suite.sym.aeadId).toBeBytes()).concat()
            }
            is Kem -> {
                val (kem) = this as Kem
                listOf("KEM".encodeToByteArray(), UShort.from(kem).toBeBytes()).concat()
            }
        }
}

/**
 * A newtype wrapper for an unbound AEAD key.
 */
public open class AeadKey(
    public var value: UByteArray,
) : AutoCloseable {
    public var field0: UByteArray
        get() = value
        set(v) {
            value = v
        }

    public val keyLen: Int = 0

    override fun close() {
        this.drop()
    }

    public open fun drop() {
        this.value.zeroize()
    }

    public companion object
}

/**
 * A newtype wrapper for a DH KEM shared secret.
 */
public open class KemSharedSecret(
    public var value: UByteArray,
) : AutoCloseable {
    public var field0: UByteArray
        get() = value
        set(v) {
            value = v
        }

    public val kdfLen: Int = 0

    override fun close() {
        this.drop()
    }

    public open fun drop() {
        this.value.zeroize()
    }

    public companion object
}

public fun keyRejectedErr(e: KeyRejected): Error = Error.Other(OtherError(e))

// The `cipher.chacha.KEY_LEN` const is not exported, so we copy it here:
// https://github.com/aws/aws-lc-rs/blob/0186ef7bb1a4d7e140bae8074a9871f49afedf1b/aws-lc-rs/src/cipher/chacha.rs#L13
public val CHACHA_KEY_LEN: Int = 32

public var RING_HKDF_HMAC_SHA256: HkdfUsingHmac = HkdfUsingHmac(HMAC_SHA256)

public var RING_HKDF_HMAC_SHA384: HkdfUsingHmac = HkdfUsingHmac(HMAC_SHA384)

public var RING_HKDF_HMAC_SHA512: HkdfUsingHmac = HkdfUsingHmac(HMAC_SHA512)
