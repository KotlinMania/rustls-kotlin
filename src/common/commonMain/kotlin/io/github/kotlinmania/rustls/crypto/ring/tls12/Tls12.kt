// port-lint: source crypto/ring/tls12.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.crypto.ring.tls12

import io.github.kotlinmania.rustlang.core.mem.get
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.crypto.cipher.AeadKey
import io.github.kotlinmania.rustls.crypto.cipher.Iv
import io.github.kotlinmania.rustls.crypto.cipher.KeyBlockShape
import io.github.kotlinmania.rustls.crypto.cipher.MessageDecrypter
import io.github.kotlinmania.rustls.crypto.cipher.MessageEncrypter
import io.github.kotlinmania.rustls.crypto.cipher.NONCE_LEN
import io.github.kotlinmania.rustls.crypto.cipher.Nonce
import io.github.kotlinmania.rustls.crypto.cipher.Tls12AeadAlgorithm
import io.github.kotlinmania.rustls.crypto.cipher.UnsupportedOperationError
import io.github.kotlinmania.rustls.crypto.cipher.makeTls12Aad
import io.github.kotlinmania.rustls.crypto.ring.Aad
import io.github.kotlinmania.rustls.crypto.ring.Algorithm
import io.github.kotlinmania.rustls.crypto.ring.CHACHA20_POLY1305
import io.github.kotlinmania.rustls.crypto.ring.LessSafeKey
import io.github.kotlinmania.rustls.crypto.ring.UnboundKey
import io.github.kotlinmania.rustls.crypto.ring.hash.SHA256
import io.github.kotlinmania.rustls.crypto.ring.hash.SHA384
import io.github.kotlinmania.rustls.crypto.ring.hmac.HMAC_SHA256
import io.github.kotlinmania.rustls.crypto.ring.hmac.HMAC_SHA384
import io.github.kotlinmania.rustls.crypto.tls12.PrfUsingHmac
import io.github.kotlinmania.rustls.enums.CipherSuite
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.msgs.fragmenter.MAX_FRAGMENT_LEN
import io.github.kotlinmania.rustls.msgs.handshake.KeyExchangeAlgorithm
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundOpaqueMessage
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundPlainMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundOpaqueMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundPlainMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.PrefixedPayload
import io.github.kotlinmania.rustls.suites.CipherSuiteCommon
import io.github.kotlinmania.rustls.suites.ConnectionTrafficSecrets
import io.github.kotlinmania.rustls.suites.SupportedCipherSuite
import io.github.kotlinmania.rustls.tls12.Tls12CipherSuite

/**
 * The TLS1.2 ciphersuite TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256.
 */
public var TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: SupportedCipherSuite = SupportedCipherSuite.Tls12(Tls12CipherSuite(common = CipherSuiteCommon(suite = CipherSuite.TlsEcdheEcdsaWithChacha20Poly1305Sha256, hashProvider = SHA256, confidentialityLimit = ULong.MAX_VALUE), kx = KeyExchangeAlgorithm.Ecdhe, sign = TLS12_ECDSA_SCHEMES, aeadAlg = ChaCha20Poly1305(), prfProvider = PrfUsingHmac(HMAC_SHA256)))

/**
 * The TLS1.2 ciphersuite TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
 */
public var TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256: SupportedCipherSuite = SupportedCipherSuite.Tls12(Tls12CipherSuite(common = CipherSuiteCommon(suite = CipherSuite.TlsEcdheRsaWithChacha20Poly1305Sha256, hashProvider = SHA256, confidentialityLimit = ULong.MAX_VALUE), kx = KeyExchangeAlgorithm.Ecdhe, sign = TLS12_RSA_SCHEMES, aeadAlg = ChaCha20Poly1305(), prfProvider = PrfUsingHmac(HMAC_SHA256)))

/**
 * The TLS1.2 ciphersuite TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
 */
public var TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: SupportedCipherSuite = SupportedCipherSuite.Tls12(Tls12CipherSuite(common = CipherSuiteCommon(suite = CipherSuite.TlsEcdheRsaWithAes128GcmSha256, hashProvider = SHA256, confidentialityLimit = 1uL shl 24), kx = KeyExchangeAlgorithm.Ecdhe, sign = TLS12_RSA_SCHEMES, aeadAlg = AES128_GCM, prfProvider = PrfUsingHmac(HMAC_SHA256)))

/**
 * The TLS1.2 ciphersuite TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
 */
public var TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: SupportedCipherSuite = SupportedCipherSuite.Tls12(Tls12CipherSuite(common = CipherSuiteCommon(suite = CipherSuite.TlsEcdheRsaWithAes256GcmSha384, hashProvider = SHA384, confidentialityLimit = 1uL shl 24), kx = KeyExchangeAlgorithm.Ecdhe, sign = TLS12_RSA_SCHEMES, aeadAlg = AES256_GCM, prfProvider = PrfUsingHmac(HMAC_SHA384)))

/**
 * The TLS1.2 ciphersuite TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
 */
public var TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: SupportedCipherSuite = SupportedCipherSuite.Tls12(Tls12CipherSuite(common = CipherSuiteCommon(suite = CipherSuite.TlsEcdheEcdsaWithAes128GcmSha256, hashProvider = SHA256, confidentialityLimit = 1uL shl 24), kx = KeyExchangeAlgorithm.Ecdhe, sign = TLS12_ECDSA_SCHEMES, aeadAlg = AES128_GCM, prfProvider = PrfUsingHmac(HMAC_SHA256)))

/**
 * The TLS1.2 ciphersuite TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
 */
public var TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: SupportedCipherSuite = SupportedCipherSuite.Tls12(Tls12CipherSuite(common = CipherSuiteCommon(suite = CipherSuite.TlsEcdheEcdsaWithAes256GcmSha384, hashProvider = SHA384, confidentialityLimit = 1uL shl 24), kx = KeyExchangeAlgorithm.Ecdhe, sign = TLS12_ECDSA_SCHEMES, aeadAlg = AES256_GCM, prfProvider = PrfUsingHmac(HMAC_SHA384)))

public var TLS12_ECDSA_SCHEMES: List<SignatureScheme> = listOf(SignatureScheme.Ed25519, SignatureScheme.EcdsaNistp521Sha512, SignatureScheme.EcdsaNistp384Sha384, SignatureScheme.EcdsaNistp256Sha256)

public var TLS12_RSA_SCHEMES: List<SignatureScheme> = listOf(SignatureScheme.RsaPssSha512, SignatureScheme.RsaPssSha384, SignatureScheme.RsaPssSha256, SignatureScheme.RsaPkcs1Sha512, SignatureScheme.RsaPkcs1Sha384, SignatureScheme.RsaPkcs1Sha256)

public var AES128_GCM: GcmAlgorithm = GcmAlgorithm(aes128Gcm)

public var AES256_GCM: GcmAlgorithm = GcmAlgorithm(aes256Gcm)

public open class GcmAlgorithm(
    public var value: Algorithm,
) : Tls12AeadAlgorithm {
    public var field0: Algorithm
        get() = value
        set(v) {
            value = v
        }

    public override fun decrypter(decKey: AeadKey, decIv: List<UByte>): MessageDecrypter {
        val decKey1 = LessSafeKey.new(UnboundKey.new(this.value, decKey.asRef()).unwrap())
        val ret = GcmMessageDecrypter(decKey = decKey1, decSalt = UByteArray(4) { 0u.toUByte() })
        check(decIv.size == 4)
        run { val dstTmp0 = ret.decSalt; val srcTmp0 = decIv; for (idxTmp0 in srcTmp0.indices) dstTmp0[idxTmp0] = srcTmp0[idxTmp0] }
        return ret
    }

    public override fun encrypter(encKey: AeadKey, writeIv: List<UByte>, explicit: List<UByte>): MessageEncrypter {
        val encKey1 = LessSafeKey.new(UnboundKey.new(this.value, encKey.asRef()).unwrap())
        val iv = gcmIv(writeIv, explicit)
        return GcmMessageEncrypter(encKey = encKey1, iv = iv)
    }

    public override fun keyBlockShape(): KeyBlockShape = KeyBlockShape(encKeyLen = this.value.keyLen(), fixedIvLen = 4, explicitNonceLen = 8)

    public override fun extractKeys(key: AeadKey, writeIv: List<UByte>, explicit: List<UByte>): Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        val iv = gcmIv(writeIv, explicit)
        return Result.Ok<ConnectionTrafficSecrets, UnsupportedOperationError>(when (this.value.keyLen()) {
            16 -> ConnectionTrafficSecrets.Aes128Gcm(key = key, iv = iv)
            32 -> ConnectionTrafficSecrets.Aes256Gcm(key = key, iv = iv)
            else -> error("unreachable")
        })
    }

    public override fun fips(): Boolean = io.github.kotlinmania.rustls.crypto.ring.fips()

    public companion object
}

public open class ChaCha20Poly1305 : Tls12AeadAlgorithm {
    public override fun decrypter(decKey: AeadKey, iv: List<UByte>): MessageDecrypter {
        val decKey1 = LessSafeKey.new(UnboundKey.new(CHACHA20_POLY1305, decKey.asRef()).unwrap())
        return ChaCha20Poly1305MessageDecrypter(decKey = decKey1, decOffset = Iv.copy(iv))
    }

    public override fun encrypter(encKey: AeadKey, encIv: List<UByte>, arg2: List<UByte>): MessageEncrypter {
        val encKey1 = LessSafeKey.new(UnboundKey.new(CHACHA20_POLY1305, encKey.asRef()).unwrap())
        return ChaCha20Poly1305MessageEncrypter(encKey = encKey1, encOffset = Iv.copy(encIv))
    }

    public override fun keyBlockShape(): KeyBlockShape = KeyBlockShape(encKeyLen = 32, fixedIvLen = 12, explicitNonceLen = 0)

    public override fun extractKeys(key: AeadKey, iv: List<UByte>, explicit: List<UByte>): Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        // This should always be true because KeyBlockShape and the Iv nonce len are in agreement.
        check(NONCE_LEN == iv.size)
        return Result.Ok<ConnectionTrafficSecrets, UnsupportedOperationError>(ConnectionTrafficSecrets.Chacha20Poly1305(key = key, iv = Iv.new(iv.tryInto().unwrap())))
    }

    public override fun fips(): Boolean {
        return false
        // not fips approved
    }

    public companion object
}

/**
 * A `MessageEncrypter` for AES-GCM AEAD ciphersuites. TLS 1.2 only.
 */
public open class GcmMessageEncrypter(
    public var encKey: LessSafeKey,
    public var iv: Iv,
) : MessageEncrypter {
    public override fun encrypt(msg: OutboundPlainMessage, seq: ULong): Result<OutboundOpaqueMessage, Error> {
        val totalLen = this.encryptedPayloadLen(msg.payload.len())
        val payload = PrefixedPayload.withCapacity(totalLen)
        val nonce = Nonce.assumeUniqueForKey(Nonce.new(this.iv, seq).value)
        val aad = Aad.from(makeTls12Aad(seq, msg.typ, msg.version, msg.payload.len()))
        payload.extendFromSlice(nonce.asRef()[4 until nonce.asRef().size])
        payload.extendFromChunks(msg.payload)
        when (val tryResult = this.encKey.sealInPlaceSeparateTag(nonce, aad, payload.asMut()[GCM_EXPLICIT_NONCE_LEN until payload.asMut().size]).map({ tag -> payload.extendFromSlice(tag.asRef()) }).mapErr({ Error.EncryptError })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<OutboundOpaqueMessage, Error>(tryResult.errValue()) }
        return Result.Ok<OutboundOpaqueMessage, Error>(OutboundOpaqueMessage.new(msg.typ, msg.version, payload))
    }

    public override fun encryptedPayloadLen(payloadLen: Int): Int = payloadLen + GCM_EXPLICIT_NONCE_LEN + this.encKey.algorithm().tagLen()

    public companion object
}

/**
 * A `MessageDecrypter` for AES-GCM AEAD ciphersuites.  TLS1.2 only.
 */
public open class GcmMessageDecrypter(
    public var decKey: LessSafeKey,
    public var decSalt: UByteArray,
) : MessageDecrypter {
    public override fun decrypt(msg: InboundOpaqueMessage, seq: ULong): Result<InboundPlainMessage, Error> {
        val payload = msg.payload
        if (payload.len() < GCM_OVERHEAD) {
            return Result.Err<InboundPlainMessage, Error>(Error.DecryptError)
        }
        val nonce1 = run {
            val nonce = UByteArray(12) { 0u.toUByte() }
            this.decSalt.copyInto(nonce, destinationOffset = 0)
            run { val dstTmp1 = nonce; val srcTmp1 = payload[0 until 8]; for (idxTmp1 in srcTmp1.indices) dstTmp1[(4) + idxTmp1] = srcTmp1[idxTmp1] }
            Nonce.assumeUniqueForKey(nonce)
        }
        val aad = Aad.from(makeTls12Aad(seq, msg.typ, msg.version, payload.len() - GCM_OVERHEAD))
        val payload1 = msg.payload
        val plainLen = when (val tryResult = this.decKey.openWithin(nonce1, aad, payload1, GCM_EXPLICIT_NONCE_LEN until Int.MAX_VALUE).mapErr({ Error.DecryptError })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<InboundPlainMessage, Error>(tryResult.errValue()) }.len()
        if (plainLen > MAX_FRAGMENT_LEN) {
            return Result.Err<InboundPlainMessage, Error>(Error.PeerSentOversizedRecord)
        }
        payload1.truncate(plainLen)
        return Result.Ok<InboundPlainMessage, Error>(msg.intoPlainMessage())
    }

    public companion object
}

public val GCM_EXPLICIT_NONCE_LEN: Int = 8

public val GCM_OVERHEAD: Int = GCM_EXPLICIT_NONCE_LEN + 16

/**
 * The RFC7905/RFC7539 ChaCha20Poly1305 construction.
 * This implementation does the AAD construction required in TLS1.2.
 * TLS1.3 uses `TLS13MessageEncrypter`.
 */
public open class ChaCha20Poly1305MessageEncrypter(
    public var encKey: LessSafeKey,
    public var encOffset: Iv,
) : MessageEncrypter {
    public override fun encrypt(msg: OutboundPlainMessage, seq: ULong): Result<OutboundOpaqueMessage, Error> {
        val totalLen = this.encryptedPayloadLen(msg.payload.len())
        val payload = PrefixedPayload.withCapacity(totalLen)
        val nonce = Nonce.assumeUniqueForKey(Nonce.new(this.encOffset, seq).value)
        val aad = Aad.from(makeTls12Aad(seq, msg.typ, msg.version, msg.payload.len()))
        payload.extendFromChunks(msg.payload)
        when (val tryResult = this.encKey.sealInPlaceAppendTag(nonce, aad, payload).mapErr({ Error.EncryptError })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<OutboundOpaqueMessage, Error>(tryResult.errValue()) }
        return Result.Ok<OutboundOpaqueMessage, Error>(OutboundOpaqueMessage.new(msg.typ, msg.version, payload))
    }

    public override fun encryptedPayloadLen(payloadLen: Int): Int = payloadLen + this.encKey.algorithm().tagLen()

    public companion object
}

/**
 * The RFC7905/RFC7539 ChaCha20Poly1305 construction.
 * This implementation does the AAD construction required in TLS1.2.
 * TLS1.3 uses `TLS13MessageDecrypter`.
 */
public open class ChaCha20Poly1305MessageDecrypter(
    public var decKey: LessSafeKey,
    public var decOffset: Iv,
) : MessageDecrypter {
    public override fun decrypt(msg: InboundOpaqueMessage, seq: ULong): Result<InboundPlainMessage, Error> {
        val payload = msg.payload
        if (payload.len() < CHACHAPOLY1305_OVERHEAD) {
            return Result.Err<InboundPlainMessage, Error>(Error.DecryptError)
        }
        val nonce = Nonce.assumeUniqueForKey(Nonce.new(this.decOffset, seq).value)
        val aad = Aad.from(makeTls12Aad(seq, msg.typ, msg.version, payload.len() - CHACHAPOLY1305_OVERHEAD))
        val payload1 = msg.payload
        val plainLen = when (val tryResult = this.decKey.openInPlace(nonce, aad, payload1).mapErr({ Error.DecryptError })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<InboundPlainMessage, Error>(tryResult.errValue()) }.len()
        if (plainLen > MAX_FRAGMENT_LEN) {
            return Result.Err<InboundPlainMessage, Error>(Error.PeerSentOversizedRecord)
        }
        payload1.truncate(plainLen)
        return Result.Ok<InboundPlainMessage, Error>(msg.intoPlainMessage())
    }

    public companion object
}

public val CHACHAPOLY1305_OVERHEAD: Int = 16

public fun gcmIv(writeIv: List<UByte>, explicit: List<UByte>): Iv {
    check(writeIv.size == 4)
    check(explicit.size == 8)
    // The GCM nonce is constructed from a 32-bit `salt` derived
    // from the master-secret, and a 64-bit explicit part,
    // with no specified construction.  Thanks for that.
    //
    // We use the same construction as TLS1.3/ChaCha20Poly1305:
    // a starting point extracted from the key block, xored with
    // the sequence number.
    val iv = MutableList(io.github.kotlinmania.rustls.crypto.cipher.NONCE_LEN) { 0 }
    run { val dstTmp2 = iv; val srcTmp2 = writeIv; for (idxTmp2 in srcTmp2.indices) dstTmp2[idxTmp2] = srcTmp2[idxTmp2] }
    run { val dstTmp3 = iv; val srcTmp3 = explicit; for (idxTmp3 in srcTmp3.indices) dstTmp3[(4) + idxTmp3] = srcTmp3[idxTmp3] }
    return Iv.new(iv)
}
