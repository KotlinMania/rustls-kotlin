// port-lint: source crypto/ring/tls13.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.crypto.ring.tls13

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.crypto.cipher.AeadKey
import io.github.kotlinmania.rustls.crypto.cipher.Iv
import io.github.kotlinmania.rustls.crypto.cipher.MessageDecrypter
import io.github.kotlinmania.rustls.crypto.cipher.MessageEncrypter
import io.github.kotlinmania.rustls.crypto.cipher.Nonce
import io.github.kotlinmania.rustls.crypto.cipher.Tls13AeadAlgorithm
import io.github.kotlinmania.rustls.crypto.cipher.UnsupportedOperationError
import io.github.kotlinmania.rustls.crypto.cipher.makeTls13Aad
import io.github.kotlinmania.rustls.crypto.hmac.Tag
import io.github.kotlinmania.rustls.crypto.ring.Aad
import io.github.kotlinmania.rustls.crypto.ring.Algorithm
import io.github.kotlinmania.rustls.crypto.ring.CHACHA20_POLY1305
import io.github.kotlinmania.rustls.crypto.ring.LessSafeKey
import io.github.kotlinmania.rustls.crypto.ring.UnboundKey
import io.github.kotlinmania.rustls.crypto.ring.hash.SHA256
import io.github.kotlinmania.rustls.crypto.ring.hash.SHA384
import io.github.kotlinmania.rustls.crypto.ring.hmac.HMAC_SHA256
import io.github.kotlinmania.rustls.crypto.ring.hmac.HMAC_SHA384
import io.github.kotlinmania.rustls.crypto.ring.hmac.Key
import io.github.kotlinmania.rustls.crypto.ring.quic.AES_128
import io.github.kotlinmania.rustls.crypto.ring.quic.AES_256
import io.github.kotlinmania.rustls.crypto.ring.quic.CHACHA20
import io.github.kotlinmania.rustls.crypto.ring.quic.KeyBuilder
import io.github.kotlinmania.rustls.crypto.ring.ringlike.Hkdf
import io.github.kotlinmania.rustls.crypto.ring.ringlike.hkdf.KeyType
import io.github.kotlinmania.rustls.crypto.ring.sign
import io.github.kotlinmania.rustls.crypto.ring.tls12.aes128Gcm
import io.github.kotlinmania.rustls.crypto.ring.tls12.aes256Gcm
import io.github.kotlinmania.rustls.crypto.tls13.HkdfExpander
import io.github.kotlinmania.rustls.crypto.tls13.OkmBlock
import io.github.kotlinmania.rustls.crypto.tls13.OutputLengthError
import io.github.kotlinmania.rustls.enums.CipherSuite
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundOpaqueMessage
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundPlainMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundOpaqueMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundPlainMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.PrefixedPayload
import io.github.kotlinmania.rustls.suites.CipherSuiteCommon
import io.github.kotlinmania.rustls.suites.ConnectionTrafficSecrets
import io.github.kotlinmania.rustls.suites.SupportedCipherSuite
import io.github.kotlinmania.rustls.tls13.Tls13CipherSuite

/**
 * The TLS1.3 ciphersuite TLS_CHACHA20_POLY1305_SHA256
 */
public var TLS13_CHACHA20_POLY1305_SHA256: SupportedCipherSuite = SupportedCipherSuite.Tls13(TLS13_CHACHA20_POLY1305_SHA256_INTERNAL)

public var TLS13_CHACHA20_POLY1305_SHA256_INTERNAL: Tls13CipherSuite = Tls13CipherSuite(common = CipherSuiteCommon(suite = CipherSuite.Tls13Chacha20Poly1305Sha256, hashProvider = SHA256, confidentialityLimit = ULong.MAX_VALUE), hkdfProvider = RingHkdf(Hkdf.HKDF_SHA256, HMAC_SHA256), aeadAlg = Chacha20Poly1305Aead(AeadAlgorithm(CHACHA20_POLY1305)), quic = KeyBuilder(packetAlg = CHACHA20_POLY1305, headerAlg = CHACHA20, confidentialityLimit = ULong.MAX_VALUE, integrityLimit = 1uL shl 36))

/**
 * The TLS1.3 ciphersuite TLS_AES_256_GCM_SHA384
 */
public var TLS13_AES_256_GCM_SHA384: SupportedCipherSuite = SupportedCipherSuite.Tls13(Tls13CipherSuite(common = CipherSuiteCommon(suite = CipherSuite.Tls13Aes256GcmSha384, hashProvider = SHA384, confidentialityLimit = 1uL shl 24), hkdfProvider = RingHkdf(Hkdf.HKDF_SHA384, HMAC_SHA384), aeadAlg = Aes256GcmAead(AeadAlgorithm(aes256Gcm)), quic = KeyBuilder(packetAlg = aes256Gcm, headerAlg = AES_256, confidentialityLimit = 1uL shl 23, integrityLimit = 1uL shl 52)))

/**
 * The TLS1.3 ciphersuite TLS_AES_128_GCM_SHA256
 */
public var TLS13_AES_128_GCM_SHA256: SupportedCipherSuite = SupportedCipherSuite.Tls13(TLS13_AES_128_GCM_SHA256_INTERNAL)

public var TLS13_AES_128_GCM_SHA256_INTERNAL: Tls13CipherSuite = Tls13CipherSuite(common = CipherSuiteCommon(suite = CipherSuite.Tls13Aes128GcmSha256, hashProvider = SHA256, confidentialityLimit = 1uL shl 24), hkdfProvider = RingHkdf(Hkdf.HKDF_SHA256, HMAC_SHA256), aeadAlg = Aes128GcmAead(AeadAlgorithm(aes128Gcm)), quic = KeyBuilder(packetAlg = aes128Gcm, headerAlg = AES_128, confidentialityLimit = 1uL shl 23, integrityLimit = 1uL shl 52))

public open class Chacha20Poly1305Aead(
    public var value: AeadAlgorithm,
) : Tls13AeadAlgorithm {
    public var field0: AeadAlgorithm
        get() = value
        set(v) {
            value = v
        }

    public override fun encrypter(key: AeadKey, iv: Iv): MessageEncrypter = this.value.encrypter(key, iv)

    public override fun decrypter(key: AeadKey, iv: Iv): MessageDecrypter = this.value.decrypter(key, iv)

    public override fun keyLen(): Int = this.value.keyLen()

    public override fun extractKeys(key: AeadKey, iv: Iv): Result<ConnectionTrafficSecrets, UnsupportedOperationError> = Result.Ok<ConnectionTrafficSecrets, UnsupportedOperationError>(ConnectionTrafficSecrets.Chacha20Poly1305(key = key, iv = iv))

    public override fun fips(): Boolean {
        return false
        // chacha20poly1305 not FIPS approved
    }

    public companion object
}

public open class Aes256GcmAead(
    public var value: AeadAlgorithm,
) : Tls13AeadAlgorithm {
    public var field0: AeadAlgorithm
        get() = value
        set(v) {
            value = v
        }

    public override fun encrypter(key: AeadKey, iv: Iv): MessageEncrypter = this.value.encrypter(key, iv)

    public override fun decrypter(key: AeadKey, iv: Iv): MessageDecrypter = this.value.decrypter(key, iv)

    public override fun keyLen(): Int = this.value.keyLen()

    public override fun extractKeys(key: AeadKey, iv: Iv): Result<ConnectionTrafficSecrets, UnsupportedOperationError> = Result.Ok<ConnectionTrafficSecrets, UnsupportedOperationError>(ConnectionTrafficSecrets.Aes256Gcm(key = key, iv = iv))

    public override fun fips(): Boolean = io.github.kotlinmania.rustls.crypto.ring.fips()

    public companion object
}

public open class Aes128GcmAead(
    public var value: AeadAlgorithm,
) : Tls13AeadAlgorithm {
    public var field0: AeadAlgorithm
        get() = value
        set(v) {
            value = v
        }

    public override fun encrypter(key: AeadKey, iv: Iv): MessageEncrypter = this.value.encrypter(key, iv)

    public override fun decrypter(key: AeadKey, iv: Iv): MessageDecrypter = this.value.decrypter(key, iv)

    public override fun keyLen(): Int = this.value.keyLen()

    public override fun extractKeys(key: AeadKey, iv: Iv): Result<ConnectionTrafficSecrets, UnsupportedOperationError> = Result.Ok<ConnectionTrafficSecrets, UnsupportedOperationError>(ConnectionTrafficSecrets.Aes128Gcm(key = key, iv = iv))

    public override fun fips(): Boolean = io.github.kotlinmania.rustls.crypto.ring.fips()

    public companion object
}

// common encrypter/decrypter/keyLen items for above Tls13AeadAlgorithm impls
public open class AeadAlgorithm(
    public var value: Algorithm,
) {
    public var field0: Algorithm
        get() = value
        set(v) {
            value = v
        }

    public open fun encrypter(key: AeadKey, iv: Iv): MessageEncrypter {
        // safety: the caller arranges that `key` is `keyLen()` in bytes, so this unwrap is safe.
        return Tls13MessageEncrypter(encKey = LessSafeKey.new(UnboundKey.new(this.value, key.asRef()).unwrap()), iv = iv)
    }

    public open fun decrypter(key: AeadKey, iv: Iv): MessageDecrypter {
        // safety: the caller arranges that `key` is `keyLen()` in bytes, so this unwrap is safe.
        return Tls13MessageDecrypter(decKey = LessSafeKey.new(UnboundKey.new(this.value, key.asRef()).unwrap()), iv = iv)
    }

    public open fun keyLen(): Int = this.value.keyLen()

    public companion object
}

public open class Tls13MessageEncrypter(
    public var encKey: LessSafeKey,
    public var iv: Iv,
) : MessageEncrypter {
    public override fun encrypt(msg: OutboundPlainMessage, seq: ULong): Result<OutboundOpaqueMessage, Error> {
        val totalLen = this.encryptedPayloadLen(msg.payload.len())
        val payload = PrefixedPayload.withCapacity(totalLen)
        val nonce = Nonce.assumeUniqueForKey(Nonce.new(this.iv, seq).value)
        val aad = Aad.from(makeTls13Aad(totalLen))
        payload.extendFromChunks(msg.payload)
        payload.extendFromSlice(msg.typ.toArray())
        when (val tryResult = this.encKey.sealInPlaceAppendTag(nonce, aad, payload).mapErr({ Error.EncryptError })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<OutboundOpaqueMessage, Error>(tryResult.errValue()) }
        return Result.Ok<OutboundOpaqueMessage, Error>(OutboundOpaqueMessage.new(ContentType.ApplicationData, ProtocolVersion.Tlsv12, payload))
    }

    public override fun encryptedPayloadLen(payloadLen: Int): Int = payloadLen + 1 + this.encKey.algorithm().tagLen()

    public companion object
}

public open class Tls13MessageDecrypter(
    public var decKey: LessSafeKey,
    public var iv: Iv,
) : MessageDecrypter {
    public override fun decrypt(msg: InboundOpaqueMessage, seq: ULong): Result<InboundPlainMessage, Error> {
        val payload = msg.payload
        if (payload.len() < this.decKey.algorithm().tagLen()) {
            return Result.Err<InboundPlainMessage, Error>(Error.DecryptError)
        }
        val nonce = Nonce.assumeUniqueForKey(Nonce.new(this.iv, seq).value)
        val aad = Aad.from(makeTls13Aad(payload.len()))
        val plainLen = when (val tryResult = this.decKey.openInPlace(nonce, aad, payload).mapErr({ Error.DecryptError })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<InboundPlainMessage, Error>(tryResult.errValue()) }.len()
        payload.truncate(plainLen)
        return msg.intoTls13UnpaddedMessage()
    }

    public companion object
}

public open class RingHkdf(
    public var field0: Algorithm,
    public var field1: Algorithm,
) : Hkdf {
    public override fun extractFromZeroIkm(salt: List<UByte>?): HkdfExpander {
        val zeroes = UByteArray((OkmBlock.MAX_LEN).toInt()) { 0u.toUByte() }
        val salt2 =
            when (salt) {
                null -> ((zeroes).sliceArray(0 until this.field0.len()))
                else -> {
                    val salt1 = salt
                    salt1
                }
            }
        return RingHkdfExpander(alg = this.field0, prk = Hkdf.Salt.new(this.field0, salt2).extract(((zeroes).sliceArray(0 until this.field0.len()))))
    }

    public override fun extractFromSecret(salt: List<UByte>?, secret: List<UByte>): HkdfExpander {
        val zeroes = UByteArray((OkmBlock.MAX_LEN).toInt()) { 0u.toUByte() }
        val salt2 =
            when (salt) {
                null -> ((zeroes).sliceArray(0 until this.field0.len()))
                else -> {
                    val salt1 = salt
                    salt1
                }
            }
        return RingHkdfExpander(alg = this.field0, prk = Hkdf.Salt.new(this.field0, salt2).extract(secret))
    }

    public override fun expanderForOkm(okm: OkmBlock): HkdfExpander = RingHkdfExpander(alg = this.field0, prk = Hkdf.Prk.newLessSafe(this.field0, okm.asRef()))

    public override fun hmacSign(key: OkmBlock, message: List<UByte>): Tag = Tag.new(sign(Key.new(this.field1, key.asRef()), message).asRef())

    public override fun fips(): Boolean = io.github.kotlinmania.rustls.crypto.ring.fips()

    public companion object
}

public open class RingHkdfExpander(
    public var alg: Algorithm,
    public var prk: Prk,
) : HkdfExpander {
    public override fun expandSlice(info: List<List<UByte>>, output: MutableList<UByte>): Result<Unit, OutputLengthError> = this.prk.expand(info, Len(output.size)).andThen({ okm -> okm.fill(output) }).mapErr({ OutputLengthError })

    public override fun expandBlock(info: List<List<UByte>>): OkmBlock {
        val buf = UByteArray((OkmBlock.MAX_LEN).toInt()) { 0u.toUByte() }
        val output = ((buf).sliceArray(0 until this.hashLen()))
        this.prk.expand(info, Len(output.size)).andThen({ okm -> okm.fill(output) }).unwrap()
        return OkmBlock.new(output)
    }

    public override fun hashLen(): Int = this.alg.len()

    public companion object
}

public open class Len(
    public var value: Int,
) : KeyType {
    public var field0: Int
        get() = value
        set(v) {
            value = v
        }

    public open fun len(): Int = this.value

    public companion object
}
