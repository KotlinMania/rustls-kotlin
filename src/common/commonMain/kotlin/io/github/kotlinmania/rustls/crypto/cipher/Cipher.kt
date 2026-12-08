// port-lint: source crypto/cipher.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.crypto.cipher

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.msgs.codec.putU16
import io.github.kotlinmania.rustls.msgs.codec.putU64
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundOpaqueMessage
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundPlainMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundOpaqueMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundPlainMessage
import io.github.kotlinmania.rustls.suites.ConnectionTrafficSecrets

/**
 * Factory trait for building `MessageEncrypter` and `MessageDecrypter` for a TLS1.3 cipher suite.
 */
public interface Tls13AeadAlgorithm {
    /**
     * Build a `MessageEncrypter` for the given key/iv.
     */
    public fun encrypter(key: AeadKey, iv: Iv): MessageEncrypter

    /**
     * Build a `MessageDecrypter` for the given key/iv.
     */
    public fun decrypter(key: AeadKey, iv: Iv): MessageDecrypter

    /**
     * The length of key in bytes required by `encrypter()` and `decrypter()`.
     */
    public fun keyLen(): Int

    /**
     * Convert the key material from `key`/`iv`, into a `ConnectionTrafficSecrets` item.
     *
     * May return [UnsupportedOperationError] if the AEAD algorithm is not a supported
     * variant of `ConnectionTrafficSecrets`.
     */
    public fun extractKeys(key: AeadKey, iv: Iv): Result<ConnectionTrafficSecrets, UnsupportedOperationError>

    /**
     * Return `true` if this is backed by a FIPS-approved implementation.
     */
    public fun fips(): Boolean = false
}

/**
 * Factory trait for building `MessageEncrypter` and `MessageDecrypter` for a TLS1.2 cipher suite.
 */
public interface Tls12AeadAlgorithm {
    /**
     * Build a `MessageEncrypter` for the given key/iv and extra key block (which can be used for
     * improving explicit nonce size security, if needed).
     *
     * The length of `key` is set by [KeyBlockShape.encKeyLen].
     *
     * The length of `iv` is set by [KeyBlockShape.fixedIvLen].
     *
     * The length of `extra` is set by [KeyBlockShape.explicitNonceLen].
     */
    public fun encrypter(key: AeadKey, iv: List<UByte>, extra: List<UByte>): MessageEncrypter

    /**
     * Build a `MessageDecrypter` for the given key/iv.
     *
     * The length of `key` is set by [KeyBlockShape.encKeyLen].
     *
     * The length of `iv` is set by [KeyBlockShape.fixedIvLen].
     */
    public fun decrypter(key: AeadKey, iv: List<UByte>): MessageDecrypter

    /**
     * Return a `KeyBlockShape` that defines how large the `keyBlock` is and how it
     * is split up prior to calling `encrypter()`, `decrypter()` and/or `extractKeys()`.
     */
    public fun keyBlockShape(): KeyBlockShape

    /**
     * Convert the key material from `key`/`iv`, into a `ConnectionTrafficSecrets` item.
     *
     * The length of `key` is set by [KeyBlockShape.encKeyLen].
     *
     * The length of `iv` is set by [KeyBlockShape.fixedIvLen].
     *
     * The length of `extra` is set by [KeyBlockShape.explicitNonceLen].
     *
     * May return [UnsupportedOperationError] if the AEAD algorithm is not a supported
     * variant of `ConnectionTrafficSecrets`.
     */
    public fun extractKeys(key: AeadKey, iv: List<UByte>, explicit: List<UByte>): Result<ConnectionTrafficSecrets, UnsupportedOperationError>

    /**
     * Return `true` if this is backed by a FIPS-approved implementation.
     */
    public fun fips(): Boolean = false
}

/**
 * An error indicating that the AEAD algorithm does not support the requested operation.
 */
public open class UnsupportedOperationError : io.github.kotlinmania.rustlang.core.error.Error {
    public open fun clone(): UnsupportedOperationError = UnsupportedOperationError()

    public open fun fmt(f: StringBuilder) {
        f.append("operation not supported")
    }

    public companion object
}

public fun fromError(value: UnsupportedOperationError): Error = Error.General(value.toString())

/**
 * How a TLS1.2 `keyBlock` is partitioned.
 *
 * Note: ciphersuites with non-zero `macKeyLength` are  not currently supported.
 */
public open class KeyBlockShape(
    /**
     * How long keys are.
     *
     * `encKeyLength` terminology is from the standard ([RFC5246 A.6]).
     *
     * [RFC5246 A.6]: <https://www.rfc-editor.org/rfc/rfc5246#appendix-A.6>
     */
    public var encKeyLen: Int,
    /**
     * How long the fixed part of the `IV` is.
     *
     * `fixedIvLength` terminology is from the standard ([RFC5246 A.6]).
     *
     * This isn't usually an IV, but we continue the
     * terminology misuse to match the standard.
     *
     * [RFC5246 A.6]: <https://www.rfc-editor.org/rfc/rfc5246#appendix-A.6>
     */
    public var fixedIvLen: Int,
    /**
     * This is a non-standard extension which extends the
     * key block to provide an initial explicit nonce offset,
     * in a deterministic and safe way.  GCM needs this,
     * chacha20poly1305 works this way by design.
     */
    public var explicitNonceLen: Int,
) {
    public companion object
}

/**
 * Objects with this trait can decrypt TLS messages.
 */
public interface MessageDecrypter {
    /**
     * Decrypt the given TLS message `msg`, using the sequence number
     * `seq` which can be used to derive a unique [Nonce].
     */
    public fun decrypt(msg: InboundOpaqueMessage, seq: ULong): Result<InboundPlainMessage, Error>
}

/**
 * Objects with this trait can encrypt TLS messages.
 */
public interface MessageEncrypter {
    /**
     * Encrypt the given TLS message `msg`, using the sequence number
     * `seq` which can be used to derive a unique [Nonce].
     */
    public fun encrypt(msg: OutboundPlainMessage, seq: ULong): Result<OutboundOpaqueMessage, Error>

    /**
     * Return the length of the ciphertext that results from encrypting plaintext of
     * length `payloadLen`
     */
    public fun encryptedPayloadLen(payloadLen: Int): Int
}

public fun MessageEncrypter.Companion.invalid(): MessageEncrypter = InvalidMessageEncrypter()

public fun MessageDecrypter.Companion.invalid(): MessageDecrypter = InvalidMessageDecrypter()

/**
 * A write or read IV.
 */
public open class Iv(
    public var value: UByteArray,
) : AsRef<List<UByte>> {
    public var field0: UByteArray
        get() = value
        set(v) {
            value = v
        }

    public open fun asRef(): List<UByte> = this.value.asRef()

    public companion object {
        /**
         * Create a new `Iv` from a byte array, of precisely `NONCE_LEN` bytes.
         */
        public fun new(value: UByteArray): Iv = Iv(value)

        /**
         * Create a new `Iv` from a byte slice, of precisely `NONCE_LEN` bytes.
         */
        public fun copy(value: List<UByte>): Iv {
            check(value.size == NONCE_LEN)
            val iv = Iv.new(Default.default())
            run { val dstTmp0 = iv.value; val srcTmp0 = value; for (idxTmp0 in srcTmp0.indices) dstTmp0[idxTmp0] = srcTmp0[idxTmp0] }
            return iv
        }

        public fun from(bytes: UByteArray): Iv = Iv(bytes)
    }
}

/**
 * A nonce.  This is unique for all messages on a connection.
 */
public open class Nonce(
    public var value: UByteArray,
) {
    public var field0: UByteArray
        get() = value
        set(v) {
            value = v
        }

    public companion object {
        /**
         * Combine an `Iv` and sequence number to produce a unique nonce.
         *
         * This is `iv ^ seq` where `seq` is encoded as a 96-bit big-endian integer.
         */
        public fun new(iv: Iv, seq: ULong): Nonce {
            val seqBytes = UByteArray(NONCE_LEN) { 0u.toUByte() }
            run { val subSlice1 = seqBytes.sliceArray(4 until seqBytes.size); val subCall0 = putU64(seq, subSlice1); subSlice1.copyInto(seqBytes, destinationOffset = 4); subCall0 }
            return Nonce.newFromSeq(iv, seqBytes)
        }

        /**
         * Creates a unique nonce based on the `iv`, the packet number `pn` and multipath `pathId`.
         *
         * The nonce is computed as the XOR between the `iv` and the 96-bit big-ending integer formed
         * by concatenating `pathId` and `pn`.
         */
        public fun forPath(pathId: UInt, iv: Iv, pn: ULong): Nonce {
            val seqBytes = UByteArray(NONCE_LEN) { 0u.toUByte() }
            (run { val rawBits = pathId; ubyteArrayOf((rawBits shr 24).toUByte(), (rawBits shr 16).toUByte(), (rawBits shr 8).toUByte(), rawBits.toUByte()) }).copyInto(seqBytes, destinationOffset = 0)
            run { val subSlice1 = seqBytes.sliceArray(4 until seqBytes.size); val subCall0 = putU64(pn, subSlice1); subSlice1.copyInto(seqBytes, destinationOffset = 4); subCall0 }
            return Nonce.newFromSeq(iv, seqBytes)
        }

        /**
         * Creates a unique nonce based on the `iv` and sequence number `seq`.
         */
        public fun newFromSeq(iv: Iv, seq: UByteArray): Nonce {
            (seq.zip(iv.value)).forEach({ (s, iv1) ->
                s = s xor iv1
            })
            return Nonce(seq)
        }
    }
}

/**
 * Size of TLS nonces (incorrectly termed "IV" in standard) for all supported ciphersuites
 * (AES-GCM, Chacha20Poly1305)
 */
public val NONCE_LEN: Int = 12

/**
 * Returns a TLS1.3 `additionalData` encoding.
 *
 * See RFC8446 s5.2 for the `additionalData` definition.
 */
public fun makeTls13Aad(payloadLen: Int): UByteArray {
    val version = ProtocolVersion.Tlsv12.toArray()
    return ubyteArrayOf(ContentType.ApplicationData.into(), version[0], version[1], (payloadLen shr 8).toUByte(), (payloadLen and 0xff).toUByte())
}

/**
 * Returns a TLS1.2 `additionalData` encoding.
 *
 * See RFC5246 s6.2.3.3 for the `additionalData` definition.
 */
public fun makeTls12Aad(seq: ULong, typ: ContentType, vers: ProtocolVersion, len: Int): UByteArray {
    val out = MutableList(TLS12_AAD_SIZE) { 0 }
    putU64(seq, out.subList(0, out.size))
    out[8] = typ.into()
    putU16(vers.into(), out.subList(9, out.size))
    putU16(len.toUShort(), out.subList(11, out.size))
    return out
}

public val TLS12_AAD_SIZE: Int = 8 + 1 + 2 + 2

/**
 * A key for an AEAD algorithm.
 *
 * This is a value type for a byte string up to `AeadKey.MAX_LEN` bytes in length.
 */
public open class AeadKey(
    public var buf: UByteArray,
    public var used: Int,
) : AsRef<List<UByte>>, AutoCloseable {
    override fun close() {
        this.drop()
    }

    public open fun withLength(len: Int): AeadKey {
        check(len <= this.used)
        return AeadKey(buf = this.buf, used = len)
    }

    public open fun drop() {
        this.buf.zeroize()
    }

    public open fun asRef(): List<UByte> = ((this.buf).sliceArray(0 until this.used))

    public companion object {
        public fun new(buf: List<UByte>): AeadKey {
            check(buf.size <= AeadKey.MAX_LEN)
            val key = AeadKey.from(UByteArray((AeadKey.MAX_LEN).toInt()) { 0u.toUByte() })
            run { val dstTmp1 = key.buf; val srcTmp1 = buf; for (idxTmp1 in srcTmp1.indices) dstTmp1[idxTmp1] = srcTmp1[idxTmp1] }
            key.used = buf.size
            return key
        }

        /**
         * Largest possible AEAD key in the ciphersuites we support.
         */
        public val MAX_LEN: Int = 32

        public fun from(bytes: UByteArray): AeadKey = AeadKey(buf = bytes, used = AeadKey.MAX_LEN)
    }
}

/**
 * A `MessageEncrypter` which doesn't work.
 */
public open class InvalidMessageEncrypter : MessageEncrypter {
    public override fun encrypt(m: OutboundPlainMessage, seq: ULong): Result<OutboundOpaqueMessage, Error> = Result.Err<OutboundOpaqueMessage, Error>(Error.EncryptError)

    public override fun encryptedPayloadLen(payloadLen: Int): Int = payloadLen

    public companion object
}

/**
 * A `MessageDecrypter` which doesn't work.
 */
public open class InvalidMessageDecrypter : MessageDecrypter {
    public override fun decrypt(m: InboundOpaqueMessage, seq: ULong): Result<InboundPlainMessage, Error> = Result.Err<InboundPlainMessage, Error>(Error.DecryptError)

    public companion object
}
