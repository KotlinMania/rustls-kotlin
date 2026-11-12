// port-lint: source crypto/cipher.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.crypto.cipher

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.enums.fromUByte
import io.github.kotlinmania.rustls.enums.fromUShort
import io.github.kotlinmania.rustls.msgs.codec.putU16
import io.github.kotlinmania.rustls.msgs.codec.putU64
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundOpaqueMessage
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundPlainMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundOpaqueMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundPlainMessage
import io.github.kotlinmania.rustls.suites.ConnectionTrafficSecrets
import io.github.kotlinmania.zeroize.zeroize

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
    public fun extractKeys(key: AeadKey, iv: Iv): Result<ConnectionTrafficSecrets>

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
    public fun extractKeys(key: AeadKey, iv: List<UByte>, explicit: List<UByte>): Result<ConnectionTrafficSecrets>

    /**
     * Return `true` if this is backed by a FIPS-approved implementation.
     */
    public fun fips(): Boolean = false
}

/**
 * An error indicating that the AEAD algorithm does not support the requested operation.
 */
public class UnsupportedOperationError : Exception("operation not supported") {
    public override fun equals(other: Any?): Boolean = other is UnsupportedOperationError
    public override fun hashCode(): Int = 0
    public override fun toString(): String = "operation not supported"
}

public fun fromError(value: UnsupportedOperationError): Error = Error.General(value.toString())

/**
 * How a TLS1.2 `keyBlock` is partitioned.
 *
 * Note: ciphersuites with non-zero `macKeyLength` are  not currently supported.
 */
public class KeyBlockShape(
    encKeyLen: Int,
    fixedIvLen: Int,
    explicitNonceLen: Int,
) {
/**
     * How long keys are.
     *
     * `encKeyLength` terminology is from the standard ([RFC5246 A.6]).
     *
     * [RFC5246 A.6]: <https://www.rfc-editor.org/rfc/rfc5246#appendix-A.6>
     */
    public var encKeyLen: Int = encKeyLen
        set(value) {
            require(value >= 0)
            field = value
        }

/**
     * How long the fixed part of the 'IV' is.
     *
     * `fixedIvLength` terminology is from the standard ([RFC5246 A.6]).
     *
     * This isn't usually an IV, but we continue the
     * terminology misuse to match the standard.
     *
     * [RFC5246 A.6]: <https://www.rfc-editor.org/rfc/rfc5246#appendix-A.6>
     */
    public var fixedIvLen: Int = fixedIvLen
        set(value) {
            require(value >= 0)
            field = value
        }

/**
     * This is a non-standard extension which extends the
     * key block to provide an initial explicit nonce offset,
     * in a deterministic and safe way.  GCM needs this,
     * chacha20poly1305 works this way by design.
     */
    public var explicitNonceLen: Int = explicitNonceLen
        set(value) {
            require(value >= 0)
            field = value
        }
    init {
        require(encKeyLen >= 0 && fixedIvLen >= 0 && explicitNonceLen >= 0)
    }
}

/**
 * Objects with this trait can decrypt TLS messages.
 */
public interface MessageDecrypter : AutoCloseable {
    /** Release owned key material. Closing must be idempotent and later operations must be rejected. */
    public override fun close()

    /**
     * Decrypt the given TLS message `msg`, using the sequence number
     * `seq` which can be used to derive a unique [Nonce].
     */
    public fun decrypt(msg: InboundOpaqueMessage, seq: ULong): Result<InboundPlainMessage>
}

/**
 * Objects with this trait can encrypt TLS messages.
 */
public interface MessageEncrypter : AutoCloseable {
    /** Release owned key material. Closing must be idempotent and later operations must be rejected. */
    public override fun close()

    /**
     * Encrypt the given TLS message `msg`, using the sequence number
     * `seq` which can be used to derive a unique [Nonce].
     */
    public fun encrypt(msg: OutboundPlainMessage, seq: ULong): Result<OutboundOpaqueMessage>

    /**
     * Return the length of the ciphertext that results from encrypting plaintext of
     * length `payloadLen`
     */
    public fun encryptedPayloadLen(payloadLen: Int): Int
}

internal fun invalidMessageEncrypter(): MessageEncrypter = InvalidMessageEncrypter()
internal fun invalidMessageDecrypter(): MessageDecrypter = InvalidMessageDecrypter()

/**
 * A write or read IV.
 */
public class Iv private constructor(
    private val bytes: ByteArray,
) {
    public fun asRef(): List<UByte> = bytes.asUByteArray().asList()
    public companion object {
        /** Create a new Iv from a byte array, of precisely NONCE_LEN bytes. */
        public fun new(value: UByteArray): Iv {
            require(value.size == NONCE_LEN)
            return Iv(value.toByteArray())
        }

        /** Create a new Iv from a byte slice, of precisely NONCE_LEN bytes. */
        public fun copy(value: List<UByte>): Iv {
            require(value.size == NONCE_LEN)
            return Iv(value.map { it.toByte() }.toByteArray())
        }
        public fun from(bytes: UByteArray): Iv = new(bytes)
        public fun default(): Iv = Iv(ByteArray(NONCE_LEN))
    }
}

/**
 * A nonce.  This is unique for all messages on a connection.
 */
public class Nonce(
    value: UByteArray,
) {
    public var value: UByteArray = value.copyOf()
        set(value) {
            require(value.size == NONCE_LEN)
            field = value.copyOf()
        }
    init {
        require(value.size == NONCE_LEN)
    }
    public companion object {
        /**
         * Combine an Iv and sequence number to produce a unique nonce.
         * This is iv XOR seq where seq is encoded as a 96-bit big-endian integer.
         */
        public fun new(iv: Iv, seq: ULong): Nonce {
            val seqBytes = MutableList<UByte>(NONCE_LEN) { 0u }
            putU64(seq, seqBytes.subList(4, NONCE_LEN))
            return newFromSeq(iv, seqBytes)
        }

        /**
         * Creates a unique nonce based on the iv, packet number pn and multipath pathId.
         * XOR the IV with the 96-bit big-endian concatenation of pathId and pn.
         */
        public fun forPath(pathId: UInt, iv: Iv, pn: ULong): Nonce {
            val seqBytes = MutableList<UByte>(NONCE_LEN) { 0u }
            for (index in 0 until 4) seqBytes[index] = (pathId shr ((3 - index) * 8)).toUByte()
            putU64(pn, seqBytes.subList(4, NONCE_LEN))
            return newFromSeq(iv, seqBytes)
        }

        /** Creates a unique nonce based on the IV and sequence number. */
        private fun newFromSeq(iv: Iv, seq: MutableList<UByte>): Nonce {
            val bytes = iv.asRef()
            for (index in seq.indices) seq[index] = (seq[index].toInt() xor bytes[index].toInt()).toUByte()
            return Nonce(seq.toUByteArray())
        }
    }
}

/**
 * Size of TLS nonces (incorrectly termed "IV" in standard) for all supported ciphersuites
 * (AES-GCM, Chacha20Poly1305)
 */
public const val NONCE_LEN: Int = 12

/**
 * Returns a TLS1.3 `additionalData` encoding.
 *
 * See RFC8446 s5.2 for the `additionalData` definition.
 */
public fun makeTls13Aad(payloadLen: Int): UByteArray {
    require(payloadLen >= 0)
    val version = fromUShort(ProtocolVersion.Tlsv12).toInt()
    // This is legacy_record_version: TLS1.2 even for TLS1.3.
    return ubyteArrayOf(fromUByte(ContentType.ApplicationData), (version shr 8).toUByte(), version.toUByte(), (payloadLen shr 8).toUByte(), payloadLen.toUByte())
}

/**
 * Returns a TLS1.2 `additionalData` encoding.
 *
 * See RFC5246 s6.2.3.3 for the `additionalData` definition.
 */
public fun makeTls12Aad(seq: ULong, typ: ContentType, vers: ProtocolVersion, len: Int): UByteArray {
    require(len >= 0)
    val out = MutableList<UByte>(TLS12_AAD_SIZE) { 0u }
    putU64(seq, out)
    out[8] = fromUByte(typ)
    putU16(fromUShort(vers), out.subList(9, out.size))
    putU16(len.toUShort(), out.subList(11, out.size))
    return out.toUByteArray()
}

internal const val TLS12_AAD_SIZE: Int = 8 + 1 + 2 + 2

/**
 * A key for an AEAD algorithm.
 *
 * This is a value type for a byte string up to `AeadKey.MAX_LEN` bytes in length.
 */
public class AeadKey private constructor(
    private val buf: ByteArray,
    private val used: Int,
) : AutoCloseable {
    private var closed = false
    internal fun withLength(len: Int): AeadKey {
        check(!closed) { "AEAD key has been closed" }
        require(len >= 0 && len <= used)
        val key = AeadKey(buf.copyOf(), len)
        close()
        return key
    }

    /** Borrow the used key bytes; closing wipes all backing storage, including unused suffixes. */
    public fun asRef(): List<UByte> {
        check(!closed) { "AEAD key has been closed" }
        return buf.asUByteArray().asList().subList(0, used)
    }
    public override fun close() {
        if (!closed) {
            buf.zeroize()
            closed = true
        }
    }
    public companion object {
        internal fun new(buf: List<UByte>): AeadKey {
            require(buf.size <= MAX_LEN)
            val bytes = ByteArray(MAX_LEN)
            for (index in buf.indices) bytes[index] = buf[index].toByte()
            return AeadKey(bytes, buf.size)
        }

        /** Largest possible AEAD key in the ciphersuites we support. */
        internal const val MAX_LEN: Int = 32
        public fun from(bytes: UByteArray): AeadKey {
            require(bytes.size == MAX_LEN)
            return AeadKey(bytes.toByteArray(), MAX_LEN)
        }
    }
}

/**
 * A `MessageEncrypter` which doesn't work.
 */
private class InvalidMessageEncrypter : MessageEncrypter {
    private var closed = false
    override fun close() {
        closed = true
    }

    public override fun encrypt(msg: OutboundPlainMessage, seq: ULong): Result<OutboundOpaqueMessage> {
        check(!closed) { "cipher has been closed" }
        return Result.failure(Error.EncryptError)
    }

    public override fun encryptedPayloadLen(payloadLen: Int): Int {
        check(!closed) { "cipher has been closed" }
        return payloadLen
    }
}

/**
 * A `MessageDecrypter` which doesn't work.
 */
private class InvalidMessageDecrypter : MessageDecrypter {
    private var closed = false
    override fun close() {
        closed = true
    }

    public override fun decrypt(msg: InboundOpaqueMessage, seq: ULong): Result<InboundPlainMessage> {
        check(!closed) { "cipher has been closed" }
        return Result.failure(Error.DecryptError)
    }
}
