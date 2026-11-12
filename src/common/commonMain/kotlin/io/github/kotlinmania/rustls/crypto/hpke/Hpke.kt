// port-lint: source crypto/hpke.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.crypto.hpke

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.msgs.enums.HpkeKem
import io.github.kotlinmania.rustls.msgs.handshake.HpkeSymmetricCipherSuite
import io.github.kotlinmania.zeroize.zeroize

/**
 * An HPKE suite, specifying a key encapsulation mechanism and a symmetric cipher suite.
 */
public class HpkeSuite(
    /** The choice of HPKE key encapsulation mechanism. */
    public var kem: HpkeKem,
    sym: HpkeSymmetricCipherSuite,
) {
    /**
     * The choice of HPKE symmetric cipher suite.
     *
     * This combines a choice of authenticated encryption with additional data (AEAD) algorithm
     * and a key derivation function (KDF).
     */
    public var sym: HpkeSymmetricCipherSuite = sym.clone()
        set(value) {
            field = value.clone()
        }
    public fun clone(): HpkeSuite = HpkeSuite(kem, sym)
    public override fun equals(other: Any?): Boolean = other is HpkeSuite && kem == other.kem && sym == other.sym
    public override fun hashCode(): Int = 31 * kem.hashCode() + sym.hashCode()
    public override fun toString(): String = "HpkeSuite { kem: $kem, sym: $sym }"
}

/**
 * An HPKE instance that can be used for base-mode single-shot encryption and decryption.
 *
 * Failures carry [Error]. Returned contexts and private keys must be closed by their owners.
 */
public interface Hpke {
    /**
     * Seal the provided `plaintext` to the recipient public key `pubKey` with application supplied
     * `info`, and additional data `aad`.
     *
     * Returns ciphertext that can be used with [Hpke.open] by the recipient to recover plaintext
     * using the same `info` and `aad` and the private key corresponding to `pubKey`. RFC 9180
     * refers to `pubKey` as `pkR`.
     */
    public fun seal(info: List<UByte>, aad: List<UByte>, plaintext: List<UByte>, pubKey: HpkePublicKey): Result<HpkeSealOutput>

    /**
     * Set up a sealer context for the receiver public key `pubKey` with application supplied `info`.
     *
     * Returns both an encapsulated ciphertext and a sealer context that can be used to seal
     * messages to the recipient. RFC 9180 refers to `pubKey` as `pkR`.
     */
    public fun setupSealer(info: List<UByte>, pubKey: HpkePublicKey): Result<HpkeSealerSetup>

    /**
     * Open the provided `ciphertext` using the encapsulated secret `enc`, with application
     * supplied `info`, and additional data `aad`.
     *
     * Returns plaintext if  the `info` and `aad` match those used with [Hpke.seal], and
     * decryption with `secretKey` succeeds. RFC 9180 refers to `secretKey` as `skR`.
     */
    public fun open(enc: EncapsulatedSecret, info: List<UByte>, aad: List<UByte>, ciphertext: List<UByte>, secretKey: HpkePrivateKey): Result<List<UByte>>

    /**
     * Set up an opener context for the secret key `secretKey` with application supplied `info`.
     *
     * Returns an opener context that can be used to open sealed messages encrypted to the
     * public key corresponding to `secretKey`. RFC 9180 refers to `secretKey` as `skR`.
     */
    public fun setupOpener(enc: EncapsulatedSecret, info: List<UByte>, secretKey: HpkePrivateKey): Result<HpkeOpener>

    /**
     * Generate a new public key and private key pair compatible with this HPKE instance.
     *
     * Key pairs should be encoded as raw big endian fixed length integers sized based
     * on the suite's DH KEM algorithm.
     */
    public fun generateKeyPair(): Result<HpkeKeyPair>

    /**
     * Return whether the HPKE instance is FIPS compatible.
     */
    public fun fips(): Boolean = false

    /**
     * Return the [HpkeSuite] that this HPKE instance supports.
     */
    public fun suite(): HpkeSuite
}

/**
 * An HPKE sealer context.
 *
 * This is a stateful object that can be used to seal messages for receipt by
 * a receiver.
 */
public interface HpkeSealer : AutoCloseable {
    /**
     * Release the owned context, matching destruction of its Rust box.
     * Implementations must erase secret material, make close idempotent, and reject later operations.
     */
    public override fun close()

    /**
     * Seal the provided `plaintext` with additional data `aad`, returning
     * ciphertext.
     */
    public fun seal(aad: List<UByte>, plaintext: List<UByte>): Result<List<UByte>>
}

/**
 * An HPKE opener context.
 *
 * This is a stateful object that can be used to open sealed messages sealed
 * by a sender.
 */
public interface HpkeOpener : AutoCloseable {
    /**
     * Release the owned context, matching destruction of its Rust box.
     * Implementations must erase secret material, make close idempotent, and reject later operations.
     */
    public override fun close()

    /**
     * Open the provided `ciphertext` with additional data `aad`, returning plaintext.
     */
    public fun open(aad: List<UByte>, ciphertext: List<UByte>): Result<List<UByte>>
}

/**
 * An HPKE public key.
 */
public class HpkePublicKey(
    value: List<UByte>,
) {
    private var storage: UByteArray = value.toUByteArray()

    /** Owned vector contents; replacing them copies the supplied bytes. */
    public var value: List<UByte>
        get() = storage.asList()
        set(value) {
            storage = value.toUByteArray()
        }
    public fun clone(): HpkePublicKey = HpkePublicKey(value)
    public override fun toString(): String = "HpkePublicKey($value)"
}

/**
 * An HPKE private key.
 */
public class HpkePrivateKey private constructor(
    private val storage: ByteArray,
) : AutoCloseable {
    private var closed = false

    /**
     * Return the private key bytes.
     *
     * This is a borrowed view: closing the key wipes the bytes behind this view.
     */
    public fun secretBytes(): List<UByte> {
        check(!closed) { "HPKE private key has been closed" }
        return storage.asUByteArray().asList()
    }

    /** Deterministically perform the zeroization done by the Rust destructor. */
    public override fun close() {
        if (!closed) {
            storage.zeroize()
            closed = true
        }
    }
    public companion object {
        /** Copy bytes into an independently owned private key. */
        public fun from(bytes: List<UByte>): HpkePrivateKey = HpkePrivateKey(bytes.map { it.toByte() }.toByteArray())

        /** Copy bytes into an independently owned private key. */
        public fun from(bytes: ByteArray): HpkePrivateKey = HpkePrivateKey(bytes.copyOf())

        /**
         * Transfer an owned byte vector, matching the Rust owned-vector constructor.
         * The caller must not access or reuse the transferred bytes.
         */
        public fun fromOwnedBytes(bytes: ByteArray): HpkePrivateKey = HpkePrivateKey(bytes)
    }
}

/**
 * An HPKE key pair, made of a matching public and private key.
 */
public class HpkeKeyPair(
    publicKey: HpkePublicKey,
    privateKey: HpkePrivateKey,
) : AutoCloseable {
    private var closed = false
    private var ownedPrivateKey: HpkePrivateKey? = privateKey

    /** An HPKE public key. */
    public var publicKey: HpkePublicKey = publicKey.clone()
        set(value) {
            check(!closed) { "HPKE key pair has been closed" }
            field = value.clone()
        }

    /**
     * An HPKE private key owned by this pair.
     * Replacing it closes the previous key, matching Rust field assignment and destruction.
     * The getter borrows the key; [takePrivateKey] transfers ownership instead.
     */
    public var privateKey: HpkePrivateKey
        get() {
            check(!closed) { "HPKE key pair has been closed" }
            return checkNotNull(ownedPrivateKey) { "HPKE private key ownership has been transferred" }
        }
        set(value) {
            check(!closed) { "HPKE key pair has been closed" }
            if (ownedPrivateKey !== value) {
                ownedPrivateKey?.close()
                ownedPrivateKey = value
            }
        }

    /** Move the private-key field out of this pair. Its new owner must close it. */
    public fun takePrivateKey(): HpkePrivateKey {
        val key = privateKey
        ownedPrivateKey = null
        return key
    }

    public override fun close() {
        if (!closed) {
            closed = true
            val key = ownedPrivateKey
            ownedPrivateKey = null
            key?.close()
        }
    }
}

/**
 * An encapsulated secret returned from setting up a sender or receiver context.
 */
public class EncapsulatedSecret(
    value: List<UByte>,
) {
    private var storage: UByteArray = value.toUByteArray()

    /** Owned vector contents; replacing them copies the supplied bytes. */
    public var value: List<UByte>
        get() = storage.asList()
        set(value) {
            storage = value.toUByteArray()
        }
    public override fun toString(): String = "EncapsulatedSecret($value)"
}

/** Concrete named representation of the encapsulated-secret/ciphertext return tuple. */
public class HpkeSealOutput(
    public val enc: EncapsulatedSecret,
    ciphertext: List<UByte>,
) {
    private val storage: UByteArray = ciphertext.toUByteArray()
    public val ciphertext: List<UByte> get() = storage.asList()
}

/**
 * Concrete named representation of the encapsulated-secret/sealer-context return tuple.
 * Owns the context until closed or transferred with [takeSealer].
 * A borrowed [sealer] must not outlive this owner.
 */
public class HpkeSealerSetup(
    public val enc: EncapsulatedSecret,
    sealer: HpkeSealer,
) : AutoCloseable {
    private var closed = false
    private var ownedSealer: HpkeSealer? = sealer

    /** Borrow the sealer context without transferring ownership. */
    public val sealer: HpkeSealer
        get() {
            check(!closed) { "HPKE sealer setup has been closed" }
            return checkNotNull(ownedSealer) { "HPKE sealer ownership has been transferred" }
        }

    /** Move the sealer out of the return tuple. Its new owner must close it. */
    public fun takeSealer(): HpkeSealer {
        val context = sealer
        ownedSealer = null
        return context
    }

    public override fun close() {
        if (!closed) {
            closed = true
            val context = ownedSealer
            ownedSealer = null
            context?.close()
        }
    }
}
