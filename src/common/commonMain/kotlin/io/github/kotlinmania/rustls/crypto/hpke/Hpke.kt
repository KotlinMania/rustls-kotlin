// port-lint: source crypto/hpke.rs
package io.github.kotlinmania.rustls.crypto.hpke

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.msgs.enums.HpkeKem
import io.github.kotlinmania.rustls.msgs.handshake.HpkeSymmetricCipherSuite

/**
 * An HPKE suite, specifying a key encapsulation mechanism and a symmetric cipher suite.
 */
public open class HpkeSuite(
    /**
     * The choice of HPKE key encapsulation mechanism.
     */
    public var kem: HpkeKem,
    /**
     * The choice of HPKE symmetric cipher suite.
     *
     * This combines a choice of authenticated encryption with additional data (AEAD) algorithm
     * and a key derivation function (KDF).
     */
    public var sym: HpkeSymmetricCipherSuite,
) {
    public open fun clone(): HpkeSuite = HpkeSuite(kem, sym)

    public companion object
}

/**
 * An HPKE instance that can be used for base-mode single-shot encryption and decryption.
 */
public interface Hpke {
    /**
     * Seal the provided `plaintext` to the recipient public key `pubKey` with application supplied
     * `info`, and additional data `aad`.
     *
     * Returns ciphertext that can be used with [Self.open] by the recipient to recover plaintext
     * using the same `info` and `aad` and the private key corresponding to `pubKey`. RFC 9180
     * refers to `pubKey` as `pkR`.
     */
    public fun seal(info: List<UByte>, aad: List<UByte>, plaintext: List<UByte>, pubKey: HpkePublicKey): Result<Pair<EncapsulatedSecret, List<UByte>>, Error>

    /**
     * Set up a sealer context for the receiver public key `pubKey` with application supplied `info`.
     *
     * Returns both an encapsulated ciphertext and a sealer context that can be used to seal
     * messages to the recipient. RFC 9180 refers to `pubKey` as `pkR`.
     */
    public fun setupSealer(info: List<UByte>, pubKey: HpkePublicKey): Result<Pair<EncapsulatedSecret, HpkeSealer>, Error>

    /**
     * Open the provided `ciphertext` using the encapsulated secret `enc`, with application
     * supplied `info`, and additional data `aad`.
     *
     * Returns plaintext if  the `info` and `aad` match those used with [Self.seal], and
     * decryption with `secretKey` succeeds. RFC 9180 refers to `secretKey` as `skR`.
     */
    public fun open(enc: EncapsulatedSecret, info: List<UByte>, aad: List<UByte>, ciphertext: List<UByte>, secretKey: HpkePrivateKey): Result<List<UByte>, Error>

    /**
     * Set up an opener context for the secret key `secretKey` with application supplied `info`.
     *
     * Returns an opener context that can be used to open sealed messages encrypted to the
     * public key corresponding to `secretKey`. RFC 9180 refers to `secretKey` as `skR`.
     */
    public fun setupOpener(enc: EncapsulatedSecret, info: List<UByte>, secretKey: HpkePrivateKey): Result<HpkeOpener, Error>

    /**
     * Generate a new public key and private key pair compatible with this HPKE instance.
     *
     * Key pairs should be encoded as raw big endian fixed length integers sized based
     * on the suite's DH KEM algorithm.
     */
    public fun generateKeyPair(): Result<Pair<HpkePublicKey, HpkePrivateKey>, Error>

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
public interface HpkeSealer {
    /**
     * Seal the provided `plaintext` with additional data `aad`, returning
     * ciphertext.
     */
    public fun seal(aad: List<UByte>, plaintext: List<UByte>): Result<List<UByte>, Error>
}

/**
 * An HPKE opener context.
 *
 * This is a stateful object that can be used to open sealed messages sealed
 * by a sender.
 */
public interface HpkeOpener {
    /**
     * Open the provided `ciphertext` with additional data `aad`, returning plaintext.
     */
    public fun open(aad: List<UByte>, ciphertext: List<UByte>): Result<List<UByte>, Error>
}

/**
 * An HPKE public key.
 */
public open class HpkePublicKey(
    public var value: List<UByte>,
) {
    public var field0: List<UByte>
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): HpkePublicKey = HpkePublicKey(value)

    public companion object
}

/**
 * An HPKE private key.
 */
public open class HpkePrivateKey(
    public var value: List<UByte>,
) : AutoCloseable {
    public var field0: List<UByte>
        get() = value
        set(v) {
            value = v
        }

    override fun close() {
        this.drop()
    }

    /**
     * Return the private key bytes.
     */
    public open fun secretBytes(): List<UByte> = this.value.asSlice()

    public open fun drop() {
        this.value.zeroize()
    }

    public companion object {
        public fun from(bytes: List<UByte>): HpkePrivateKey = HpkePrivateKey(bytes)
    }
}

/**
 * An HPKE key pair, made of a matching public and private key.
 */
public open class HpkeKeyPair(
    /**
     * A HPKE public key.
     */
    public var publicKey: HpkePublicKey,
    /**
     * A HPKE private key.
     */
    public var privateKey: HpkePrivateKey,
) {
    public companion object
}

/**
 * An encapsulated secret returned from setting up a sender or receiver context.
 */
public open class EncapsulatedSecret(
    public var value: List<UByte>,
) {
    public var field0: List<UByte>
        get() = value
        set(v) {
            value = v
        }

    public companion object
}
