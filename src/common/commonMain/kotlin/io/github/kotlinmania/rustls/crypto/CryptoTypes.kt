package io.github.kotlinmania.rustls.crypto

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.std.sync.oncelock.OnceLock
import io.github.kotlinmania.rustls.crypto.signer.SigningKey
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.msgs.enums.NamedGroup
import io.github.kotlinmania.rustls.msgs.ffdhegroups.FfdheGroup
import io.github.kotlinmania.rustls.msgs.handshake.KeyExchangeAlgorithm
import io.github.kotlinmania.rustls.rand.GetRandomFailed
import io.github.kotlinmania.rustls.versions.SupportedProtocolVersion

/**
 * A source of cryptographically secure randomness.
 */
public interface SecureRandom {
    /**
     * Fill the given buffer with random bytes.
     *
     * The bytes must be sourced from a cryptographically secure random number
     * generator seeded with good quality, secret entropy.
     *
     * This is used for all randomness required by rustls, but not necessarily
     * randomness required by the underlying cryptography library.  For example:
     * [SupportedKxGroup.start] requires random material to generate
     * an ephemeral key exchange key, but this is not included in the interface with
     * rustls: it is assumed that the cryptography library provides for this itself.
     */
    public fun fill(buf: MutableList<UByte>): Result<Unit, GetRandomFailed>

    /**
     * Return `true` if this is backed by a FIPS-approved implementation.
     */
    public fun fips(): Boolean = false
}

/**
 * A mechanism for loading private [SigningKey]s from [PrivateKeyDer].
 *
 * This trait is intended to be used with private key material that is sourced from DER,
 * such as a private-key that may be present on-disk. It is not intended to be used with
 * keys held in hardware security modules (HSMs) or physical tokens. For these use-cases
 * see the Rustls manual section on [customizing private key usage].
 *
 * [customizing private key usage]: <https://docs.rs/rustls/latest/rustls/manual/_03_howto/index.html#customising-private-key-usage>
 */
public interface KeyProvider {
    /**
     * Decode and validate a private signing key from `keyDer`.
     *
     * This is used by [ConfigBuilder.withClientAuthCert], [ConfigBuilder.withSingleCert],
     * and [ConfigBuilder.withSingleCertWithOcsp].  The key types and formats supported by this
     * function directly defines the key types and formats supported in those APIs.
     *
     * Return an error if the key type encoding is not supported, or if the key fails validation.
     */
    public fun loadPrivateKey(keyDer: PrivateKeyDer): Result<SigningKey, Error>

    /**
     * Return `true` if this is backed by a FIPS-approved implementation.
     *
     * If this returns `true`, that must be the case for all possible key types
     * supported by [KeyProvider.loadPrivateKey].
     */
    public fun fips(): Boolean = false
}

/**
 * A supported key exchange group.
 *
 * This type carries both configuration and implementation. Specifically,
 * it has a TLS-level name expressed using the [NamedGroup] enum, and
 * a function which produces a [ActiveKeyExchange].
 *
 * Compare with [NamedGroup], which carries solely a protocol identifier.
 */
public interface SupportedKxGroup {
    /**
     * Start a key exchange.
     *
     * This will prepare an ephemeral secret key in the supported group, and a corresponding
     * public key. The key exchange can be completed by calling [ActiveKeyExchange#complete]
     * or discarded.
     *
     * # Errors
     *
     * This can fail if the random source fails during ephemeral key generation.
     */
    public fun start(): Result<ActiveKeyExchange, Error>

    /**
     * Start and complete a key exchange, in one operation.
     *
     * The default implementation for this calls `start()` and then calls
     * `complete()` on the result.  This is suitable for Diffie-Hellman-like
     * key exchange algorithms, where there is not a data dependency between
     * our key share (named "pubKey" in this API) and the peer's (`peerPubKey`).
     *
     * If there is such a data dependency (like key encapsulation mechanisms), this
     * function should be implemented.
     */
    public fun startAndComplete(peerPubKey: List<UByte>): Result<CompletedKeyExchange, Error> {
        val kx = when (val tryResult = this.start()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CompletedKeyExchange, Error>(tryResult.errValue()) }
        return Result.Ok<CompletedKeyExchange, Error>(CompletedKeyExchange(group = kx.group(), pubKey = kx.pubKey().toVec(), secret = when (val tryResult = kx.complete(peerPubKey)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CompletedKeyExchange, Error>(tryResult.errValue()) }))
    }

    /**
     * FFDHE group the `SupportedKxGroup` operates in.
     *
     * Return `None` if this group is not a FFDHE one.
     *
     * The default implementation calls `FfdheGroup.fromNamedGroup`: this function
     * is extremely linker-unfriendly so it is recommended all key exchange implementers
     * provide this function.
     *
     * `rustls.ffdheGroups` contains suitable values to return from this,
     * for example [`rustls.ffdheGroups.Ffdhe2048`][ffdheGroups.Ffdhe2048].
     */
    public fun ffdheGroup(): FfdheGroup? = FfdheGroup.fromNamedGroup(this.name())

    /**
     * Named group the SupportedKxGroup operates in.
     *
     * If the `NamedGroup` enum does not have a name for the algorithm you are implementing,
     * you can use [NamedGroup.Unknown].
     */
    public fun name(): NamedGroup

    /**
     * Return `true` if this is backed by a FIPS-approved implementation.
     */
    public fun fips(): Boolean = false

    /**
     * Return `true` if this should be offered/selected with the given version.
     *
     * The default implementation returns true for all versions.
     */
    public fun usableForVersion(version: ProtocolVersion): Boolean = true
}

/**
 * An in-progress key exchange originating from a [SupportedKxGroup].
 */
public interface ActiveKeyExchange {
    /**
     * Completes the key exchange, given the peer's public key.
     *
     * This method must return an error if `peerPubKey` is invalid: either
     * mis-encoded, or an invalid public key (such as, but not limited to, being
     * in a small order subgroup).
     *
     * If the key exchange algorithm is FFDHE, the result must be left-padded with zeros,
     * as required by [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446#section-7.4.1)
     * (see [`completeForTlsVersion`](Self.completeForTlsVersion) for more details).
     *
     * The shared secret is returned as a [SharedSecret] which can be constructed
     * from a `[UByte]`.
     *
     * This consumes and so terminates the [ActiveKeyExchange].
     */
    public fun complete(peerPubKey: List<UByte>): Result<SharedSecret, Error>

    /**
     * Completes the key exchange for the given TLS version, given the peer's public key.
     *
     * Note that finite-field Diffie–Hellman key exchange has different requirements for the derived
     * shared secret in TLS 1.2 and TLS 1.3 (ECDHE key exchange is the same in TLS 1.2 and TLS 1.3):
     *
     * In TLS 1.2, the calculated secret is required to be stripped of leading zeros
     * [(RFC 5246)](https://www.rfc-editor.org/rfc/rfc5246#section-8.1.2).
     *
     * In TLS 1.3, the calculated secret is required to be padded with leading zeros to be the same
     * byte-length as the group modulus [(RFC 8446)](https://www.rfc-editor.org/rfc/rfc8446#section-7.4.1).
     *
     * The default implementation of this method delegates to [`complete`](Self.complete) assuming it is
     * implemented for TLS 1.3 (i.e., for FFDHE KX, removes padding as needed). Implementers of this trait
     * are encouraged to just implement [`complete`](Self.complete) assuming TLS 1.3, and let the default
     * implementation of this method handle TLS 1.2-specific requirements.
     *
     * This method must return an error if `peerPubKey` is invalid: either
     * mis-encoded, or an invalid public key (such as, but not limited to, being
     * in a small order subgroup).
     *
     * The shared secret is returned as a [SharedSecret] which can be constructed
     * from a `[UByte]`.
     *
     * This consumes and so terminates the [ActiveKeyExchange].
     */
    public fun completeForTlsVersion(peerPubKey: List<UByte>, tlsVersion: SupportedProtocolVersion): Result<SharedSecret, Error> {
        if (tlsVersion.version != ProtocolVersion.Tlsv12) {
            return this.complete(peerPubKey)
        }
        val group = this.group()
        val completeRes = when (val tryResult = this.complete(peerPubKey)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<SharedSecret, Error>(tryResult.errValue()) }
        if (group.keyExchangeAlgorithm() == KeyExchangeAlgorithm.Dhe) {
            completeRes.stripLeadingZeros()
        }
        return Result.Ok<SharedSecret, Error>(completeRes)
    }

    /**
     * For hybrid key exchanges, returns the [NamedGroup] and key share
     * for the classical half of this key exchange.
     *
     * There is no requirement for a hybrid scheme (or any other!) to implement
     * `hybridComponent()`. It only enables an optimization; described below.
     *
     * "Hybrid" means a key exchange algorithm which is constructed from two
     * (or more) independent component algorithms. Usually one is post-quantum-secure,
     * and the other is "classical".  See
     * <https://datatracker.ietf.org/doc/draft-ietf-tls-hybrid-design/11/>
     *
     * # Background
     * Rustls always sends a presumptive key share in its `ClientHello`, using
     * (absent any other information) the first item in [CryptoProvider.kxGroups].
     * If the server accepts the client's selection, it can complete the handshake
     * using that key share.  If not, the server sends a `HelloRetryRequest` instructing
     * the client to send a different key share instead.
     *
     * This request costs an extra round trip, and wastes the key exchange computation
     * (in [SupportedKxGroup.start]) the client already did.  We would
     * like to avoid those wastes if possible.
     *
     * It is early days for post-quantum-secure hybrid key exchange deployment.
     * This means (commonly) continuing to offer both the hybrid and classical
     * key exchanges, so the handshake can be completed without a `HelloRetryRequest`
     * for servers that support the offered hybrid or classical schemes.
     *
     * Implementing `hybridComponent()` enables two optimizations:
     *
     * 1. Sending both the hybrid and classical key shares in the `ClientHello`.
     *
     * 2. Performing the classical key exchange setup only once.  This is important
     *    because the classical key exchange setup is relatively expensive.
     *    This optimization is permitted and described in
     *    <https://www.ietf.org/archive/id/draft-ietf-tls-hybrid-design-11.html#section-3.2>
     *
     * Both of these only happen if the classical algorithm appears separately in
     * the client's [CryptoProvider.kxGroups], and if the hybrid algorithm appears
     * first in that list.
     *
     * # How it works
     * This function is only called by rustls for clients.  It is called when
     * constructing the initial `ClientHello`.  rustls follows these steps:
     *
     * 1. If the return value is `None`, nothing further happens.
     * 2. If the given [NamedGroup] does not appear in
     *    [CryptoProvider.kxGroups], nothing further happens.
     * 3. The given key share is added to the `ClientHello`, after the hybrid entry.
     *
     * Then, one of three things may happen when the server replies to the `ClientHello`:
     *
     * 1. The server sends a `HelloRetryRequest`.  Everything is thrown away and
     *    we start again.
     * 2. The server agrees to our hybrid key exchange: rustls calls
     *    [ActiveKeyExchange.complete] consuming `self`.
     * 3. The server agrees to our classical key exchange: rustls calls
     *    [ActiveKeyExchange.completeHybridComponent] which
     *    discards the hybrid key data, and completes just the classical key exchange.
     */
    public fun hybridComponent(): Pair<NamedGroup, List<UByte>>? = null

    /**
     * Completes the classical component of the key exchange, given the peer's public key.
     *
     * This is only called if `hybridComponent` returns `Some(_)`.
     *
     * This method must return an error if `peerPubKey` is invalid: either
     * mis-encoded, or an invalid public key (such as, but not limited to, being
     * in a small order subgroup).
     *
     * The shared secret is returned as a [SharedSecret] which can be constructed
     * from a `[UByte]`.
     *
     * See the documentation on [Self.hybridComponent] for explanation.
     */
    public fun completeHybridComponent(peerPubKey: List<UByte>): Result<SharedSecret, Error> {
        error("only called if `hybrid_component()` implemented")
    }

    /**
     * Return the public key being used.
     *
     * For ECDHE, the encoding required is defined in
     * [RFC8446 section 4.2.8.2](https://www.rfc-editor.org/rfc/rfc8446#section-4.2.8.2).
     *
     * For FFDHE, the encoding required is defined in
     * [RFC8446 section 4.2.8.1](https://www.rfc-editor.org/rfc/rfc8446#section-4.2.8.1).
     */
    public fun pubKey(): List<UByte>

    /**
     * FFDHE group the `ActiveKeyExchange` is operating in.
     *
     * Return `None` if this group is not a FFDHE one.
     *
     * The default implementation calls `FfdheGroup.fromNamedGroup`: this function
     * is extremely linker-unfriendly so it is recommended all key exchange implementers
     * provide this function.
     *
     * `rustls.ffdheGroups` contains suitable values to return from this,
     * for example [`rustls.ffdheGroups.Ffdhe2048`][ffdheGroups.Ffdhe2048].
     */
    public fun ffdheGroup(): FfdheGroup? = FfdheGroup.fromNamedGroup(this.group())

    /**
     * Return the group being used.
     */
    public fun group(): NamedGroup
}

public fun installDefault(defaultProvider: CryptoProvider): Result<Unit, CryptoProvider> = PROCESS_DEFAULT_PROVIDER.set(defaultProvider)

public fun getDefault(): CryptoProvider? = PROCESS_DEFAULT_PROVIDER.get()

public var PROCESS_DEFAULT_PROVIDER: OnceLock<CryptoProvider> = OnceLock.new()

public var PROCESS_DEFAULT_PROVIDER1: OnceBox<CryptoProvider> = OnceBox.new()
