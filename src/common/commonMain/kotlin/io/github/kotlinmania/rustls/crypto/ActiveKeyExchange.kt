package io.github.kotlinmania.rustls.crypto

import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.enums.NamedGroup
import io.github.kotlinmania.rustls.msgs.ffdhegroups.FfdheGroup
import io.github.kotlinmania.rustls.msgs.handshake.KeyExchangeAlgorithm
import io.github.kotlinmania.rustls.versions.SupportedProtocolVersion

/**
 * An in-progress key exchange originating from a [SupportedKxGroup].
 */
public interface ActiveKeyExchange : AutoCloseable {
    /**
     * Release private key material and any owned component exchanges.
     * Repeated calls must be safe. Completion implementations must release their
     * owned state on both success and failure.
     */
    public override fun close()

    /**
     * Completes the key exchange, given the peer's public key.
     *
     * This method must return an error if `peerPubKey` is invalid: either
     * mis-encoded, or an invalid public key (such as, but not limited to, being
     * in a small order subgroup).
     *
     * If the key exchange algorithm is FFDHE, the result must be left-padded with zeros,
     * as required by [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446#section-7.4.1)
     * (see [`completeForTlsVersion`](ActiveKeyExchange.completeForTlsVersion) for more details).
     *
     * The shared secret is returned as a [SharedSecret] which can be constructed
     * from a a byte slice.
     *
     * This consumes and so terminates the [ActiveKeyExchange].
     */
    public fun complete(peerPubKey: List<UByte>): Result<SharedSecret>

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
     * The default implementation of this method delegates to [complete] assuming it is
     * implemented for TLS 1.3 (i.e., for FFDHE KX, removes padding as needed). Implementers of this trait
     * are encouraged to just implement [complete] assuming TLS 1.3, and let the default
     * implementation of this method handle TLS 1.2-specific requirements.
     *
     * This method must return an error if `peerPubKey` is invalid: either
     * mis-encoded, or an invalid public key (such as, but not limited to, being
     * in a small order subgroup).
     *
     * The shared secret is returned as a [SharedSecret] which can be constructed
     * from a a byte slice.
     *
     * This consumes and so terminates the [ActiveKeyExchange].
     */
    public fun completeForTlsVersion(peerPubKey: List<UByte>, tlsVersion: SupportedProtocolVersion): Result<SharedSecret> {
        try {
            if (tlsVersion.version != ProtocolVersion.Tlsv12) {
                return this.complete(peerPubKey)
            }
            val group = this.group()
            val completeRes = this.complete(peerPubKey).getOrElse { return Result.failure(it) }
            if (group.keyExchangeAlgorithm() == KeyExchangeAlgorithm.DHE) {
                completeRes.stripLeadingZeros()
            }
            return Result.success(completeRes)
        } finally {
            close()
        }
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
     * 1. If the return value is `null`, nothing further happens.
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
     * This is only called if `hybridComponent` returns a value.
     *
     * This method must return an error if `peerPubKey` is invalid: either
     * mis-encoded, or an invalid public key (such as, but not limited to, being
     * in a small order subgroup).
     *
     * The shared secret is returned as a [SharedSecret] which can be constructed
     * from a a byte slice.
     *
     * See the documentation on [ActiveKeyExchange.hybridComponent] for explanation.
     */
    public fun completeHybridComponent(peerPubKey: List<UByte>): Result<SharedSecret> {
        try {
            error("only called if hybridComponent() is implemented")
        } finally {
            close()
        }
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
     * Return `null` if this group is not a FFDHE one.
     *
     * The default implementation calls `FfdheGroup.fromNamedGroup`: this function
     * is extremely linker-unfriendly so it is recommended all key exchange implementers
     * provide this function.
     *
     * `rustls.ffdheGroups` contains suitable values to return from this,
     * for example [`rustls.ffdheGroups.Ffdhe2048`][io.github.kotlinmania.rustls.msgs.ffdhegroups.FFDHE2048].
     */
    public fun ffdheGroup(): FfdheGroup? = FfdheGroup.fromNamedGroup(this.group())

    /**
     * Return the group being used.
     */
    public fun group(): NamedGroup
}
