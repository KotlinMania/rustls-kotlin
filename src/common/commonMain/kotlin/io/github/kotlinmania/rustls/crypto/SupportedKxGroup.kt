package io.github.kotlinmania.rustls.crypto

import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.enums.NamedGroup
import io.github.kotlinmania.rustls.msgs.ffdhegroups.FfdheGroup
import io.github.kotlinmania.rustls.versions.SupportedProtocolVersion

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
    public fun start(): Result<ActiveKeyExchange>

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
    public fun startAndComplete(peerPubKey: List<UByte>): Result<CompletedKeyExchange> {
        val kx = this.start().getOrElse { return Result.failure(it) }
        try {
            val group = kx.group()
            val pubKey = kx.pubKey().toList()
            val secret = kx.complete(peerPubKey).getOrElse { return Result.failure(it) }
            return Result.success(CompletedKeyExchange(group, pubKey, secret))
        } finally {
            kx.close()
        }
    }

    /**
     * FFDHE group the `SupportedKxGroup` operates in.
     *
     * Return `null` if this group is not a FFDHE one.
     *
     * The default implementation calls `FfdheGroup.fromNamedGroup`: this function
     * is extremely linker-unfriendly so it is recommended all key exchange implementers
     * provide this function.
     *
     * `rustls.ffdheGroups` contains suitable values to return from this,
     * for example [io.github.kotlinmania.rustls.msgs.ffdhegroups.FFDHE2048].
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
