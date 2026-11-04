// port-lint: source msgs/handshake.rs
package io.github.kotlinmania.rustls.msgs.handshake

/**
 * Describes supported key exchange mechanisms.
 */
enum class KeyExchangeAlgorithm {
    /** Diffie-Hellman with known RFC 7919 parameters. */
    DHE,

    /** Key exchange performed via elliptic curve Diffie-Hellman. */
    ECDHE,
}

internal val ALL_KEY_EXCHANGE_ALGORITHMS: List<KeyExchangeAlgorithm> =
    listOf(KeyExchangeAlgorithm.ECDHE, KeyExchangeAlgorithm.DHE)
