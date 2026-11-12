// port-lint: source client/ech.rs
package io.github.kotlinmania.rustls.client.ech

/**
 * An enum representing ECH offer status.
 */
public enum class EchStatus {
    /**
     * ECH was not offered - it is a normal TLS handshake.
     */
    NotOffered,

    /**
     * GREASE ECH was sent. This is not considered offering ECH.
     */
    Grease,

    /**
     * ECH was offered but we do not yet know whether the offer was accepted or rejected.
     */
    Offered,

    /**
     * ECH was offered and the server accepted.
     */
    Accepted,

    /**
     * ECH was offered and the server rejected.
     */
    Rejected,
}
