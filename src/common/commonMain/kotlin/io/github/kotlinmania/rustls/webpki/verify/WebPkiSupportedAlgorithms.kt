// port-lint: source webpki/verify.rs
package io.github.kotlinmania.rustls.webpki.verify

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.PeerMisbehaved
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustlspkitypes.SignatureVerificationAlgorithm
import kotlinx.collections.immutable.toPersistentList

/** A TLS signature scheme and its ordered verification algorithm candidates. */
public class SignatureSchemeMapping(
    public val scheme: SignatureScheme,
    algorithms: List<SignatureVerificationAlgorithm>,
) {
    public val algorithms: List<SignatureVerificationAlgorithm> = algorithms.toPersistentList()
}

/**
 * Describes which `webpki` signature verification algorithms are supported and
 * how they map to TLS [SignatureScheme]s.
 */
public class WebPkiSupportedAlgorithms(
    /**
     * A list of all supported signature verification algorithms.
     *
     * Used for verifying certificate chains.
     *
     * The order of this list is not significant.
     */
    all: List<SignatureVerificationAlgorithm>,
    /**
     * A mapping from TLS `SignatureScheme`s to matching webpki signature verification algorithms.
     *
     * This is one (`SignatureScheme`) to many ([SignatureVerificationAlgorithm]) because
     * (depending on the protocol version) there is not necessary a 1-to-1 mapping.
     *
     * For TLS1.2, all `SignatureVerificationAlgorithm`s are tried in sequence.
     *
     * For TLS1.3, only the first is tried.
     *
     * The supported schemes in this mapping is communicated to the peer and the order is significant.
     * The first mapping is our highest preference.
     */
    mapping: List<SignatureSchemeMapping>,
) {
    public var all: List<SignatureVerificationAlgorithm> = all.toPersistentList()
        set(value) {
            field = value.toPersistentList()
        }
    public var mapping: List<SignatureSchemeMapping> = mapping.toPersistentList()
        set(value) {
            field = value.toPersistentList()
        }
    public fun clone(): WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms(all, mapping)

    /**
     * Return all the `scheme` items in `mapping`, maintaining order.
     */

    public fun supportedSchemes(): List<SignatureScheme> = mapping.map { it.scheme }

    /**
     * Return the first item in `mapping` that matches `scheme`.
     */

    internal fun convertScheme(scheme: SignatureScheme): Result<List<SignatureVerificationAlgorithm>> = mapping.firstOrNull { it.scheme == scheme }?.let { Result.success(it.algorithms) } ?: Result.failure(Error.PeerMisbehaved(PeerMisbehaved.SignedHandshakeWithUnadvertisedSigScheme))

    /**
     * Return `true` if all cryptography is FIPS-approved.
     */

    public fun fips(): Boolean = all.all { it.fips() } && mapping.all { it.algorithms.all { algorithm -> algorithm.fips() } }

    public fun fmt(f: StringBuilder) {
        f.append("WebPkiSupportedAlgorithms { all: [ .. ], mapping: ")
        f.append("[")
        mapping.forEachIndexed { index, entry ->
            if (index != 0) f.append(", ")
            entry.scheme.fmt(f)
        }
        f.append("]")
        f.append(" }")
    }

    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()
}
