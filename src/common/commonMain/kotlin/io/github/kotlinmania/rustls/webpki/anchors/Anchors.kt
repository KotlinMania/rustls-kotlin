// port-lint: source webpki/anchors.rs
package io.github.kotlinmania.rustls.webpki.anchors

import io.github.kotlinmania.rustlang.core.fmt.DebugStruct
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.msgs.handshake.DistinguishedName
import io.github.kotlinmania.rustls.webpki.anchorFromTrustedCert
import io.github.kotlinmania.rustls.webpki.pkiError

/**
 * A container for root certificates able to provide a root-of-trust
 * for connection authentication.
 */
public open class RootCertStore(
    /**
     * The list of roots.
     */
    public var roots: List<TrustAnchor>,
) {
    public open fun clone(): RootCertStore = RootCertStore(roots)

    /**
     * Parse the given DER-encoded certificates and add all that can be parsed
     * in a best-effort fashion.
     *
     * This is because large collections of root certificates often
     * include ancient or syntactically invalid certificates.
     *
     * Returns the number of certificates added, and the number that were ignored.
     */
    public open fun addParsableCertificates(derCerts: Any): Pair<Int, Int> {
        var validCount = 0
        var invalidCount = 0
        for (derCert in derCerts) {
            run {
                val matchVal = anchorFromTrustedCert(derCert)
                when (matchVal) { is Result.Ok<*, *> -> {
                    val anchor = matchVal.okValue()
                    this.roots.add(anchor.toOwned())
                    validCount += 1
                }; is Result.Err<*, *> -> {
                    val err = matchVal.errValue()
                    invalidCount += 1
                } }
            }
        }
        return Pair(validCount, invalidCount)
    }

    /**
     * Add a single DER-encoded certificate to the store.
     *
     * This is suitable for a small set of root certificates that are expected to parse
     * successfully. For large collections of roots (for example from a system store) it
     * is expected that some of them might not be valid according to the rules rustls
     * implements. As long as a relatively limited number of certificates are affected,
     * this should not be a cause for concern. Use [RootCertStore.addParsableCertificates]
     * in order to add as many valid roots as possible and to understand how many certificates
     * have been diagnosed as malformed.
     */
    public open fun add(der: CertificateDer): Result<Unit, Error> {
        this.roots.add(when (val tryResult = anchorFromTrustedCert(der).mapErr(pkiError)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }.toOwned())
        return Result.Ok<Unit, Error>(Unit)
    }

    /**
     * Return the DER encoded [DistinguishedName] of each trust anchor subject in the root
     * cert store.
     *
     * Each [DistinguishedName] will be a DER-encoded X.500 distinguished name, per
     * [RFC 5280 A.1], including the outer `SEQUENCE`.
     *
     * [RFC 5280 A.1]: https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1
     */
    public open fun subjects(): List<DistinguishedName> = this.roots.map({ ta -> DistinguishedName.inSequence(ta.subject.asRef()) }).toMutableList()

    /**
     * Return true if there are no certificates.
     */
    public open fun isEmpty(): Boolean = this.len() == 0

    /**
     * Say how many certificates are in the container.
     */
    public open fun len(): Int = this.roots.size

    public open fun <T : Iterable<TrustAnchor>> extend(iter: T) {
        this.roots.extend(iter)
    }

    public open fun fmt(f: StringBuilder) {
        DebugStruct(f, "RootCertStore").field("roots", "(${this.roots.size} roots)").finish()
    }

    public companion object {
        /**
         * Make a new, empty `RootCertStore`.
         */
        public fun empty(): RootCertStore = RootCertStore(roots = mutableListOf())

        public fun <T : Iterable<TrustAnchor>> fromIter(iter: T): RootCertStore = RootCertStore(roots = iter.iterator().toMutableList())
    }
}
