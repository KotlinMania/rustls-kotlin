package io.github.kotlinmania.rustls.webpki

import io.github.kotlinmania.rustls.error.CertRevocationListError
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.error.Error.*

/**
 * An error that can occur when building a certificate verifier.
 */
public sealed class VerifierBuilderError : io.github.kotlinmania.rustlang.core.error.Error {
    /**
     * No root trust anchors were provided.
     */
    public data object NoRootAnchors : VerifierBuilderError()
    /**
     * A provided CRL could not be parsed.
     */
    public data class InvalidCrl(public var value: CertRevocationListError) : VerifierBuilderError()

    public open fun fmt(f: StringBuilder) {
        when (this) {
            VerifierBuilderError.NoRootAnchors -> f.append("no root trust anchors were provided")
            is InvalidCrl -> {
                val (e) = this as InvalidCrl
                f.append("provided CRL could not be parsed: $e")
            }
        }
    }

    public companion object {
        public fun from(value: CertRevocationListError): VerifierBuilderError = VerifierBuilderError.InvalidCrl(value)
    }
}
