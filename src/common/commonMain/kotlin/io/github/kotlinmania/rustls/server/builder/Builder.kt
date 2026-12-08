// port-lint: source server/builder.rs
package io.github.kotlinmania.rustls.server.builder

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.builder.ConfigBuilder
import io.github.kotlinmania.rustls.builder.WantsVerifier
import io.github.kotlinmania.rustls.compress.CompressionCache
import io.github.kotlinmania.rustls.compress.defaultCertCompressors
import io.github.kotlinmania.rustls.compress.defaultCertDecompressors
import io.github.kotlinmania.rustls.crypto.signer.CertifiedKey
import io.github.kotlinmania.rustls.crypto.signer.SingleCertAndKey
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.keylog.NoKeyLog
import io.github.kotlinmania.rustls.server.handy.NeverProducesTickets
import io.github.kotlinmania.rustls.server.handy.ServerSessionMemoryCache
import io.github.kotlinmania.rustls.server.serverconn.ResolvesServerCert
import io.github.kotlinmania.rustls.server.serverconn.ServerConfig
import io.github.kotlinmania.rustls.verify.ClientCertVerifier
import io.github.kotlinmania.rustls.verify.NoClientAuth
import io.github.kotlinmania.rustls.versions.EnabledVersions

/**
 * Choose how to verify client certificates.
 */
public fun ConfigBuilder<ServerConfig, WantsVerifier>.withClientCertVerifier(clientCertVerifier: ClientCertVerifier): ConfigBuilder<ServerConfig, WantsServerCert> = ConfigBuilder(state = WantsServerCert(versions = this.state.versions, verifier = clientCertVerifier), provider = this.provider, timeProvider = this.timeProvider, side = Unit)

/**
 * Disable client authentication.
 */
public fun ConfigBuilder<ServerConfig, WantsVerifier>.withNoClientAuth(): ConfigBuilder<ServerConfig, WantsServerCert> = this.withClientCertVerifier(NoClientAuth)

/**
 * A config builder state where the caller must supply how to provide a server certificate to
 * the connecting peer.
 *
 * For more information, see the [ConfigBuilder] documentation.
 */
public open class WantsServerCert(
    public var versions: EnabledVersions,
    public var verifier: ClientCertVerifier,
) {
    public open fun clone(): WantsServerCert = WantsServerCert(versions, verifier)

    public companion object
}

/**
 * Sets a single certificate chain and matching private key.  This
 * certificate and key is used for all subsequent connections,
 * irrespective of things like SNI hostname.
 *
 * Note that the end-entity certificate must have the
 * [Subject Alternative Name](https://tools.ietf.org/html/rfc6125#section-4.1)
 * extension to describe, e.g., the valid DNS name. The `commonName` field is
 * disregarded.
 *
 * `certChain` is a vector of DER-encoded certificates.
 * `keyDer` is a DER-encoded private key as PKCS#1, PKCS#8, or SEC1. The
 * `aws - lc - rs` and `ring` [`CryptoProvider`][CryptoProvider]s support
 * all three encodings, but other `CryptoProviders` may not.
 *
 * This function fails if `keyDer` is invalid, or if the
 * `SubjectPublicKeyInfo` from the private key does not match the public
 * key for the end-entity certificate from the `certChain`.
 */
public fun ConfigBuilder<ServerConfig, WantsServerCert>.withSingleCert(certChain: List<CertificateDer>, keyDer: PrivateKeyDer): Result<ServerConfig, Error> {
    val certifiedKey = when (val tryResult = CertifiedKey.fromDer(certChain, keyDer, this.cryptoProvider())) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerConfig, Error>(tryResult.errValue()) }
    return Result.Ok<ServerConfig, Error>(this.withCertResolver(SingleCertAndKey.from(certifiedKey)))
}

/**
 * Sets a single certificate chain, matching private key and optional OCSP
 * response.  This certificate and key is used for all
 * subsequent connections, irrespective of things like SNI hostname.
 *
 * `certChain` is a vector of DER-encoded certificates.
 * `keyDer` is a DER-encoded private key as PKCS#1, PKCS#8, or SEC1. The
 * `aws - lc - rs` and `ring` [`CryptoProvider`][CryptoProvider]s support
 * all three encodings, but other `CryptoProviders` may not.
 * `ocsp` is a DER-encoded OCSP response.  Ignored if zero length.
 *
 * This function fails if `keyDer` is invalid, or if the
 * `SubjectPublicKeyInfo` from the private key does not match the public
 * key for the end-entity certificate from the `certChain`.
 */
public fun ConfigBuilder<ServerConfig, WantsServerCert>.withSingleCertWithOcsp(certChain: List<CertificateDer>, keyDer: PrivateKeyDer, ocsp: List<UByte>): Result<ServerConfig, Error> {
    val certifiedKey = when (val tryResult = CertifiedKey.fromDer(certChain, keyDer, this.cryptoProvider())) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerConfig, Error>(tryResult.errValue()) }
    if (!ocsp.isEmpty()) {
        certifiedKey.ocsp = ocsp
    }
    return Result.Ok<ServerConfig, Error>(this.withCertResolver(SingleCertAndKey.from(certifiedKey)))
}

/**
 * Sets a custom [ResolvesServerCert].
 */
public fun ConfigBuilder<ServerConfig, WantsServerCert>.withCertResolver(certResolver: ResolvesServerCert): ServerConfig = ServerConfig(provider = this.provider, verifier = this.state.verifier, certResolver = certResolver, ignoreClientOrder = false, maxFragmentSize = null, sessionStorage = ServerSessionMemoryCache.new(256), ticketer = NeverProducesTickets(), alpnProtocols = mutableListOf(), versions = this.state.versions, keyLog = NoKeyLog(), enableSecretExtraction = false, maxEarlyDataSize = 0u, sendHalfRttData = false, sendTls13Tickets = 2, requireEms = false, timeProvider = this.timeProvider, certCompressors = defaultCertCompressors().toVec(), certCompressionCache = CompressionCache.default(), certDecompressors = defaultCertDecompressors().toVec())
