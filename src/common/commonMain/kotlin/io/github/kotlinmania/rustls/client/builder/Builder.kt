// port-lint: source client/builder.rs
package io.github.kotlinmania.rustls.client.builder

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.builder.ConfigBuilder
import io.github.kotlinmania.rustls.builder.WantsVerifier
import io.github.kotlinmania.rustls.builder.WantsVersions
import io.github.kotlinmania.rustls.client.clientconn.ClientConfig
import io.github.kotlinmania.rustls.client.clientconn.ResolvesClientCert
import io.github.kotlinmania.rustls.client.clientconn.Resumption
import io.github.kotlinmania.rustls.client.ech.EchMode
import io.github.kotlinmania.rustls.client.handy.FailResolveClientCert
import io.github.kotlinmania.rustls.compress.CompressionCache
import io.github.kotlinmania.rustls.compress.defaultCertCompressors
import io.github.kotlinmania.rustls.compress.defaultCertDecompressors
import io.github.kotlinmania.rustls.crypto.signer.CertifiedKey
import io.github.kotlinmania.rustls.crypto.signer.SingleCertAndKey
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.keylog.NoKeyLog
import io.github.kotlinmania.rustls.verify.ServerCertVerifier
import io.github.kotlinmania.rustls.versions.EnabledVersions
import io.github.kotlinmania.rustls.versions.TLS13
import io.github.kotlinmania.rustls.webpki.serververifier.WebPkiServerVerifier

/**
 * Enable Encrypted Client Hello (ECH) in the given mode.
 *
 * This implicitly selects TLS 1.3 as the only supported protocol version to meet the
 * requirement to support ECH.
 *
 * The `ClientConfig` that will be produced by this builder will be specific to the provided
 * [client.EchConfig] and may not be appropriate for all connections made by the program.
 * In this case the configuration should only be shared by connections intended for domains
 * that offer the provided [client.EchConfig] in their DNS zone.
 */
public fun ConfigBuilder<ClientConfig, WantsVersions>.withEch(mode: EchMode): Result<ConfigBuilder<ClientConfig, WantsVerifier>, Error> {
    val res = when (val tryResult = this.withProtocolVersions(listOf(TLS13))) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ConfigBuilder<ClientConfig, WantsVerifier>, Error>(tryResult.errValue()) }
    res.state.clientEchMode = mode
    return Result.Ok<ConfigBuilder<ClientConfig, WantsVerifier>, Error>(res)
}

/**
 * Choose how to verify server certificates.
 *
 * Using this function does not configure revocation.  If you wish to
 * configure revocation, instead use:
 *
 * ```diff
 * - .withRootCertificates(rootStore)
 * + .withWebpkiVerifier(
 * +   WebPkiServerVerifier.builderWithProvider(rootStore, cryptoProvider)
 * +   .withCrls(...)
 * +   .build()?
 * + )
 * ```
 */
public fun ConfigBuilder<ClientConfig, WantsVerifier>.withRootCertificates(rootStore: Any): ConfigBuilder<ClientConfig, WantsClientCert> {
    val algorithms = this.provider.signatureVerificationAlgorithms
    return this.withWebpkiVerifier(WebPkiServerVerifier.newWithoutRevocation(rootStore, algorithms).into())
}

/**
 * Choose how to verify server certificates using a webpki verifier.
 *
 * See [webpki.WebPkiServerVerifier.builder] and
 * [webpki.WebPkiServerVerifier.builderWithProvider] for more information.
 */
public fun ConfigBuilder<ClientConfig, WantsVerifier>.withWebpkiVerifier(verifier: WebPkiServerVerifier): ConfigBuilder<ClientConfig, WantsClientCert> = ConfigBuilder(state = WantsClientCert(versions = this.state.versions, verifier = verifier, clientEchMode = this.state.clientEchMode), provider = this.provider, timeProvider = this.timeProvider, side = Unit)

/**
 * Access configuration options whose use is dangerous and requires
 * extra care.
 */
public fun ConfigBuilder<ClientConfig, WantsVerifier>.dangerous(): DangerousClientConfigBuilder = DangerousClientConfigBuilder(cfg = this)

/**
 * Accessor for dangerous configuration options.
 */
public open class DangerousClientConfigBuilder internal constructor(
    cfgCtorArg: ConfigBuilder<ClientConfig, WantsVerifier>,
) {
    /**
     * The underlying ClientConfigBuilder
     */
    public var cfg: ConfigBuilder<ClientConfig, WantsVerifier> = cfgCtorArg
        internal set

    /**
     * Set a custom certificate verifier.
     */
    public open fun withCustomCertificateVerifier(verifier: ServerCertVerifier): ConfigBuilder<ClientConfig, WantsClientCert> = ConfigBuilder(state = WantsClientCert(versions = this.cfg.state.versions, verifier = verifier, clientEchMode = this.cfg.state.clientEchMode), provider = this.cfg.provider, timeProvider = this.cfg.timeProvider, side = Unit)

    public companion object {
        public operator fun invoke(
            cfg: ConfigBuilder<ClientConfig, WantsVerifier>,
        ): DangerousClientConfigBuilder = DangerousClientConfigBuilder(
            cfgCtorArg = cfg,
        )
    }
}

/**
 * A config builder state where the caller needs to supply whether and how to provide a client
 * certificate.
 *
 * For more information, see the [ConfigBuilder] documentation.
 */
public open class WantsClientCert(
    public var versions: EnabledVersions,
    public var verifier: ServerCertVerifier,
    public var clientEchMode: EchMode?,
) {
    public open fun clone(): WantsClientCert = WantsClientCert(versions, verifier, clientEchMode)

    public companion object
}

/**
 * Sets a single certificate chain and matching private key for use
 * in client authentication.
 *
 * `certChain` is a vector of DER-encoded certificates.
 * `keyDer` is a DER-encoded private key as PKCS#1, PKCS#8, or SEC1. The
 * `aws - lc - rs` and `ring` [`CryptoProvider`][CryptoProvider]s support
 * all three encodings, but other `CryptoProviders` may not.
 *
 * This function fails if `keyDer` is invalid.
 */
public fun ConfigBuilder<ClientConfig, WantsClientCert>.withClientAuthCert(certChain: List<CertificateDer>, keyDer: PrivateKeyDer): Result<ClientConfig, Error> {
    val certifiedKey = when (val tryResult = CertifiedKey.fromDer(certChain, keyDer, this.provider)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ClientConfig, Error>(tryResult.errValue()) }
    return Result.Ok<ClientConfig, Error>(this.withClientCertResolver(SingleCertAndKey.from(certifiedKey)))
}

/**
 * Do not support client auth.
 */
public fun ConfigBuilder<ClientConfig, WantsClientCert>.withNoClientAuth(): ClientConfig = this.withClientCertResolver(FailResolveClientCert())

/**
 * Sets a custom [ResolvesClientCert].
 */
public fun ConfigBuilder<ClientConfig, WantsClientCert>.withClientCertResolver(clientAuthCertResolver: ResolvesClientCert): ClientConfig = ClientConfig(provider = this.provider, alpnProtocols = mutableListOf(), resumption = Resumption.default(), maxFragmentSize = null, clientAuthCertResolver = clientAuthCertResolver, versions = this.state.versions, enableSni = true, verifier = this.state.verifier, keyLog = NoKeyLog(), enableSecretExtraction = false, enableEarlyData = false, requireEms = false, timeProvider = this.timeProvider, certCompressors = defaultCertCompressors().toVec(), certCompressionCache = CompressionCache.default(), certDecompressors = defaultCertDecompressors().toVec(), echMode = this.state.clientEchMode)
