package io.github.kotlinmania.rustls.crypto

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.crypto.ring.defaultProvider
import io.github.kotlinmania.rustls.msgs.enums.NamedGroup
import io.github.kotlinmania.rustls.suites.SupportedCipherSuite
import io.github.kotlinmania.rustls.webpki.verify.WebPkiSupportedAlgorithms

/**
 * Controls core cryptography used by rustls.
 *
 * This crate comes with two built-in options, provided as
 * `CryptoProvider` structures:
 *
 * - [crypto.awsLcRs.defaultProvider]: (behind the `awsLcRs` crate feature,
 *   which is enabled by default).  This provider uses the [aws-lc-rs](https://github.com/aws/aws-lc-rs)
 *   crate.  The `fips` crate feature makes this option use FIPS140-3-approved cryptography.
 * - [crypto.ring.defaultProvider]: (behind the `ring` crate feature, which
 *   is optional).  This provider uses the [*ring*](https://github.com/briansmith/ring)
 *   crate.
 *
 * This structure provides defaults. Everything in it can be overridden at
 * runtime by replacing field values as needed.
 *
 * # Using the per-process default `CryptoProvider`
 *
 * There is the concept of an implicit default provider, configured at run-time once in
 * a given process.
 *
 * It is used for functions like [ClientConfig.builder] and [ServerConfig.builder].
 *
 * The intention is that an application can specify the [CryptoProvider] they wish to use
 * once, and have that apply to the variety of places where their application does TLS
 * (which may be wrapped inside other libraries).
 * They should do this by calling [CryptoProvider.installDefault] early on.
 *
 * To achieve this goal:
 *
 * - _libraries_ should use [ClientConfig.builder]/[ServerConfig.builder]
 *   or otherwise rely on the [CryptoProvider.getDefault] provider.
 * - _applications_ should call [CryptoProvider.installDefault] early
 *   in their `fun main()`. If _applications_ uses a custom provider based on the one built-in,
 *   they can activate the `custom - provider` feature to ensure its usage.
 *
 * # Using a specific `CryptoProvider`
 *
 * Supply the provider when constructing your [ClientConfig] or [ServerConfig]:
 *
 * - [ClientConfig.builderWithProvider]
 * - [ServerConfig.builderWithProvider]
 *
 * When creating and configuring a webpki-backed client or server certificate verifier, a choice of
 * provider is also needed to start the configuration process:
 *
 * - [client.WebPkiServerVerifier.builderWithProvider]
 * - [server.WebPkiClientVerifier.builderWithProvider]
 *
 * If you install a custom provider and want to avoid any accidental use of a built-in provider, the feature
 * `custom - provider` can be activated to ensure your custom provider is used everywhere
 * and not a built-in one. This will disable any implicit use of a built-in provider.
 *
 * # Making a custom `CryptoProvider`
 *
 * Your goal will be to populate an instance of this `CryptoProvider` struct.
 *
 * ## Which elements are required?
 *
 * There is no requirement that the individual elements ([SupportedCipherSuite], [SupportedKxGroup],
 * [SigningKey], etc.) come from the same crate.  It is allowed and expected that uninteresting
 * elements would be delegated back to one of the default providers (statically) or a parent
 * provider (dynamically).
 *
 * For example, if we want to make a provider that just overrides key loading in the config builder
 * API (with [ConfigBuilder.withSingleCert], etc.), it might look like this:
 *
 * ```kotlin
 * import pkitypes.PrivateKeyDer
 * import sign.SigningKey
 *
 * open class HsmKeyLoader : rustls.crypto.KeyProvider {
 *     public open fun loadPrivateKey(keyDer: PrivateKeyDer): Result<SigningKey> {
 *         return loadPrivateKey(keyDer)
 *     }
 * }
 * fun provider(): rustls.crypto.CryptoProvider {
 *     return awslcrs.defaultProvider().copy(keyProvider = HsmKeyLoader())
 * }
 * ```
 *
 * ## References to the individual elements
 *
 * The elements are documented separately:
 *
 * - **Random** - see [crypto.SecureRandom.fill].
 * - **Cipher suites** - see [SupportedCipherSuite], [Tls12CipherSuite], and
 *   [Tls13CipherSuite].
 * - **Key exchange groups** - see [crypto.SupportedKxGroup].
 * - **Signature verification algorithms** - see [crypto.WebPkiSupportedAlgorithms].
 * - **Authentication key loading** - see [crypto.KeyProvider.loadPrivateKey] and
 *   [sign.SigningKey].
 *
 * # Example code
 *
 * See custom [provider.example] for a full client and server example that uses
 * cryptography from the [RustCrypto] and [dalek.cryptography] projects.
 *
 * ```kotlin
 * $ cargo run - - example client | head - 3 Current ciphersuite: TLS13_CHACHA20_POLY1305_SHA256 HTTP / 1.1 200 OK Content - Type: text / html; charset = utf - 8 Content - Length: 19899
 * ```
 *
 * [provider.example]: https://github.com/rustls/rustls/tree/main/provider-example/
 * [RustCrypto]: https://github.com/RustCrypto
 * [dalek.cryptography]: https://github.com/dalek-cryptography
 *
 * # FIPS-approved cryptography
 * The `fips` crate feature enables use of the `aws - lc - rs` crate in FIPS mode.
 *
 * You can verify the configuration at runtime by checking
 * [ServerConfig.fips]/[ClientConfig.fips] return `true`.
 */
public open class CryptoProvider(
    /**
     * List of supported ciphersuites, in preference order -- the first element
     * is the highest priority.
     *
     * The `SupportedCipherSuite` type carries both configuration and implementation.
     *
     * A valid `CryptoProvider` must ensure that all cipher suites are accompanied by at least
     * one matching key exchange group in [CryptoProvider.kxGroups].
     */
    public var cipherSuites: List<SupportedCipherSuite>,
    /**
     * List of supported key exchange groups, in preference order -- the
     * first element is the highest priority.
     *
     * The first element in this list is the _default key share algorithm_,
     * and in TLS1.3 a key share for it is sent in the client hello.
     *
     * The `SupportedKxGroup` type carries both configuration and implementation.
     */
    public var kxGroups: List<SupportedKxGroup>,
    /**
     * List of signature verification algorithms for use with webpki.
     *
     * These are used for both certificate chain verification and handshake signature verification.
     *
     * This is called by [ConfigBuilder.withRootCertificates],
     * [server.WebPkiClientVerifier.builderWithProvider] and
     * [client.WebPkiServerVerifier.builderWithProvider].
     */
    public var signatureVerificationAlgorithms: WebPkiSupportedAlgorithms,
    /**
     * Source of cryptographically secure random numbers.
     */
    public var secureRandom: SecureRandom,
    /**
     * Provider for loading private [SigningKey]s from [PrivateKeyDer].
     */
    public var keyProvider: KeyProvider,
) {
    public open fun clone(): CryptoProvider = CryptoProvider(cipherSuites, kxGroups, signatureVerificationAlgorithms, secureRandom, keyProvider)

    /**
     * Sets this `CryptoProvider` as the default for this process.
     *
     * This can be called successfully at most once in any process execution.
     *
     * Call this early in your process to configure which provider is used for
     * the provider.  The configuration should happen before any use of
     * [ClientConfig.builder] or [ServerConfig.builder].
     */
    public open fun installDefault(): Result<Unit, CryptoProvider> = installDefault(this)

    /**
     * Returns `true` if this `CryptoProvider` is operating in FIPS mode.
     *
     * This covers only the cryptographic parts of FIPS approval.  There are
     * also TLS protocol-level recommendations made by NIST.  You should
     * prefer to call [ClientConfig.fips] or [ServerConfig.fips]
     * which take these into account.
     */
    public open fun fips(): Boolean {
        val cipherSuites = this.cipherSuites
        val kxGroups = this.kxGroups
        val signatureVerificationAlgorithms = this.signatureVerificationAlgorithms
        val secureRandom = this.secureRandom
        val keyProvider = this.keyProvider
        return cipherSuites.all({ cs -> cs.fips() }) && kxGroups.all({ kx -> kx.fips() }) && signatureVerificationAlgorithms.fips() && secureRandom.fips() && keyProvider.fips()
    }

    public companion object {
        /**
         * Returns the default `CryptoProvider` for this process.
         *
         * This will be `None` if no default has been set yet.
         */
        public fun getDefault(): CryptoProvider? = getDefault()

        /**
         * An internal function that:
         *
         * - gets the pre-installed default, or
         * - installs one `fromCrateFeatures()`, or else
         * - panics about the need to call [CryptoProvider.installDefault]
         */
        public fun getDefaultOrInstallFromCrateFeatures(): CryptoProvider {
            when (val matchVal = CryptoProvider.getDefault()) {
                null -> {}
                else -> {
                    val provider = matchVal
                    return provider
                }
            }
            val provider1 = (CryptoProvider.fromCrateFeatures() ?: error("\nCould not automatically determine the process-level CryptoProvider from Rustls crate features.\nCall CryptoProvider::install_default() before this point to select a provider manually, or make sure exactly one of the 'aws-lc-rs' and 'ring' features is enabled.\nSee the documentation of the CryptoProvider type for more information.\n            "))
            // Ignore the error resulting from us losing a race, and accept the outcome.
            provider1.installDefault()
            return CryptoProvider.getDefault()!!
        }

        /**
         * Returns a provider named unambiguously by rustls crate features.
         *
         * This function returns `None` if the crate features are ambiguous (ie, specify two
         * providers), or specify no providers, or the feature `custom - provider` is activated.
         * In all cases the application should explicitly specify the provider to use
         * with [CryptoProvider.installDefault].
         */
        public fun fromCrateFeatures(): CryptoProvider? {
            run {
                return defaultProvider()
            }
            run {
                return io.github.kotlinmania.rustls.crypto.awslcrs.defaultProvider()
            }
            return null
        }
    }
}

/**
 * The result from [SupportedKxGroup.startAndComplete].
 */
public open class CompletedKeyExchange(
    /**
     * Which group was used.
     */
    public var group: NamedGroup,
    /**
     * Our key share (sometimes a public key).
     */
    public var pubKey: List<UByte>,
    /**
     * The computed shared secret.
     */
    public var secret: SharedSecret,
) {
    public companion object
}

/**
 * The result from [ActiveKeyExchange.complete] or [ActiveKeyExchange.completeHybridComponent].
 */
public open class SharedSecret(
    public var buf: List<UByte>,
    public var offset: Int,
) : AutoCloseable {
    override fun close() {
        this.drop()
    }

    /**
     * Returns the shared secret as a slice of bytes.
     */
    public open fun secretBytes(): List<UByte> = ((this.buf).subList(this.offset, (this.buf).size))

    /**
     * Removes leading zeros from `secretBytes()` by adjusting the `offset`.
     *
     * This function does not re-allocate.
     */
    public open fun stripLeadingZeros() {
        val start = run { val optRecv0 = (this.secretBytes().mapIndexed { index, item -> Pair(index, item) }.indexOf({ (i, x) -> x != 0 }).takeIf { it >= 0 })?.let({ (i, x) -> i }); val optDefault0 = this.secretBytes().size; optRecv0 ?: optDefault0 }
        this.offset += start
    }

    public open fun drop() {
        this.buf.zeroize()
    }

    public companion object {
        public fun from(source: List<UByte>): SharedSecret = SharedSecret(buf = source.toMutableList(), offset = 0)

        public fun fromVecUByte(buf: List<UByte>): SharedSecret = SharedSecret(buf = buf, offset = 0)
    }
}
