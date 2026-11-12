package io.github.kotlinmania.rustls.crypto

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
 *   they can activate the `custom-provider` feature to ensure its usage.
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
 * `custom-provider` can be activated to ensure your custom provider is used everywhere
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
 * For example, to override key loading in the config builder API,
 * start with the AWS-LC default provider and replace its key provider with
 * an HSM key loader. The loader implements [KeyProvider.loadPrivateKey] by
 * delegating to the hardware security module's private-key loading API.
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
 * ```text
 * $ cargo run --example client | head -3
 * Current ciphersuite: TLS13_CHACHA20_POLY1305_SHA256
 * HTTP/1.1 200 OK
 * Content-Type: text/html; charset=utf-8
 * Content-Length: 19899
 * ```
 *
 * [provider.example]: https://github.com/rustls/rustls/tree/main/provider-example/
 * [RustCrypto]: https://github.com/RustCrypto
 * [dalek.cryptography]: https://github.com/dalek-cryptography
 *
 * # FIPS-approved cryptography
 * The `fips` crate feature enables use of the `aws-lc-rs` crate in FIPS mode.
 *
 * You can verify the configuration at runtime by checking
 * [ServerConfig.fips]/[ClientConfig.fips] return `true`.
 */
public class CryptoProvider(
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
    /**
     * Returns `true` if this `CryptoProvider` is operating in FIPS mode.
     *
     * This covers only the cryptographic parts of FIPS approval.  There are
     * also TLS protocol-level recommendations made by NIST.  You should
     * prefer to call [ClientConfig.fips] or [ServerConfig.fips]
     * which take these into account.
     */
    public fun fips(): Boolean {
        val cipherSuites = this.cipherSuites
        val kxGroups = this.kxGroups
        val signatureVerificationAlgorithms = this.signatureVerificationAlgorithms
        val secureRandom = this.secureRandom
        val keyProvider = this.keyProvider
        return cipherSuites.all { cs -> cs.fips() } && kxGroups.all { kx -> kx.fips() } && signatureVerificationAlgorithms.fips() && secureRandom.fips() && keyProvider.fips()
    }

    public fun clone(): CryptoProvider =
        CryptoProvider(
            cipherSuites.map { it.clone() }.toList(),
            kxGroups.toList(),
            signatureVerificationAlgorithms.clone(),
            secureRandom,
            keyProvider,
        )
}
