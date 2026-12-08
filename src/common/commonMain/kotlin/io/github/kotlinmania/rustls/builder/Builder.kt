// port-lint: source builder.rs
package io.github.kotlinmania.rustls.builder

import io.github.kotlinmania.rustlang.core.fmt.DebugStruct
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.client.ech.EchMode
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.commonstate.State
import io.github.kotlinmania.rustls.crypto.CryptoProvider
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.msgs.handshake.ALL_KEY_EXCHANGE_ALGORITHMS
import io.github.kotlinmania.rustls.timeprovider.TimeProvider
import io.github.kotlinmania.rustls.versions.DEFAULT_VERSIONS
import io.github.kotlinmania.rustls.versions.EnabledVersions
import io.github.kotlinmania.rustls.versions.SupportedProtocolVersion

/**
 * A [builder] for [ServerConfig] or [ClientConfig] values.
 *
 * To get one of these, call [ServerConfig.builder] or [ClientConfig.builder].
 *
 * To build a config, you must make at least two decisions (in order):
 *
 * - How should this client or server verify certificates provided by its peer?
 * - What certificates should this client or server present to its peer?
 *
 * For settings besides these, see the fields of [ServerConfig] and [ClientConfig].
 *
 * The usual choice for protocol primitives is to call
 * [ClientConfig.builder]/[ServerConfig.builder]
 * which will use rustls' default cryptographic provider and safe defaults for ciphersuites and
 * supported protocol versions.
 *
 * ```kotlin
 * import rustls.ClientConfig
 * import rustls.ServerConfig
 * import rustls.crypto.awslcrs.defaultProvider
 *
 * run {
 *     defaultProvider().installDefault()
 *     ClientConfig.builder()
 *     ServerConfig.builder()
 * }
 * ```
 *
 * You may also override the choice of protocol versions:
 *
 * ```kotlin
 * import rustls.version.TLS13
 *
 * ServerConfig.builderWithProtocolVersions(listOf(TLS13))
 * // ...
 * ```
 *
 * Overriding the default cryptographic provider introduces a `Result` that must be unwrapped,
 * because the config builder checks for consistency of the choices made. For instance, it's an error to
 * configure only TLS 1.2 cipher suites while specifying that TLS 1.3 should be the only supported protocol
 * version.
 *
 * If you configure a smaller set of protocol primitives than the default, you may get a smaller binary,
 * since the code for the unused ones can be optimized away at link time.
 *
 * After choosing protocol primitives, you must choose (a) how to verify certificates and (b) what certificates
 * (if any) to send to the peer. The methods to do this are specific to whether you're building a ClientConfig
 * or a ServerConfig, as tracked by the [ConfigSide] type parameter on the various impls of ConfigBuilder.
 *
 * # ClientConfig certificate configuration
 *
 * For a client, _certificate verification_ must be configured either by calling one of:
 *  - [ConfigBuilder.withRootCertificates] or
 *  - [ConfigBuilder.dangerous] and [DangerousClientConfigBuilder.withCustomCertificateVerifier]
 *
 * Next, _certificate sending_ (also known as "client authentication", "mutual TLS", or "mTLS") must be configured
 * or disabled using one of:
 * - [ConfigBuilder.withNoClientAuth] - to not send client authentication (most common)
 * - [ConfigBuilder.withClientAuthCert] - to always send a specific certificate
 * - [ConfigBuilder.withClientCertResolver] - to send a certificate chosen dynamically
 *
 * For example:
 *
 * ```kotlin
 * ClientConfig.builder().withRootCertificates(rootCerts).withNoClientAuth()
 * ```
 *
 * # ServerConfig certificate configuration
 *
 * For a server, _certificate verification_ must be configured by calling one of:
 * - [ConfigBuilder.withNoClientAuth] - to not require client authentication (most common)
 * - [ConfigBuilder.withClientCertVerifier] - to use a custom verifier
 *
 * Next, _certificate sending_ must be configured by calling one of:
 * - [ConfigBuilder.withSingleCert] - to send a specific certificate
 * - [ConfigBuilder.withSingleCertWithOcsp] - to send a specific certificate, plus stapled OCSP
 * - [ConfigBuilder.withCertResolver] - to send a certificate chosen dynamically
 *
 * For example:
 *
 * ```kotlin
 * ServerConfig.builder().withNoClientAuth().withSingleCert(certs, privateKey).expect("bad certificate/key")
 * ```
 *
 * # Types
 *
 * ConfigBuilder uses the [typestate] pattern to ensure at compile time that each required
 * configuration item is provided exactly once. This is tracked in the `State` type parameter,
 * which can have these values:
 *
 * - [WantsVersions]
 * - [WantsVerifier]
 * - [WantsClientCert]
 * - [WantsServerCert]
 *
 * The other type parameter is `Side`, which is either `ServerConfig` or `ClientConfig`
 * depending on whether the ConfigBuilder was built with [ServerConfig.builder] or
 * [ClientConfig.builder].
 *
 * You won't need to write out either of these type parameters explicitly. If you write a
 * correct chain of configuration calls they will be used automatically. If you write an
 * incorrect chain of configuration calls you will get an error message from the compiler
 * mentioning some of these types.
 *
 * Additionally, ServerConfig and ClientConfig carry a private field containing a
 * [CryptoProvider], from [ClientConfig.builderWithProvider] or
 * [ServerConfig.builderWithProvider]. This determines which cryptographic backend
 * is used. The default is [the process-default provider](`CryptoProvider.getDefault`).
 *
 * [builder]: https://rust-unofficial.github.io/patterns/patterns/creational/builder.html
 * [typestate]: http://cliffle.com/blog/rust-typestate/
 * [ConfigBuilder.ClientConfig.WantsVerifier]: struct.ConfigBuilder.html#impl-3
 * [ConfigBuilder.ServerConfig.WantsVerifier]: struct.ConfigBuilder.html#impl-6
 */
public open class ConfigBuilder<Side : ConfigSide, State>(
    public var state: State,
    public var provider: CryptoProvider,
    public var timeProvider: TimeProvider,
    public var side: Unit,
) {
    public open fun clone(): ConfigBuilder<Side, State> = ConfigBuilder(state, provider, timeProvider, side)

    /**
     * Return the crypto provider used to construct this builder.
     */
    public open fun cryptoProvider(): CryptoProvider = this.provider

    public open fun fmt(f: StringBuilder) {
        val sideName = "ConfigBuilder"
        val (ty, _) = (sideName.let { s -> val idx = s.indexOf('<'); if (idx < 0) null else Pair(s.substring(0, idx), s.substring(idx + 1)) } ?: Pair(sideName, ""))
        val (_, name) = (ty.let { s -> val d = "::"; val idx = s.lastIndexOf(d); if (idx < 0) null else Pair(s.substring(0, idx), s.substring(idx + d.length)) } ?: Pair("", ty))
        DebugStruct(f, "ConfigBuilder<$name, _>").field("state", this.state).finish()
    }

    public companion object
}

/**
 * Config builder state where the caller must supply TLS protocol versions.
 *
 * For more information, see the [ConfigBuilder] documentation.
 */
public open class WantsVersions {
    public open fun clone(): WantsVersions = WantsVersions()

    public companion object
}

/**
 * Accept the default protocol versions: both TLS1.2 and TLS1.3 are enabled.
 */
public fun <S : ConfigSide> ConfigBuilder<S, WantsVersions>.withSafeDefaultProtocolVersions(): Result<ConfigBuilder<S, WantsVerifier>, Error> = this.withProtocolVersions(DEFAULT_VERSIONS)

/**
 * Use a specific set of protocol versions.
 */
public fun <S : ConfigSide> ConfigBuilder<S, WantsVersions>.withProtocolVersions(versions: List<SupportedProtocolVersion>): Result<ConfigBuilder<S, WantsVerifier>, Error> {
    var anyUsableSuite = false
    for (suite in this.provider.cipherSuites) {
        if (versions.contains(suite.version())) {
            anyUsableSuite = true
            break
        }
    }
    if (!anyUsableSuite) {
        return Result.Err<ConfigBuilder<S, WantsVerifier>, Error>(Error.General("no usable cipher suites configured".into()))
    }
    if (this.provider.kxGroups.isEmpty()) {
        return Result.Err<ConfigBuilder<S, WantsVerifier>, Error>(Error.General("no kx groups configured".into()))
    }
    // verifying cipher suites have matching kx groups
    val supportedKxAlgos = ArrayList(ALL_KEY_EXCHANGE_ALGORITHMS.len())
    for (group in this.provider.kxGroups.iter()) {
        val kx = group.name().keyExchangeAlgorithm()
        if (!supportedKxAlgos.contains(kx)) {
            supportedKxAlgos.add(kx)
        }
        // Small optimization. We don't need to go over other key exchange groups
        // if we already cover all supported key exchange algorithms
        if (supportedKxAlgos.size == ALL_KEY_EXCHANGE_ALGORITHMS.len()) {
            break
        }
    }
    for (cs in this.provider.cipherSuites.iter()) {
        val csKx = cs.keyExchangeAlgorithms()
        if (csKx.iter().any({ kx1 -> supportedKxAlgos.contains(kx1) })) {
            continue
        }
        val suiteName = cs.common().suite
        return Result.Err<ConfigBuilder<S, WantsVerifier>, Error>(Error.General("Ciphersuite $suiteName requires $csKx key exchange, but no $csKx-compatible key exchange groups were present in `CryptoProvider`'s `kx_groups` field"))
    }
    return Result.Ok<ConfigBuilder<S, WantsVerifier>, Error>(ConfigBuilder(state = WantsVerifier(versions = EnabledVersions.new(versions), clientEchMode = null), provider = this.provider, timeProvider = this.timeProvider, side = this.side))
}

/**
 * Config builder state where the caller must supply a verifier.
 *
 * For more information, see the [ConfigBuilder] documentation.
 */
public open class WantsVerifier(
    public var versions: EnabledVersions,
    public var clientEchMode: EchMode?,
) {
    public open fun clone(): WantsVerifier = WantsVerifier(versions, clientEchMode)

    public companion object
}

/**
 * Helper trait to abstract [ConfigBuilder] over building a [ClientConfig] or [ServerConfig].
 */
public interface ConfigSide
