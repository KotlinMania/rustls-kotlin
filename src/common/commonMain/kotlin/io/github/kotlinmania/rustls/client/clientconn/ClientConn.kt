// port-lint: source client/client_conn.rs
package io.github.kotlinmania.rustls.client.clientconn

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.fmt.DebugStruct
import io.github.kotlinmania.rustlang.core.mem.replace
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.builder.ConfigBuilder
import io.github.kotlinmania.rustls.builder.WantsVerifier
import io.github.kotlinmania.rustls.builder.WantsVersions
import io.github.kotlinmania.rustls.client.ech.EchMode
import io.github.kotlinmania.rustls.client.ech.EchStatus
import io.github.kotlinmania.rustls.client.handy.ClientSessionMemoryCache
import io.github.kotlinmania.rustls.client.handy.NoClientSessionStorage
import io.github.kotlinmania.rustls.client.hs.ClientContext
import io.github.kotlinmania.rustls.client.hs.ClientHelloInput
import io.github.kotlinmania.rustls.client.verify.ServerCertVerifier
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.Protocol
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.compress.CertCompressor
import io.github.kotlinmania.rustls.compress.CertDecompressor
import io.github.kotlinmania.rustls.compress.CompressionCache
import io.github.kotlinmania.rustls.conn.Connection
import io.github.kotlinmania.rustls.conn.Connection.*
import io.github.kotlinmania.rustls.conn.ConnectionCommon
import io.github.kotlinmania.rustls.conn.ConnectionCore
import io.github.kotlinmania.rustls.conn.SideData
import io.github.kotlinmania.rustls.conn.UnbufferedConnectionCommon
import io.github.kotlinmania.rustls.conn.kernel.KernelConnection
import io.github.kotlinmania.rustls.conn.unbuffered.EncryptError
import io.github.kotlinmania.rustls.conn.unbuffered.TransmitTlsData
import io.github.kotlinmania.rustls.crypto.CryptoProvider
import io.github.kotlinmania.rustls.crypto.SupportedKxGroup
import io.github.kotlinmania.rustls.crypto.hmac.CertifiedKey
import io.github.kotlinmania.rustls.enums.CipherSuite
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.keylog.KeyLog
import io.github.kotlinmania.rustls.msgs.enums.NamedGroup
import io.github.kotlinmania.rustls.msgs.handshake.ClientExtensionsInput
import io.github.kotlinmania.rustls.msgs.persist.Tls12ClientSessionValue
import io.github.kotlinmania.rustls.msgs.persist.Tls13ClientSessionValue
import io.github.kotlinmania.rustls.suites.ExtractedSecrets
import io.github.kotlinmania.rustls.suites.SupportedCipherSuite
import io.github.kotlinmania.rustls.timeprovider.DefaultTimeProvider
import io.github.kotlinmania.rustls.timeprovider.TimeProvider
import io.github.kotlinmania.rustls.versions.DEFAULT_VERSIONS
import io.github.kotlinmania.rustls.versions.EnabledVersions
import io.github.kotlinmania.rustls.versions.SupportedProtocolVersion

/**
 * A trait for the ability to store client session data, so that sessions
 * can be resumed in future connections.
 *
 * Generally all data in this interface should be treated as
 * **highly sensitive**, containing enough key material to break all security
 * of the corresponding session.
 *
 * `set_`, `insert_`, `remove_` and `take_` operations are mutating; this isn't
 * expressed in the type system to allow implementations freedom in
 * how to achieve interior mutability.  `Mutex` is a common choice.
 */
public interface ClientSessionStore {
    /**
     * Remember what `NamedGroup` the given server chose.
     */
    public fun setKxHint(serverName: ServerName, group: NamedGroup)

    /**
     * This should return the value most recently passed to `setKxHint`
     * for the given `serverName`.
     *
     * If `None` is returned, the caller chooses the first configured group,
     * and an extra round trip might happen if that choice is unsatisfactory
     * to the server.
     */
    public fun kxHint(serverName: ServerName): NamedGroup?

    /**
     * Remember a TLS1.2 session.
     *
     * At most one of these can be remembered at a time, per `serverName`.
     */
    public fun setTls12Session(serverName: ServerName, value: Tls12ClientSessionValue)

    /**
     * Get the most recently saved TLS1.2 session for `serverName` provided to `setTls12Session`.
     */
    public fun tls12Session(serverName: ServerName): Tls12ClientSessionValue?

    /**
     * Remove and forget any saved TLS1.2 session for `serverName`.
     */
    public fun removeTls12Session(serverName: ServerName)

    /**
     * Remember a TLS1.3 ticket that might be retrieved later from `takeTls13Ticket`, allowing
     * resumption of this session.
     *
     * This can be called multiple times for a given session, allowing multiple independent tickets
     * to be valid at once.  The number of times this is called is controlled by the server, so
     * implementations of this trait should apply a reasonable bound of how many items are stored
     * simultaneously.
     */
    public fun insertTls13Ticket(serverName: ServerName, value: Tls13ClientSessionValue)

    /**
     * Return a TLS1.3 ticket previously provided to `addTls13Ticket`.
     *
     * Implementations of this trait must return each value provided to `addTls13Ticket` _at most once_.
     */
    public fun takeTls13Ticket(serverName: ServerName): Tls13ClientSessionValue?
}

/**
 * A trait for the ability to choose a certificate chain and
 * private key for the purposes of client authentication.
 */
public interface ResolvesClientCert {
    /**
     * Resolve a client certificate chain/private key to use as the client's
     * identity.
     *
     * `rootHintSubjects` is an optional list of certificate authority
     * subject distinguished names that the client can use to help
     * decide on a client certificate the server is likely to accept. If
     * the list is empty, the client should send whatever certificate it
     * has. The hints are expected to be DER-encoded X.500 distinguished names,
     * per [RFC 5280 A.1]. See [DistinguishedName] for more information
     * on decoding with external crates like `x509 - parser`.
     *
     * `sigschemes` is the list of the [SignatureScheme]s the server
     * supports.
     *
     * Return `None` to continue the handshake without any client
     * authentication.  The server may reject the handshake later
     * if it requires authentication.
     *
     * [RFC 5280 A.1]: https://www.rfc-editor.org/rfc/rfc5280#appendix-A.1
     */
    public fun resolve(rootHintSubjects: List<List<UByte>>, sigschemes: List<SignatureScheme>): CertifiedKey?

    /**
     * Return true if the client only supports raw public keys.
     *
     * See [RFC 7250](https://www.rfc-editor.org/rfc/rfc7250).
     */
    public fun onlyRawPublicKeys(): Boolean = false

    /**
     * Return true if any certificates at all are available.
     */
    public fun hasCerts(): Boolean
}

/**
 * Common configuration for (typically) all connections made by a program.
 *
 * Making one of these is cheap, though one of the inputs may be expensive: gathering trust roots
 * from the operating system to add to the [RootCertStore] passed to `withRootCertificates()`
 * (the rustls-native-certs crate is often used for this) may take on the order of a few hundred
 * milliseconds.
 *
 * These must be created via the [ClientConfig.builder] or [ClientConfig.builderWithProvider]
 * function.
 *
 * Note that using [ConfigBuilder.ClientConfig.WantsVersions.withEch] will produce a common
 * configuration specific to the provided [client.EchConfig] that may not be appropriate
 * for all connections made by the program. In this case the configuration should only be shared
 * by connections intended for domains that offer the provided [client.EchConfig] in
 * their DNS zone.
 *
 * # Defaults
 *
 * * [ClientConfig.maxFragmentSize]: the default is `None` (meaning 16kB).
 * * [ClientConfig.resumption]: supports resumption with up to 256 server names, using session
 *   ids or tickets, with a max of eight tickets per server.
 * * [ClientConfig.alpnProtocols]: the default is empty -- no ALPN protocol is negotiated.
 * * [ClientConfig.keyLog]: key material is not logged.
 * * [ClientConfig.certDecompressors]: depends on the crate features, see [compress.defaultCertDecompressors].
 * * [ClientConfig.certCompressors]: depends on the crate features, see [compress.defaultCertCompressors].
 * * [ClientConfig.certCompressionCache]: caches the most recently used 4 compressions
 */
public open class ClientConfig(
    /**
     * Which ALPN protocols we include in our client hello.
     * If empty, no ALPN extension is sent.
     */
    public var alpnProtocols: List<List<UByte>>,
    /**
     * How and when the client can resume a previous session.
     *
     * # Sharing `resumption` between `ClientConfig`s
     * In a program using many `ClientConfig`s it may improve resumption rates
     * (which has a significant impact on connection performance) if those
     * configs share a single `Resumption`.
     *
     * However, resumption is only allowed between two `ClientConfig`s if their
     * `clientAuthCertResolver` (ie, potential client authentication credentials)
     * and `verifier` (ie, server certificate verification settings) are
     * the same (according to `Arc.ptrEq`).
     *
     * To illustrate, imagine two `ClientConfig`s `A` and `B`.  `A` fully validates
     * the server certificate, `B` does not.  If `A` and `B` shared a resumption store,
     * it would be possible for a session originated by `B` to be inserted into the
     * store, and then resumed by `A`.  This would give a false impression to the user
     * of `A` that the server certificate is fully validated.
     */
    public var resumption: Resumption,
    /**
     * The maximum size of plaintext input to be emitted in a single TLS record.
     * A value of None is equivalent to the [TLS maximum] of 16 kB.
     *
     * rustls enforces an arbitrary minimum of 32 bytes for this field.
     * Out of range values are reported as errors from [ClientConnection.new].
     *
     * Setting this value to a little less than the TCP MSS may improve latency
     * for stream-y workloads.
     *
     * [TLS maximum]: https://datatracker.ietf.org/doc/html/rfc8446#section-5.1
     */
    public var maxFragmentSize: Int?,
    /**
     * How to decide what client auth certificate/keys to use.
     */
    public var clientAuthCertResolver: ResolvesClientCert,
    /**
     * Whether to send the Server Name Indication (SNI) extension
     * during the client handshake.
     *
     * The default is true.
     */
    public var enableSni: Boolean,
    /**
     * How to output key material for debugging.  The default
     * does nothing.
     */
    public var keyLog: KeyLog,
    /**
     * Allows traffic secrets to be extracted after the handshake,
     * e.g. for kTLS setup.
     */
    public var enableSecretExtraction: Boolean,
    /**
     * Whether to send data on the first flight ("early data") in
     * TLS 1.3 handshakes.
     *
     * The default is false.
     */
    public var enableEarlyData: Boolean,
    /**
     * If set to `true`, requires the server to support the extended
     * master secret extraction method defined in [RFC 7627].
     *
     * The default is `true` if the `fips` crate feature is enabled,
     * `false` otherwise.
     *
     * It must be set to `true` to meet FIPS requirement mentioned in section
     * **D.Q Transition of the TLS 1.2 KDF to Support the Extended Master
     * Secret** from [FIPS 140-3 IG.pdf].
     *
     * [RFC 7627]: https://datatracker.ietf.org/doc/html/rfc7627
     * [FIPS 140-3 IG.pdf]: https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf
     */
    public var requireEms: Boolean,
    /**
     * Provides the current system time
     */
    public var timeProvider: TimeProvider,
    /**
     * Source of randomness and other crypto.
     */
    public var provider: CryptoProvider,
    /**
     * Supported versions, in no particular order.  The default
     * is all supported versions.
     */
    public var versions: EnabledVersions,
    /**
     * How to verify the server certificate chain.
     */
    public var verifier: ServerCertVerifier,
    /**
     * How to decompress the server's certificate chain.
     *
     * If this is non-empty, the [RFC8779] certificate compression
     * extension is offered, and any compressed certificates are
     * transparently decompressed during the handshake.
     *
     * This only applies to TLS1.3 connections.  It is ignored for
     * TLS1.2 connections.
     *
     * [RFC8779]: https://datatracker.ietf.org/doc/rfc8879/
     */
    public var certDecompressors: List<CertDecompressor>,
    /**
     * How to compress the client's certificate chain.
     *
     * If a server supports this extension, and advertises support
     * for one of the compression algorithms included here, the
     * client certificate will be compressed according to [RFC8779].
     *
     * This only applies to TLS1.3 connections.  It is ignored for
     * TLS1.2 connections.
     *
     * [RFC8779]: https://datatracker.ietf.org/doc/rfc8879/
     */
    public var certCompressors: List<CertCompressor>,
    /**
     * Caching for compressed certificates.
     *
     * This is optional: [compress.CompressionCache.Disabled] gives
     * a cache that does no caching.
     */
    public var certCompressionCache: CompressionCache,
    /**
     * How to offer Encrypted Client Hello (ECH). The default is to not offer ECH.
     */
    public var echMode: EchMode?,
) {
    public open fun clone(): ClientConfig = ClientConfig(alpnProtocols, resumption, maxFragmentSize, clientAuthCertResolver, enableSni, keyLog, enableSecretExtraction, enableEarlyData, requireEms, timeProvider, provider, versions, verifier, certDecompressors, certCompressors, certCompressionCache, echMode)

    /**
     * Return true if connections made with this `ClientConfig` will
     * operate in FIPS mode.
     *
     * This is different from [CryptoProvider.fips]: [CryptoProvider.fips]
     * is concerned only with cryptography, whereas this _also_ covers TLS-level
     * configuration that NIST recommends, as well as ECH HPKE suites if applicable.
     */
    public open fun fips(): Boolean {
        var isFips = this.provider.fips()
        isFips = isFips && this.requireEms
        when (val matchVal = this.echMode) {
            null -> {}
            else -> {
                val echMode = matchVal
                isFips = isFips && echMode.fips()
            }
        }
        return isFips
    }

    /**
     * Return the crypto provider used to construct this client configuration.
     */
    public open fun cryptoProvider(): CryptoProvider = this.provider

    /**
     * Access configuration options whose use is dangerous and requires
     * extra care.
     */
    public open fun dangerous(): DangerousClientConfig = DangerousClientConfig(cfg = this)

    public open fun needsKeyShare(): Boolean = this.supportsVersion(ProtocolVersion.Tlsv13)

    /**
     * We support a given TLS version if it's quoted in the configured
     * versions *and* at least one ciphersuite for this version is
     * also configured.
     */
    public open fun supportsVersion(v: ProtocolVersion): Boolean = this.versions.contains(v) && this.provider.cipherSuites.iter().any({ cs -> cs.version().version == v })

    public open fun supportsProtocol(proto: Protocol): Boolean = this.provider.cipherSuites.iter().any({ cs -> cs.usableForProtocol(proto) })

    public open fun findCipherSuite(suite: CipherSuite): SupportedCipherSuite? = this.provider.cipherSuites.iter().copied().indexOf({ scs -> scs.suite() == suite }).takeIf { it >= 0 }

    public open fun findKxGroup(group: NamedGroup, version: ProtocolVersion): SupportedKxGroup? = this.provider.kxGroups.iter().copied().indexOf({ skxg -> skxg.usableForVersion(version) && skxg.name() == group }).takeIf { it >= 0 }

    public open fun currentTime(): Result<UnixTime, Error> = this.timeProvider.currentTime().okOr(Error.FailedToGetCurrentTime)

    public companion object {
        /**
         * Create a builder for a client configuration with
         * [the process-default `CryptoProvider`][CryptoProvider#using-the-per-process-default-cryptoprovider]
         * and safe protocol version defaults.
         *
         * For more information, see the [ConfigBuilder] documentation.
         */
        public fun builder(): ConfigBuilder<ClientConfig, WantsVerifier> = ClientConfig.builderWithProtocolVersions(DEFAULT_VERSIONS)

        /**
         * Create a builder for a client configuration with
         * [the process-default `CryptoProvider`][CryptoProvider#using-the-per-process-default-cryptoprovider]
         * and the provided protocol versions.
         *
         * Panics if
         * - the supported versions are not compatible with the provider (eg.
         *   the combination of ciphersuites supported by the provider and supported
         *   versions lead to zero cipher suites being usable),
         * - if a `CryptoProvider` cannot be resolved using a combination of
         *   the crate features and process default.
         *
         * For more information, see the [ConfigBuilder] documentation.
         */
        public fun builderWithProtocolVersions(versions: List<SupportedProtocolVersion>): ConfigBuilder<ClientConfig, WantsVerifier> {
            // Safety assumptions:
            // 1. that the provider has been installed (explicitly or implicitly)
            // 2. that the process-level default provider is usable with the supplied protocol versions.
            return ClientConfig.builderWithProvider(CryptoProvider.getDefaultOrInstallFromCrateFeatures().clone()).withProtocolVersions(versions).unwrap()
        }

        /**
         * Create a builder for a client configuration with a specific [CryptoProvider].
         *
         * This will use the provider's configured ciphersuites. You must additionally choose
         * which protocol versions to enable, using `withProtocolVersions` or
         * `withSafeDefaultProtocolVersions` and handling the `Result` in case a protocol
         * version is not supported by the provider's ciphersuites.
         *
         * For more information, see the [ConfigBuilder] documentation.
         */
        public fun builderWithProvider(provider: CryptoProvider): ConfigBuilder<ClientConfig, WantsVersions> = ConfigBuilder(state = WantsVersions(), provider = provider, timeProvider = DefaultTimeProvider, side = Unit)

        /**
         * Create a builder for a client configuration with no default implementation details.
         *
         * This API must be used by `noStd` users.
         *
         * You must provide a specific [TimeProvider].
         *
         * You must provide a specific [CryptoProvider].
         *
         * This will use the provider's configured ciphersuites. You must additionally choose
         * which protocol versions to enable, using `withProtocolVersions` or
         * `withSafeDefaultProtocolVersions` and handling the `Result` in case a protocol
         * version is not supported by the provider's ciphersuites.
         *
         * For more information, see the [ConfigBuilder] documentation.
         */
        public fun builderWithDetails(provider: CryptoProvider, timeProvider: TimeProvider): ConfigBuilder<ClientConfig, WantsVersions> = ConfigBuilder(state = WantsVersions(), provider = provider, timeProvider = timeProvider, side = Unit)
    }
}

/**
 * Configuration for how/when a client is allowed to resume a previous session.
 */
public open class Resumption(
    /**
     * How we store session data or tickets. The default is to use an in-memory
     * [handy.ClientSessionMemoryCache].
     */
    public var store: ClientSessionStore,
    /**
     * What mechanism is used for resuming a TLS 1.2 session.
     */
    public var tls12Resumption: Tls12Resumption,
) {
    public open fun clone(): Resumption = Resumption(store, tls12Resumption)

    /**
     * Configure whether TLS 1.2 sessions may be resumed, and by what mechanism.
     *
     * This is meaningless if you've disabled resumption entirely, which is the case in `no - std`
     * contexts.
     */
    public open fun tls12Resumption(tls12: Tls12Resumption): Resumption {
        this.tls12Resumption = tls12
        return this
    }

    public companion object {
        /**
         * Create a new `Resumption` that stores data for the given number of sessions in memory.
         *
         * This is the default `Resumption` choice, and enables resuming a TLS 1.2 session with
         * a session id or RFC 5077 ticket.
         */
        public fun inMemorySessions(num: Int): Resumption = Resumption(store = ClientSessionMemoryCache.new(num), tls12Resumption = Tls12Resumption.SessionIdOrTickets)

        /**
         * Use a custom [ClientSessionStore] implementation to store sessions.
         *
         * By default, enables resuming a TLS 1.2 session with a session id or RFC 5077 ticket.
         */
        public fun store(store: ClientSessionStore): Resumption = Resumption(store = store, tls12Resumption = Tls12Resumption.SessionIdOrTickets)

        /**
         * Disable all use of session resumption.
         */
        public fun disabled(): Resumption = Resumption(store = NoClientSessionStorage, tls12Resumption = Tls12Resumption.Disabled)

        /**
         * Create an in-memory session store resumption with up to 256 server names, allowing
         * a TLS 1.2 session to resume with a session id or RFC 5077 ticket.
         */
        public fun default(): Resumption {
            val ret = Resumption.inMemorySessions(256)
            return ret
        }
    }
}

/**
 * What mechanisms to support for resuming a TLS 1.2 session.
 */
public sealed class Tls12Resumption {
    /**
     * Disable 1.2 resumption.
     */
    public data object Disabled : Tls12Resumption()
    /**
     * Support 1.2 resumption using session ids only.
     */
    public data object SessionIdOnly : Tls12Resumption()
    /**
     * Support 1.2 resumption using session ids or RFC 5077 tickets.
     *
     * See[^1] for why you might like to disable RFC 5077 by instead choosing the `SessionIdOnly`
     * option. Note that TLS 1.3 tickets do not have those issues.
     *
     * [^1]: <https://words.filippo.io/we-need-to-talk-about-session-tickets/>
     */
    public data object SessionIdOrTickets : Tls12Resumption()

    public fun rustEquals(other: Tls12Resumption): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
        Disabled -> 0
        SessionIdOnly -> 1
        SessionIdOrTickets -> 2
        }

    public fun toByte(): Byte = kmDiscriminant().toByte()

    public fun toUByte(): UByte = kmDiscriminant().toUByte()

    public fun toShort(): Short = kmDiscriminant().toShort()

    public fun toUShort(): UShort = kmDiscriminant().toUShort()

    public fun toInt(): Int = kmDiscriminant()

    public fun toUInt(): UInt = kmDiscriminant().toUInt()

    public fun toLong(): Long = kmDiscriminant().toLong()

    public fun toULong(): ULong = kmDiscriminant().toULong()
}

/**
 * Accessor for dangerous configuration options.
 */
public open class DangerousClientConfig(
    /**
     * The underlying ClientConfig
     */
    public var cfg: ClientConfig,
) {
    /**
     * Overrides the default `ServerCertVerifier` with something else.
     */
    public open fun setCertificateVerifier(verifier: ServerCertVerifier) {
        this.cfg.verifier = verifier
    }

    public companion object
}

public sealed class EarlyDataState {
    public data object Disabled : EarlyDataState()
    public data object Ready : EarlyDataState()
    public data object Accepted : EarlyDataState()
    public data object AcceptedFinished : EarlyDataState()
    public data object Rejected : EarlyDataState()

    public fun rustEquals(other: EarlyDataState): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
        Disabled -> 0
        Ready -> 1
        Accepted -> 2
        AcceptedFinished -> 3
        Rejected -> 4
        }

    public fun toByte(): Byte = kmDiscriminant().toByte()

    public fun toUByte(): UByte = kmDiscriminant().toUByte()

    public fun toShort(): Short = kmDiscriminant().toShort()

    public fun toUShort(): UShort = kmDiscriminant().toUShort()

    public fun toInt(): Int = kmDiscriminant()

    public fun toUInt(): UInt = kmDiscriminant().toUInt()

    public fun toLong(): Long = kmDiscriminant().toLong()

    public fun toULong(): ULong = kmDiscriminant().toULong()
}

public open class EarlyData(
    public var state: EarlyDataState,
    public var left: Int,
) {
    public open fun isEnabled(): Boolean =
        when (this.state) {
            EarlyDataState.Ready, EarlyDataState.Accepted -> true
            else -> false
        }

    public open fun isAccepted(): Boolean =
        when (this.state) {
            EarlyDataState.Accepted, EarlyDataState.AcceptedFinished -> true
            else -> false
        }

    public open fun enable(maxData: Int) {
        check(this.state == EarlyDataState.Disabled)
        this.state = EarlyDataState.Ready
        this.left = maxData
    }

    public open fun rejected() {
        this.state = EarlyDataState.Rejected
    }

    public open fun accepted() {
        check(this.state == EarlyDataState.Ready)
        this.state = EarlyDataState.Accepted
    }

    public open fun finished() {
        this.state = when (this.state) {
            EarlyDataState.Accepted -> EarlyDataState.AcceptedFinished
            else -> error("bad EarlyData state")
        }
    }

    public open fun checkWriteOpt(sz: Int): Int? =
        when (this.state) {
            EarlyDataState.Disabled -> error("unreachable")
            EarlyDataState.Ready, EarlyDataState.Accepted -> {
                val take =
                    if (this.left < sz) {
                        replace(this.left, 0)
                    } else {
                        this.left -= sz
                        sz
                    }
                take
            }
            EarlyDataState.Rejected, EarlyDataState.AcceptedFinished -> null
        }

    public companion object {
        public fun new(): EarlyData = EarlyData(left = 0, state = EarlyDataState.Disabled)
    }
}

/**
 * Note that implements io.Write and dispatches to `writeEarlyData`.
 */
public open class WriteEarlyData(
    public var sess: ClientConnection,
) : Write<WriteEarlyData> {
    /**
     * How many bytes you may send.  Writes will become short
     * once this reaches zero.
     */
    public open fun bytesLeft(): Int = this.sess.inner.core.data.earlyData.bytesLeft()

    public override fun write(buf: List<UByte>): Result<Int, io.github.kotlinmania.rustlang.core.error.Error> = this.sess.writeEarlyData(buf)

    public override fun flush(): Result<Unit, io.github.kotlinmania.rustlang.core.error.Error> = Result.Ok<Unit, io.github.kotlinmania.rustlang.core.error.Error>(Unit)

    public companion object {
        public fun new(sess: ClientConnection): WriteEarlyData = WriteEarlyData(sess = sess)
    }
}

public fun EarlyData.checkWrite(sz: Int): Result<Int, io.github.kotlinmania.rustlang.core.error.Error> = (this.checkWriteOpt(sz)?.let { Result.Ok<Int, io.github.kotlinmania.rustlang.core.error.Error>(it) } ?: Result.Err<Int, io.github.kotlinmania.rustlang.core.error.Error>(io.github.kotlinmania.rustlang.core.error.Error.from(ErrorKind.InvalidInput)))

public fun EarlyData.bytesLeft(): Int = this.left

/**
 * This represents a single TLS client connection.
 */
public open class ClientConnection internal constructor(
    innerCtorArg: ConnectionCommon<ClientConnectionData>,
) {
    public var inner: ConnectionCommon<ClientConnectionData> = innerCtorArg
        internal set

    public open fun fmt(f: StringBuilder) {
        DebugStruct(f, "ClientConnection").finish()
    }

    /**
     * Returns an `io.Write` implementer you can write bytes to
     * to send TLS1.3 early data (a.k.a. "0-RTT data") to the server.
     *
     * This returns None in many circumstances when the capability to
     * send early data is not available, including but not limited to:
     *
     * - The server hasn't been talked to previously.
     * - The server does not support resumption.
     * - The server does not support early data.
     * - The resumption data for the server has expired.
     *
     * The server specifies a maximum amount of early data.  You can
     * learn this limit through the returned object, and writes through
     * it will process only this many bytes.
     *
     * The server can choose not to accept any sent early data --
     * in this case the data is lost but the connection continues.  You
     * can tell this happened using `isEarlyDataAccepted`.
     */
    public open fun earlyData(): WriteEarlyData? =
        if (this.inner.core.data.earlyData.isEnabled()) {
            WriteEarlyData.new(this)
        } else {
            null
        }

    /**
     * Returns True if the server signalled it will process early data.
     *
     * If you sent early data and this returns false at the end of the
     * handshake then the server will not process the data.  This
     * is not an error, but you may wish to resend the data.
     */
    public open fun isEarlyDataAccepted(): Boolean = this.inner.core.isEarlyDataAccepted()

    /**
     * Extract secrets, so they can be used when configuring kTLS, for example.
     * Should be used with care as it exposes secret key material.
     */
    public open fun dangerousExtractSecrets(): Result<ExtractedSecrets, Error> = this.inner.dangerousExtractSecrets()

    /**
     * Return the connection's Encrypted Client Hello (ECH) status.
     */
    public open fun echStatus(): EchStatus = this.inner.core.data.echStatus

    /**
     * Returns the number of TLS1.3 tickets that have been received.
     */
    public open fun tls13TicketsReceived(): UInt = this.inner.tls13TicketsReceived

    /**
     * Return true if the connection was made with a `ClientConfig` that is FIPS compatible.
     *
     * This is different from [crypto.CryptoProvider.fips]:
     * it is concerned only with cryptography, whereas this _also_ covers TLS-level
     * configuration that NIST recommends, as well as ECH HPKE suites if applicable.
     */
    public open fun fips(): Boolean = this.inner.core.commonState.fips

    public open fun writeEarlyData(data: List<UByte>): Result<Int, io.github.kotlinmania.rustlang.core.error.Error> =
        this.inner.core.data.earlyData.checkWrite(data.size).map({ sz ->
            this.inner.sendEarlyPlaintext(((data).subList(0, sz)))
        })

    public open fun deref(): ConnectionCommon<ClientConnectionData> = this.inner

    public open fun derefMut(): ConnectionCommon<ClientConnectionData> = this.inner

    public companion object {
        public operator fun invoke(
            inner: ConnectionCommon<ClientConnectionData>,
        ): ClientConnection = ClientConnection(
            innerCtorArg = inner,
        )

        /**
         * Make a new ClientConnection.  `config` controls how
         * we behave in the TLS protocol, `name` is the
         * name of the server we want to talk to.
         */
        public fun new(config: ClientConfig, name: ServerName): Result<ClientConnection, Error> = ClientConnection.newWithAlpn(config.clone(), name, config.alpnProtocols.toMutableList())

        /**
         * Make a new ClientConnection with custom ALPN protocols.
         */
        public fun newWithAlpn(config: ClientConfig, name: ServerName, alpnProtocols: List<List<UByte>>): Result<ClientConnection, Error> {
            return Result.Ok<ClientConnection, Error>(ClientConnection(inner = ConnectionCommon.from(when (val tryResult = ConnectionCore.forClient(config, name, ClientExtensionsInput.fromAlpn(alpnProtocols), Protocol.Tcp)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ClientConnection, Error>(tryResult.errValue()) })))
        }

        public fun tryFrom(value: Connection): Result<ClientConnection, Unit> =
            when (value) {
                is Client -> {
                    val (conn) = value
                    Result.Ok<ClientConnection, Unit>(conn)
                }
                is Server -> Result.Err<ClientConnection, Unit>(Unit)
            }
    }
}

public fun fromConnection(conn: ClientConnection): Connection = Connection.Client(conn)

public fun ConnectionCore.Companion.forClient(config: ClientConfig, name: ServerName, extraExts: ClientExtensionsInput, proto: Protocol): Result<ConnectionCore<ClientConnectionData>, Error> {
    val commonState = CommonState.new(Side.Client)
    when (val tryResult = commonState.setMaxFragmentSize(config.maxFragmentSize)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ConnectionCore<ClientConnectionData>, Error>(tryResult.errValue()) }
    commonState.protocol = proto
    commonState.enableSecretExtraction = config.enableSecretExtraction
    commonState.fips = config.fips()
    var data = ClientConnectionData.new()
    val cx = ClientContext(common = commonState, data = data, sendablePlaintext = null)
    val input = when (val tryResult = ClientHelloInput.new(name, extraExts, cx, config)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ConnectionCore<ClientConnectionData>, Error>(tryResult.errValue()) }
    val state = when (val tryResult = input.startHandshake(extraExts, cx)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ConnectionCore<ClientConnectionData>, Error>(tryResult.errValue()) }
    return Result.Ok<ConnectionCore<ClientConnectionData>, Error>(ConnectionCore.new(state, data, commonState))
}

public fun ConnectionCore<ClientConnectionData>.isEarlyDataAccepted(): Boolean = this.data.earlyData.isAccepted()

/**
 * Unbuffered version of `ClientConnection`
 *
 * See the [unbuffered] module docs for more details
 */
public open class UnbufferedClientConnection internal constructor(
    innerCtorArg: UnbufferedConnectionCommon<ClientConnectionData>,
) {
    public var inner: UnbufferedConnectionCommon<ClientConnectionData> = innerCtorArg
        internal set

    /**
     * Extract secrets, so they can be used when configuring kTLS, for example.
     * Should be used with care as it exposes secret key material.
     */
    public open fun dangerousExtractSecrets(): Result<ExtractedSecrets, Error> = this.inner.dangerousExtractSecrets()

    /**
     * Extract secrets and a [KernelConnection] object.
     *
     * This allows you use rustls to manage keys and then manage encryption and
     * decryption yourself (e.g. for kTLS).
     *
     * Should be used with care as it exposes secret key material.
     *
     * See the [kernel] documentations for details on prerequisites
     * for calling this method.
     */
    public open fun dangerousIntoKernelConnection(): Result<Pair<ExtractedSecrets, KernelConnection<ClientConnectionData>>, Error> = this.inner.core.dangerousIntoKernelConnection()

    /**
     * Returns the number of TLS1.3 tickets that have been received.
     */
    public open fun tls13TicketsReceived(): UInt = this.inner.tls13TicketsReceived

    public open fun deref(): UnbufferedConnectionCommon<ClientConnectionData> = this.inner

    public open fun derefMut(): UnbufferedConnectionCommon<ClientConnectionData> = this.inner

    public companion object {
        public operator fun invoke(
            inner: UnbufferedConnectionCommon<ClientConnectionData>,
        ): UnbufferedClientConnection = UnbufferedClientConnection(
            innerCtorArg = inner,
        )

        /**
         * Make a new ClientConnection. `config` controls how we behave in the TLS protocol, `name` is
         * the name of the server we want to talk to.
         */
        public fun new(config: ClientConfig, name: ServerName): Result<UnbufferedClientConnection, Error> = UnbufferedClientConnection.newWithExtensions(config.clone(), name, ClientExtensionsInput.fromAlpn(config.alpnProtocols.toMutableList()))

        /**
         * Make a new UnbufferedClientConnection with custom ALPN protocols.
         */
        public fun newWithAlpn(config: ClientConfig, name: ServerName, alpnProtocols: List<List<UByte>>): Result<UnbufferedClientConnection, Error> = UnbufferedClientConnection.newWithExtensions(config, name, ClientExtensionsInput.fromAlpn(alpnProtocols))

        public fun newWithExtensions(config: ClientConfig, name: ServerName, extensions: ClientExtensionsInput): Result<UnbufferedClientConnection, Error> {
            return Result.Ok<UnbufferedClientConnection, Error>(UnbufferedClientConnection(inner = UnbufferedConnectionCommon.from(when (val tryResult = ConnectionCore.forClient(config, name, extensions, Protocol.Tcp)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<UnbufferedClientConnection, Error>(tryResult.errValue()) })))
        }
    }
}

/**
 * returns an adapter that allows encrypting early (RTT-0) data before transmitting the
 * already encoded TLS data
 *
 * IF allowed by the protocol
 */
public fun TransmitTlsData<ClientConnectionData>.mayEncryptEarlyData(): MayEncryptEarlyData? =
    if (this.conn.core.data.earlyData.isEnabled()) {
        MayEncryptEarlyData(conn = this.conn)
    } else {
        null
    }

/**
 * Allows encrypting early (RTT-0) data
 */
public open class MayEncryptEarlyData internal constructor(
    connCtorArg: UnbufferedConnectionCommon<ClientConnectionData>,
) {
    public var conn: UnbufferedConnectionCommon<ClientConnectionData> = connCtorArg
        internal set

    /**
     * Encrypts `applicationData` into the `outgoingTls` buffer
     *
     * returns the number of bytes that were written into `outgoingTls`, or an error if
     * the provided buffer was too small. In the error case, `outgoingTls` is not modified
     */
    public open fun encrypt(earlyData: List<UByte>, outgoingTls: MutableList<UByte>): Result<Int, EarlyDataError> {
        val allowed = this.conn.core.data.earlyData.checkWriteOpt(earlyData.size) ?: return Result.Err<Int, EarlyDataError>(EarlyDataError.ExceededAllowedEarlyData)
        return this.conn.core.commonState.writePlaintext(((earlyData).subList(0, allowed)).into(), outgoingTls).mapErr({ e -> e.into() })
    }

    public companion object {
        public operator fun invoke(
            conn: UnbufferedConnectionCommon<ClientConnectionData>,
        ): MayEncryptEarlyData = MayEncryptEarlyData(
            connCtorArg = conn,
        )
    }
}

/**
 * Errors that may arise when encrypting early (RTT-0) data
 */
public sealed class EarlyDataError : io.github.kotlinmania.rustlang.core.error.Error {
    /**
     * Cannot encrypt more early data due to imposed limits
     */
    public data object ExceededAllowedEarlyData : EarlyDataError()
    /**
     * Encryption error
     */
    public data class Encrypt(public var value: EncryptError) : EarlyDataError()

    public open fun fmt(f: StringBuilder) {
        when (this) {
            EarlyDataError.ExceededAllowedEarlyData -> f.append("cannot send any more early data")
            is Encrypt -> {
                val (e) = this as Encrypt
                f.append((e).toString())
            }
        }
    }

    public companion object {
        public fun from(v: EncryptError): EarlyDataError = EarlyDataError.Encrypt(v)
    }
}

/**
 * State associated with a client connection.
 */
public open class ClientConnectionData(
    public var earlyData: EarlyData,
    public var echStatus: EchStatus,
) : SideData {
    public companion object {
        public fun new(): ClientConnectionData = ClientConnectionData(earlyData = EarlyData.new(), echStatus = EchStatus.NotOffered)
    }
}
