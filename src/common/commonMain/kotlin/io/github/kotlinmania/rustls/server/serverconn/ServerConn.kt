// port-lint: source server/server_conn.rs
package io.github.kotlinmania.rustls.server.serverconn

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.fmt.DebugStruct
import io.github.kotlinmania.rustlang.core.num.pow
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.builder.ConfigBuilder
import io.github.kotlinmania.rustls.builder.WantsVerifier
import io.github.kotlinmania.rustls.builder.WantsVersions
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.Context
import io.github.kotlinmania.rustls.commonstate.Protocol
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.commonstate.State
import io.github.kotlinmania.rustls.compress.CertCompressor
import io.github.kotlinmania.rustls.compress.CertDecompressor
import io.github.kotlinmania.rustls.compress.CompressionCache
import io.github.kotlinmania.rustls.conn.Connection
import io.github.kotlinmania.rustls.conn.ConnectionCommon
import io.github.kotlinmania.rustls.conn.ConnectionCore
import io.github.kotlinmania.rustls.conn.SideData
import io.github.kotlinmania.rustls.conn.UnbufferedConnectionCommon
import io.github.kotlinmania.rustls.conn.kernel.KernelConnection
import io.github.kotlinmania.rustls.crypto.CryptoProvider
import io.github.kotlinmania.rustls.crypto.hmac.CertifiedKey
import io.github.kotlinmania.rustls.enums.CertificateType
import io.github.kotlinmania.rustls.enums.CipherSuite
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.keylog.KeyLog
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.enums.NamedGroup
import io.github.kotlinmania.rustls.msgs.handshake.ClientHelloPayload
import io.github.kotlinmania.rustls.msgs.handshake.DistinguishedName
import io.github.kotlinmania.rustls.msgs.handshake.HandshakePayload
import io.github.kotlinmania.rustls.msgs.handshake.ProtocolName
import io.github.kotlinmania.rustls.msgs.handshake.ServerExtensionsInput
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.msgs.message.MessagePayload
import io.github.kotlinmania.rustls.server.hs.ExpectClientHello
import io.github.kotlinmania.rustls.server.hs.NextState
import io.github.kotlinmania.rustls.server.hs.ServerContext
import io.github.kotlinmania.rustls.server.hs.processClientHello
import io.github.kotlinmania.rustls.suites.ExtractedSecrets
import io.github.kotlinmania.rustls.timeprovider.DefaultTimeProvider
import io.github.kotlinmania.rustls.timeprovider.TimeProvider
import io.github.kotlinmania.rustls.vecbuf.ChunkVecBuffer
import io.github.kotlinmania.rustls.verify.ClientCertVerifier
import io.github.kotlinmania.rustls.versions.DEFAULT_VERSIONS
import io.github.kotlinmania.rustls.versions.EnabledVersions
import io.github.kotlinmania.rustls.versions.SupportedProtocolVersion

/**
 * A trait for the ability to store server session data.
 *
 * The keys and values are opaque.
 *
 * Inserted keys are randomly chosen by the library and have
 * no internal structure (in other words, you may rely on all
 * bits being uniformly random).  Queried keys are untrusted data.
 *
 * Both the keys and values should be treated as
 * **highly sensitive data**, containing enough key material
 * to break all security of the corresponding sessions.
 *
 * Implementations can be lossy (in other words, forgetting
 * key/value pairs) without any negative security consequences.
 *
 * However, note that `take` **must** reliably delete a returned
 * value.  If it does not, there may be security consequences.
 *
 * `put` and `take` are mutating operations; this isn't expressed
 * in the type system to allow implementations freedom in
 * how to achieve interior mutability.  `Mutex` is a common
 * choice.
 */
public interface StoresServerSessions {
    /**
     * Store session secrets encoded in `value` against `key`,
     * overwrites any existing value against `key`.  Returns `true`
     * if the value was stored.
     */
    public fun put(key: List<UByte>, value: List<UByte>): Boolean

    /**
     * Find a value with the given `key`.  Return it, or None
     * if it doesn't exist.
     */
    public fun get(key: List<UByte>): List<UByte>?

    /**
     * Find a value with the given `key`.  Return it and delete it;
     * or None if it doesn't exist.
     */
    public fun take(key: List<UByte>): List<UByte>?

    /**
     * Whether the store can cache another session. This is used to indicate to clients
     * whether their session can be resumed; the implementation is not required to remember
     * a session even if it returns `true` here.
     */
    public fun canCache(): Boolean
}

/**
 * A trait for the ability to encrypt and decrypt tickets.
 */
public interface ProducesTickets {
    /**
     * Returns true if this implementation will encrypt/decrypt
     * tickets.  Should return false if this is a dummy
     * implementation: the server will not send the SessionTicket
     * extension and will not call the other functions.
     */
    public fun enabled(): Boolean

    /**
     * Returns the scope in seconds of tickets produced now.
     * The scope is provided as a hint to clients that the
     * ticket will not be useful after the given time.
     *
     * This scope must be implemented by key rolling and
     * erasure, *not* by storing a scope in the ticket.
     *
     * The objective is to limit damage to forward secrecy caused
     * by tickets, not just limiting their scope.
     */
    public fun lifetime(): UInt

    /**
     * Encrypt and authenticate `plain`, returning the resulting
     * ticket.  Return None if `plain` cannot be encrypted for
     * some reason: an empty ticket will be sent and the connection
     * will continue.
     */
    public fun encrypt(plain: List<UByte>): List<UByte>?

    /**
     * Decrypt `cipher`, validating its authenticity protection
     * and recovering the plaintext.  `cipher` is fully attacker
     * controlled, so this decryption must be side-channel free,
     * panic-proof, and otherwise bullet-proof.  If the decryption
     * fails, return None.
     */
    public fun decrypt(cipher: List<UByte>): List<UByte>?
}

/**
 * How to choose a certificate chain and signing key for use
 * in server authentication.
 *
 * This is suitable when selecting a certificate does not require
 * I/O or when the application is using blocking I/O anyhow.
 *
 * For applications that use async I/O and need to do I/O to choose
 * a certificate (for instance, fetching a certificate from a data store),
 * the [Acceptor] interface is more suitable.
 */
public interface ResolvesServerCert {
    /**
     * Choose a certificate chain and matching key given simplified
     * ClientHello information.
     *
     * Return `None` to abort the handshake.
     */
    public fun resolve(clientHello: ClientHello): CertifiedKey?

    /**
     * Return true when the server only supports raw public keys.
     */
    public fun onlyRawPublicKeys(): Boolean = false
}

/**
 * A struct representing the received Client Hello
 */
public open class ClientHello(
    public var serverName: DnsName?,
    public var signatureSchemes: List<SignatureScheme>,
    public var alpn: List<ProtocolName>?,
    public var serverCertTypes: List<CertificateType>?,
    public var clientCertTypes: List<CertificateType>?,
    public var cipherSuites: List<CipherSuite>,
    /**
     * The [certificateAuthorities] extension, if it was sent by the client.
     *
     * [certificateAuthorities]: https://datatracker.ietf.org/doc/html/rfc8446#section-4.2.4
     */
    public var certificateAuthorities: List<DistinguishedName>?,
    public var namedGroups: List<NamedGroup>?,
) {
    /**
     * Get the server name indicator.
     *
     * Returns `None` if the client did not supply a SNI.
     */
    public open fun serverName(): String? = this.serverName?.let(DnsName.asRef)

    /**
     * Get the compatible signature schemes.
     *
     * Returns standard-specified default if the client omitted this extension.
     */
    public open fun signatureSchemes(): List<SignatureScheme> = this.signatureSchemes

    /**
     * Get the ALPN protocol identifiers submitted by the client.
     *
     * Returns `None` if the client did not include an ALPN extension.
     *
     * Application Layer Protocol Negotiation (ALPN) is a TLS extension that lets a client
     * submit a set of identifiers that each a represent an application-layer protocol.
     * The server will then pick its preferred protocol from the set submitted by the client.
     * Each identifier is represented as a byte array, although common values are often ASCII-encoded.
     * See the official RFC-7301 specifications at <https://datatracker.ietf.org/doc/html/rfc7301>
     * for more information on ALPN.
     *
     * For example, a HTTP client might specify "http/1.1" and/or "h2". Other well-known values
     * are listed in the at IANA registry at
     * <https://www.iana.org/assignments/tls-extensiontype-values/tls-extensiontype-values.xhtml#alpn-protocol-ids>.
     *
     * The server can specify supported ALPN protocols by setting [ServerConfig.alpnProtocols].
     * During the handshake, the server will select the first protocol configured that the client supports.
     */
    public open fun alpn(): Any? =
        this.alpn?.let({ protocols ->
            protocols.iter().map({ proto -> proto.asRef() })
        })

    /**
     * Get cipher suites.
     */
    public open fun cipherSuites(): List<CipherSuite> = this.cipherSuites

    /**
     * Get the server certificate types offered in the ClientHello.
     *
     * Returns `None` if the client did not include a certificate type extension.
     */
    public open fun serverCertTypes(): List<CertificateType>? = this.serverCertTypes

    /**
     * Get the client certificate types offered in the ClientHello.
     *
     * Returns `None` if the client did not include a certificate type extension.
     */
    public open fun clientCertTypes(): List<CertificateType>? = this.clientCertTypes

    /**
     * Get the [certificateAuthorities] extension sent by the client.
     *
     * Returns `None` if the client did not send this extension.
     *
     * [certificateAuthorities]: https://datatracker.ietf.org/doc/html/rfc8446#section-4.2.4
     */
    public open fun certificateAuthorities(): List<DistinguishedName>? = this.certificateAuthorities

    /**
     * Get the [namedGroups] extension sent by the client.
     *
     * This means different things in different versions of TLS:
     *
     * Originally it was introduced as the "[ellipticCurves]" extension for TLS1.2.
     * It described the elliptic curves supported by a client for all purposes: key
     * exchange, signature verification (for server authentication), and signing (for
     * client auth).  Later [RFC7919] extended this to include FFDHE "named groups",
     * but FFDHE groups in this context only relate to key exchange.
     *
     * In TLS1.3 it was renamed to "[namedGroups]" and now describes all types
     * of key exchange mechanisms, and does not relate at all to elliptic curves
     * used for signatures.
     *
     * [ellipticCurves]: https://datatracker.ietf.org/doc/html/rfc4492#section-5.1.1
     * [RFC7919]: https://datatracker.ietf.org/doc/html/rfc7919#section-2
     * [namedGroups]:https://datatracker.ietf.org/doc/html/rfc8446#section-4.2.7
     */
    public open fun namedGroups(): List<NamedGroup>? = this.namedGroups

    public companion object
}

/**
 * Common configuration for a set of server sessions.
 *
 * Making one of these is cheap, though one of the inputs may be expensive: gathering trust roots
 * from the operating system to add to the [RootCertStore] passed to a `ClientCertVerifier`
 * builder may take on the order of a few hundred milliseconds.
 *
 * These must be created via the [ServerConfig.builder] or [ServerConfig.builderWithProvider]
 * function.
 *
 * # Defaults
 *
 * * [ServerConfig.maxFragmentSize]: the default is `None` (meaning 16kB).
 * * [ServerConfig.sessionStorage]: if the `std` feature is enabled, the default stores 256
 *   sessions in memory. If the `std` feature is not enabled, the default is to not store any
 *   sessions. In a no-std context, by enabling the `hashbrown` feature you may provide your
 *   own `sessionStorage` using [ServerSessionMemoryCache] and a `lock.MakeMutex`
 *   implementation.
 * * [ServerConfig.alpnProtocols]: the default is empty -- no ALPN protocol is negotiated.
 * * [ServerConfig.keyLog]: key material is not logged.
 * * [ServerConfig.sendTls13Tickets]: 2 tickets are sent.
 * * [ServerConfig.certCompressors]: depends on the crate features, see [compress.defaultCertCompressors].
 * * [ServerConfig.certCompressionCache]: caches the most recently used 4 compressions
 * * [ServerConfig.certDecompressors]: depends on the crate features, see [compress.defaultCertDecompressors].
 *
 * # Sharing resumption storage between `ServerConfig`s
 *
 * In a program using many `ServerConfig`s it may improve resumption rates
 * (which has a significant impact on connection performance) if those
 * configs share [ServerConfig.sessionStorage] or [ServerConfig.ticketer].
 *
 * However, caution is needed: other fields influence the security of a session
 * and resumption between them can be surprising.  If sharing
 * [ServerConfig.sessionStorage] or [ServerConfig.ticketer] between two
 * `ServerConfig`s, you should also evaluate the following fields and ensure
 * they are equivalent:
 *
 * * `ServerConfig.verifier` -- client authentication requirements,
 * * [ServerConfig.certResolver] -- server identities.
 *
 * To illustrate, imagine two `ServerConfig`s `A` and `B`.  `A` requires
 * client authentication, `B` does not.  If `A` and `B` shared a resumption store,
 * it would be possible for a session originated by `B` (that is, an unauthenticated client)
 * to be inserted into the store, and then resumed by `A`.  This would give a false
 * impression to the user of `A` that the client was authenticated.  This is possible
 * whether the resumption is performed statefully (via [ServerConfig.sessionStorage])
 * or statelessly (via [ServerConfig.ticketer]).
 *
 * _Unlike_ `ClientConfig`, rustls does not enforce any policy here.
 */
public open class ServerConfig(
    /**
     * Source of randomness and other crypto.
     */
    public var provider: CryptoProvider,
    /**
     * Ignore the client's ciphersuite order. Instead,
     * choose the top ciphersuite in the server list
     * which is supported by the client.
     */
    public var ignoreClientOrder: Boolean,
    /**
     * The maximum size of plaintext input to be emitted in a single TLS record.
     * A value of None is equivalent to the [TLS maximum] of 16 kB.
     *
     * rustls enforces an arbitrary minimum of 32 bytes for this field.
     * Out of range values are reported as errors from [ServerConnection.new].
     *
     * Setting this value to a little less than the TCP MSS may improve latency
     * for stream-y workloads.
     *
     * [TLS maximum]: https://datatracker.ietf.org/doc/html/rfc8446#section-5.1
     */
    public var maxFragmentSize: Int?,
    /**
     * How to store client sessions.
     *
     * See [ServerConfig#sharing-resumption-storage-between-serverconfigs]
     * for a warning related to this field.
     */
    public var sessionStorage: StoresServerSessions,
    /**
     * How to produce tickets.
     *
     * See [ServerConfig#sharing-resumption-storage-between-serverconfigs]
     * for a warning related to this field.
     */
    public var ticketer: ProducesTickets,
    /**
     * How to choose a server cert and key. This is usually set by
     * [ConfigBuilder.withSingleCert] or [ConfigBuilder.withCertResolver].
     * For async applications, see also [Acceptor].
     */
    public var certResolver: ResolvesServerCert,
    /**
     * Protocol names we support, most preferred first.
     * If empty we don't do ALPN at all.
     */
    public var alpnProtocols: List<List<UByte>>,
    /**
     * Supported protocol versions, in no particular order.
     * The default is all supported versions.
     */
    public var versions: EnabledVersions,
    /**
     * How to verify client certificates.
     */
    public var verifier: ClientCertVerifier,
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
     * Amount of early data to accept for sessions created by
     * this config.  Specify 0 to disable early data.  The
     * default is 0.
     *
     * Read the early data via [ServerConnection.earlyData].
     *
     * The units for this are _both_ plaintext bytes, _and_ ciphertext
     * bytes, depending on whether the server accepts a client's earlyData
     * or not.  It is therefore recommended to include some slop in
     * this value to account for the unknown amount of ciphertext
     * expansion in the latter case.
     */
    public var maxEarlyDataSize: UInt,
    /**
     * Whether the server should send "0.5RTT" data.  This means the server
     * sends data after its first flight of handshake messages, without
     * waiting for the client to complete the handshake.
     *
     * This can improve TTFB latency for either server-speaks-first protocols,
     * or client-speaks-first protocols when paired with "0RTT" data.  This
     * comes at the cost of a subtle weakening of the normal handshake
     * integrity guarantees that TLS provides.  Note that the initial
     * `ClientHello` is indirectly authenticated because it is included
     * in the transcript used to derive the keys used to encrypt the data.
     *
     * This only applies to TLS1.3 connections.  TLS1.2 connections cannot
     * do this optimisation and this setting is ignored for them.  It is
     * also ignored for TLS1.3 connections that even attempt client
     * authentication.
     *
     * This defaults to false.  This means the first application data
     * sent by the server comes after receiving and validating the client's
     * handshake up to the `Finished` message.  This is the safest option.
     */
    public var sendHalfRttData: Boolean,
    /**
     * How many TLS1.3 tickets to send immediately after a successful
     * handshake.
     *
     * Because TLS1.3 tickets are single-use, this allows
     * a client to perform multiple resumptions.
     *
     * The default is 2.
     *
     * If this is 0, no tickets are sent and clients will not be able to
     * do any resumption.
     */
    public var sendTls13Tickets: Int,
    /**
     * If set to `true`, requires the client to support the extended
     * master secret extraction method defined in [RFC 7627].
     *
     * The default is `true` if the "fips" crate feature is enabled,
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
     * How to compress the server's certificate chain.
     *
     * If a client supports this extension, and advertises support
     * for one of the compression algorithms included here, the
     * server certificate will be compressed according to [RFC8779].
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
     * How to decompress the clients's certificate chain.
     *
     * If this is non-empty, the [RFC8779] certificate compression
     * extension is offered when requesting client authentication,
     * and any compressed certificates are transparently decompressed
     * during the handshake.
     *
     * This only applies to TLS1.3 connections.  It is ignored for
     * TLS1.2 connections.
     *
     * [RFC8779]: https://datatracker.ietf.org/doc/rfc8879/
     */
    public var certDecompressors: List<CertDecompressor>,
) {
    public open fun clone(): ServerConfig = ServerConfig(provider, ignoreClientOrder, maxFragmentSize, sessionStorage, ticketer, certResolver, alpnProtocols, versions, verifier, keyLog, enableSecretExtraction, maxEarlyDataSize, sendHalfRttData, sendTls13Tickets, requireEms, timeProvider, certCompressors, certCompressionCache, certDecompressors)

    /**
     * Return `true` if connections made with this `ServerConfig` will
     * operate in FIPS mode.
     *
     * This is different from [CryptoProvider.fips]: [CryptoProvider.fips]
     * is concerned only with cryptography, whereas this _also_ covers TLS-level
     * configuration that NIST recommends.
     */
    public open fun fips(): Boolean = this.provider.fips() && this.requireEms

    /**
     * Return the crypto provider used to construct this client configuration.
     */
    public open fun cryptoProvider(): CryptoProvider = this.provider

    /**
     * We support a given TLS version if it's quoted in the configured
     * versions *and* at least one ciphersuite for this version is
     * also configured.
     */
    public open fun supportsVersion(v: ProtocolVersion): Boolean = this.versions.contains(v) && this.provider.cipherSuites.iter().any({ cs -> cs.version().version == v })

    public open fun supportsProtocol(proto: Protocol): Boolean = this.provider.cipherSuites.iter().any({ cs -> cs.usableForProtocol(proto) })

    public open fun currentTime(): Result<UnixTime, Error> = this.timeProvider.currentTime().okOr(Error.FailedToGetCurrentTime)

    public companion object {
        /**
         * Create a builder for a server configuration with
         * [the process-default `CryptoProvider`][CryptoProvider#using-the-per-process-default-cryptoprovider]
         * and safe protocol version defaults.
         *
         * For more information, see the [ConfigBuilder] documentation.
         */
        public fun builder(): ConfigBuilder<ServerConfig, WantsVerifier> = ServerConfig.builderWithProtocolVersions(DEFAULT_VERSIONS)

        /**
         * Create a builder for a server configuration with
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
        public fun builderWithProtocolVersions(versions: List<SupportedProtocolVersion>): ConfigBuilder<ServerConfig, WantsVerifier> {
            // Safety assumptions:
            // 1. that the provider has been installed (explicitly or implicitly)
            // 2. that the process-level default provider is usable with the supplied protocol versions.
            return ServerConfig.builderWithProvider(CryptoProvider.getDefaultOrInstallFromCrateFeatures().clone()).withProtocolVersions(versions).unwrap()
        }

        /**
         * Create a builder for a server configuration with a specific [CryptoProvider].
         *
         * This will use the provider's configured ciphersuites. You must additionally choose
         * which protocol versions to enable, using `withProtocolVersions` or
         * `withSafeDefaultProtocolVersions` and handling the `Result` in case a protocol
         * version is not supported by the provider's ciphersuites.
         *
         * For more information, see the [ConfigBuilder] documentation.
         */
        public fun builderWithProvider(provider: CryptoProvider): ConfigBuilder<ServerConfig, WantsVersions> = ConfigBuilder(state = WantsVersions(), provider = provider, timeProvider = DefaultTimeProvider, side = Unit)

        /**
         * Create a builder for a server configuration with no default implementation details.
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
        public fun builderWithDetails(provider: CryptoProvider, timeProvider: TimeProvider): ConfigBuilder<ServerConfig, WantsVersions> = ConfigBuilder(state = WantsVersions(), provider = provider, timeProvider = timeProvider, side = Unit)
    }
}

/**
 * Allows reading of early data in resumed TLS1.3 connections.
 *
 * "Early data" is also known as "0-RTT data".
 *
 * This structure implements [std.io.Read].
 */
public open class ReadEarlyData(
    public var earlyData: EarlyDataState,
) : Read<ReadEarlyData> {
    public override fun read(buf: MutableList<UByte>): Result<Int, io.github.kotlinmania.rustlang.core.error.Error> = this.earlyData.read(buf)

    public override fun readBuf(cursor: BorrowedCursor): Result<Unit, io.github.kotlinmania.rustlang.core.error.Error> = this.earlyData.readBuf(cursor)

    public companion object {
        public fun new(earlyData: EarlyDataState): ReadEarlyData = ReadEarlyData(earlyData = earlyData)
    }
}

/**
 * This represents a single TLS server connection.
 *
 * Send TLS-protected data to the peer using the `io.Write` trait implementation.
 * Read data from the peer using the `io.Read` trait implementation.
 */
public open class ServerConnection internal constructor(
    innerCtorArg: ConnectionCommon<ServerConnectionData>,
) {
    public var inner: ConnectionCommon<ServerConnectionData> = innerCtorArg
        internal set

    /**
     * Retrieves the server name, if any, used to select the certificate and
     * private key.
     *
     * This returns `None` until some time after the client's server name indication
     * (SNI) extension value is processed during the handshake. It will never be
     * `None` when the connection is ready to send or process application data,
     * unless the client does not support SNI.
     *
     * This is useful for application protocols that need to enforce that the
     * server name matches an application layer protocol hostname. For
     * example, HTTP/1.1 servers commonly expect the `Host:` header field of
     * every request on a connection to match the hostname in the SNI extension
     * when the client provides the SNI extension.
     *
     * The server name is also used to match sessions during session resumption.
     */
    public open fun serverName(): String? = this.inner.core.getSniStr()

    /**
     * Application-controlled portion of the resumption ticket supplied by the client, if any.
     *
     * Recovered from the prior session's `setResumptionData`. Integrity is guaranteed by rustls.
     *
     * Returns `Some` if and only if a valid resumption ticket has been received from the client.
     */
    public open fun receivedResumptionData(): List<UByte>? = this.inner.core.data.receivedResumptionData.asRef().map({ x -> x })

    /**
     * Set the resumption data to embed in future resumption tickets supplied to the client.
     *
     * Defaults to the empty byte string. Must be less than 2^15 bytes to allow room for other
     * data. Should be called while `isHandshaking` returns true to ensure all transmitted
     * resumption tickets are affected.
     *
     * Integrity will be assured by rustls, but the data will be visible to the client. If secrecy
     * from the client is desired, encrypt the data separately.
     */
    public open fun setResumptionData(data: List<UByte>) {
        check(data.size < 2.pow(15u))
        this.inner.core.data.resumptionData = data.into()
    }

    /**
     * Explicitly discard early data, notifying the client
     *
     * Useful if invariants encoded in `receivedResumptionData()` cannot be respected.
     *
     * Must be called while `isHandshaking` is true.
     */
    public open fun rejectEarlyData() {
        this.inner.core.rejectEarlyData()
    }

    /**
     * Returns an `io.Read` implementer you can read bytes from that are
     * received from a client as TLS1.3 0RTT/"early" data, during the handshake.
     *
     * This returns `None` in many circumstances, such as :
     *
     * - Early data is disabled if [ServerConfig.maxEarlyDataSize] is zero (the default).
     * - The session negotiated with the client is not TLS1.3.
     * - The client just doesn't support early data.
     * - The connection doesn't resume an existing session.
     * - The client hasn't sent a full ClientHello yet.
     */
    public open fun earlyData(): ReadEarlyData? {
        val data = this.inner.core.data
        return if (data.earlyData.wasAccepted()) {
            ReadEarlyData.new(data.earlyData)
        } else {
            null
        }
    }

    /**
     * Return true if the connection was made with a `ServerConfig` that is FIPS compatible.
     *
     * This is different from [crypto.CryptoProvider.fips]:
     * it is concerned only with cryptography, whereas this _also_ covers TLS-level
     * configuration that NIST recommends, as well as ECH HPKE suites if applicable.
     */
    public open fun fips(): Boolean = this.inner.core.commonState.fips

    /**
     * Extract secrets, so they can be used when configuring kTLS, for example.
     * Should be used with care as it exposes secret key material.
     */
    public open fun dangerousExtractSecrets(): Result<ExtractedSecrets, Error> = this.inner.dangerousExtractSecrets()

    public open fun fmt(f: Formatter) {
        DebugStruct(f, "ServerConnection").finish()
    }

    public open fun deref(): ConnectionCommon<ServerConnectionData> = this.inner

    public open fun derefMut(): ConnectionCommon<ServerConnectionData> = this.inner

    public companion object {
        public operator fun invoke(
            inner: ConnectionCommon<ServerConnectionData>,
        ): ServerConnection = ServerConnection(
            innerCtorArg = inner,
        )

        /**
         * Make a new ServerConnection.  `config` controls how
         * we behave in the TLS protocol.
         */
        public fun new(config: ServerConfig): Result<ServerConnection, Error> {
            return Result.Ok<ServerConnection, Error>(ServerConnection(inner = ConnectionCommon.from(when (val tryResult = ConnectionCore.forServer(config, ServerExtensionsInput.default())) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerConnection, Error>(tryResult.errValue()) })))
        }
    }
}

public fun fromConnection(conn: ServerConnection): Connection = Connection.Server(conn)

/**
 * Handle a server-side connection before configuration is available.
 *
 * `Acceptor` allows the caller to choose a [ServerConfig] after reading
 * the [ClientHello] of an incoming connection. This is useful for servers
 * that choose different certificates or cipher suites based on the
 * characteristics of the `ClientHello`. In particular it is useful for
 * servers that need to do some I/O to load a certificate and its private key
 * and don't want to use the blocking interface provided by
 * [ResolvesServerCert].
 *
 * Create an Acceptor with [Acceptor.default].
 *
 * # Example
 *
 * ```kotlin
 * import rustls.server.Acceptor
 * import rustls.server.ServerConfig
 *
 * val listener = TcpListener.bind("127.0.0.1:0").unwrap()
 * for (stream in listener.incoming()) {
 *     var stream1 = stream.unwrap()
 *     var acceptor = Acceptor.default()
 *     val accepted1 = while (true) {
 *         acceptor.readTls(stream1).unwrap()
 *         when (val matchVal = acceptor.accept().unwrap()) {
 *             null -> {}
 *             else -> {
 *                 val accepted = matchVal
 *                 break
 *             }
 *         }
 *     }
 *     // For some user-defined chooseServerConfig:
 *     val config = chooseServerConfig(accepted1.clientHello())
 *     val conn = accepted1.intoConnection(config).unwrap()
 *     // Proceed with handling the ServerConnection.
 * }
 * ```
 */
public open class Acceptor internal constructor(
    innerCtorArg: ConnectionCommon<ServerConnectionData>?,
) {
    public var inner: ConnectionCommon<ServerConnectionData>? = innerCtorArg
        internal set

    /**
     * Read TLS content from `rd`.
     *
     * Returns an error if this `Acceptor` has already yielded an [Accepted]. For more details,
     * refer to [Connection.readTls].
     */
    public open fun readTls(rd: Read<*>): Result<Int, io.github.kotlinmania.rustlang.core.error.Error> =
        when (val matchVal = this.inner) {
            null -> Result.Err<Int, io.github.kotlinmania.rustlang.core.error.Error>(io.github.kotlinmania.rustlang.core.error.Error.new(ErrorKind.Other, "acceptor cannot read after successful acceptance"))
            else -> {
                val conn = matchVal
                conn.readTls(rd)
            }
        }

    /**
     * Check if a `ClientHello` message has been received.
     *
     * Returns `Ok(None)` if the complete `ClientHello` has not yet been received.
     * Do more I/O and then call this function again.
     *
     * Returns `Ok(Some(accepted))` if the connection has been accepted. Call
     * `accepted.intoConnection()` to continue. Do not call this function again.
     *
     * Returns `Err((err, alert))` if an error occurred. If an alert is returned, the
     * application should call `alert.write()` to send the alert to the client. It should
     * not call `accept()` again.
     */
    public open fun accept(): Result<Accepted?, Pair<Error, AcceptedAlert>> {
        var connection = this.inner.also { this.inner = null } ?: return Result.Err<Accepted?, Pair<Error, AcceptedAlert>>(Pair(Error.General("Acceptor polled after completion".into()), AcceptedAlert.empty()))
        val message =
            run {
                val matchVal = connection.firstHandshakeMessage()
                when {
                    matchVal is Result.Ok<*, *> && matchVal.okValue() != null -> {
                        val okValueVal = matchVal.okValue()
                        val msg = okValueVal
                        msg
                    }
                    matchVal is Result.Ok<*, *> && matchVal.okValue() == null -> {
                        val None = matchVal.okValue()
                        this.inner = connection
                        return Result.Ok<Accepted?, Pair<Error, AcceptedAlert>>(null)
                    }
                    else -> {
                        val err = matchVal.errValue()
                        return Result.Err<Accepted?, Pair<Error, AcceptedAlert>>(Pair(err, AcceptedAlert.from(connection)))
                    }
                }
            }
        val cx = Context.from(connection)
        val sigSchemes1 =
            run {
                val matchVal1 = processClientHello(message, false, cx)
                when (matchVal1) { is Result.Ok<*, *> -> {
                    val okVal = matchVal1.okValue()
                    val sigSchemes = okVal.second
                    sigSchemes
                }; is Result.Err<*, *> -> {
                    val err1 = matchVal1.errValue()
                    return Result.Err<Accepted?, Pair<Error, AcceptedAlert>>(Pair(err1, AcceptedAlert.from(connection)))
                } }
            }
        return Result.Ok<Accepted?, Pair<Error, AcceptedAlert>>(Accepted(connection = connection, message = message, sigSchemes = sigSchemes1))
    }

    public companion object {
        public operator fun invoke(
            inner: ConnectionCommon<ServerConnectionData>?,
        ): Acceptor = Acceptor(
            innerCtorArg = inner,
        )

        /**
         * Return an empty Acceptor, ready to receive bytes from a new client connection.
         */
        public fun default(): Acceptor = Acceptor(inner = ConnectionCore.new(Accepting(), ServerConnectionData.default(), CommonState.new(Side.Server)).into())
    }
}

/**
 * Represents a TLS alert resulting from handling the client's `ClientHello` message.
 *
 * When [Acceptor.accept] returns an error, it yields an `AcceptedAlert` such that the
 * application can communicate failure to the client via [AcceptedAlert.write].
 */
public open class AcceptedAlert(
    public var value: ChunkVecBuffer,
) {
    public var field0: ChunkVecBuffer
        get() = value
        set(v) {
            value = v
        }

    /**
     * Send the alert to the client.
     *
     * To account for short writes this function should be called repeatedly until it
     * returns `Ok(0)` or an error.
     */
    public open fun write(wr: Write<*>): Result<Int, io.github.kotlinmania.rustlang.core.error.Error> = this.value.writeTo(wr)

    /**
     * Send the alert to the client.
     *
     * This function will invoke the writer until the buffer is empty.
     */
    public open fun writeAll(wr: Write<*>): Result<Unit, io.github.kotlinmania.rustlang.core.error.Error> {
        while (when (val tryResult = this.write(wr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, io.github.kotlinmania.rustlang.core.error.Error>(tryResult.errValue()) } != 0) {}
        return Result.Ok<Unit, io.github.kotlinmania.rustlang.core.error.Error>(Unit)
    }

    public open fun fmt(f: Formatter) {
        DebugStruct(f, "AcceptedAlert").finish()
    }

    public companion object {
        public fun empty(): AcceptedAlert = AcceptedAlert(ChunkVecBuffer.new(null))

        public fun from(conn: ConnectionCommon<ServerConnectionData>): AcceptedAlert = AcceptedAlert(conn.core.commonState.sendableTls)
    }
}

/**
 * Unbuffered version of `ServerConnection`
 *
 * See the [unbuffered] module docs for more details
 */
public open class UnbufferedServerConnection internal constructor(
    innerCtorArg: UnbufferedConnectionCommon<ServerConnectionData>,
) {
    public var inner: UnbufferedConnectionCommon<ServerConnectionData> = innerCtorArg
        internal set

    /**
     * Extract secrets, so they can be used when configuring kTLS, for example.
     * Should be used with care as it exposes secret key material.
     */
    public open fun dangerousExtractSecrets(): Result<ExtractedSecrets, Error> = this.inner.dangerousExtractSecrets()

    /**
     * Extract secrets and an [KernelConnection] object.
     *
     * This allows you use rustls to manage keys and then manage encryption and
     * decryption yourself (e.g. for kTLS).
     *
     * Should be used with care as it exposes secret key material.
     *
     * See the [kernel] documentations for details on prerequisites
     * for calling this method.
     */
    public open fun dangerousIntoKernelConnection(): Result<Pair<ExtractedSecrets, KernelConnection<ServerConnectionData>>, Error> = this.inner.core.dangerousIntoKernelConnection()

    public open fun deref(): UnbufferedConnectionCommon<ServerConnectionData> = this.inner

    public open fun derefMut(): UnbufferedConnectionCommon<ServerConnectionData> = this.inner

    public companion object {
        public operator fun invoke(
            inner: UnbufferedConnectionCommon<ServerConnectionData>,
        ): UnbufferedServerConnection = UnbufferedServerConnection(
            innerCtorArg = inner,
        )

        /**
         * Make a new ServerConnection. `config` controls how we behave in the TLS protocol.
         */
        public fun new(config: ServerConfig): Result<UnbufferedServerConnection, Error> {
            return Result.Ok<UnbufferedServerConnection, Error>(UnbufferedServerConnection(inner = UnbufferedConnectionCommon.from(when (val tryResult = ConnectionCore.forServer(config, ServerExtensionsInput.default())) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<UnbufferedServerConnection, Error>(tryResult.errValue()) })))
        }
    }
}

public fun UnbufferedConnectionCommon<ServerConnectionData>.popEarlyData(): List<UByte>? = this.core.data.earlyData.pop()

public fun UnbufferedConnectionCommon<ServerConnectionData>.peekEarlyData(): List<UByte>? = this.core.data.earlyData.peek()

/**
 * Represents a `ClientHello` message received through the [Acceptor].
 *
 * Contains the state required to resume the connection through [Accepted.intoConnection].
 */
public open class Accepted internal constructor(
    connectionCtorArg: ConnectionCommon<ServerConnectionData>,
    public var message: Message,
    public var sigSchemes: List<SignatureScheme>,
) {
    public var connection: ConnectionCommon<ServerConnectionData> = connectionCtorArg
        internal set

    /**
     * Get the [ClientHello] for this connection.
     */
    public open fun clientHello(): ClientHello {
        val payload = Accepted.clientHelloPayload(this.message)
        val ch = ClientHello(serverName = this.connection.core.data.sni, signatureSchemes = this.sigSchemes, alpn = payload.protocols.asRef(), serverCertTypes = payload.serverCertificateTypes.asDeref(), clientCertTypes = payload.clientCertificateTypes.asDeref(), cipherSuites = payload.cipherSuites, certificateAuthorities = payload.certificateAuthorityNames.asDeref(), namedGroups = payload.namedGroups.asDeref())
        return ch
    }

    /**
     * Convert the [Accepted] into a [ServerConnection].
     *
     * Takes the state returned from [Acceptor.accept] as well as the [ServerConfig] and
     * [sign.CertifiedKey] that should be used for the session. Returns an error if
     * configuration-dependent validation of the received `ClientHello` message fails.
     */
    public open fun intoConnection(config: ServerConfig): Result<ServerConnection, Pair<Error, AcceptedAlert>> {
        when (val matchVal = this.connection.setMaxFragmentSize(config.maxFragmentSize)) {
            is Result.Err<*, *> -> {
                val err = matchVal.errValue()
                // We have a connection here, but it won't contain an alert since the error
                // is with the fragment size configured in the `ServerConfig`.
                return Result.Err<ServerConnection, Pair<Error, AcceptedAlert>>(Pair(err, AcceptedAlert.empty()))
            }
            else -> {}
        }
        this.connection.enableSecretExtraction = config.enableSecretExtraction
        val state = ExpectClientHello.new(config, ServerExtensionsInput.default())
        val cx = ServerContext.from(this.connection)
        val ch = Accepted.clientHelloPayload(this.message)
        val new1 =
            run {
                val matchVal1 = state.withCertifiedKey(this.sigSchemes, ch, this.message, cx)
                when (matchVal1) { is Result.Ok<*, *> -> {
                    val new = matchVal1.okValue()
                    new
                }; is Result.Err<*, *> -> {
                    val err1 = matchVal1.errValue()
                    return Result.Err<ServerConnection, Pair<Error, AcceptedAlert>>(Pair(err1, AcceptedAlert.from(this.connection)))
                } }
            }
        this.connection.replaceState(new1)
        return Result.Ok<ServerConnection, Pair<Error, AcceptedAlert>>(ServerConnection(inner = this.connection))
    }

    public open fun fmt(f: Formatter) {
        DebugStruct(f, "Accepted").finish()
    }

    public companion object {
        public operator fun invoke(
            connection: ConnectionCommon<ServerConnectionData>,
            message: Message,
            sigSchemes: List<SignatureScheme>,
        ): Accepted = Accepted(
            connectionCtorArg = connection,
            message = message,
            sigSchemes = sigSchemes,
        )

        public fun clientHelloPayload(message: Message): ClientHelloPayload =
            when (val matchVal = message.payload) {
                is MessagePayload.Handshake -> {
                    val parsed = matchVal.parsed
                    when (val matchVal1 = parsed.first) {
                        is HandshakePayload.ClientHello -> {
                            val (ch) = matchVal1
                            ch
                        }
                        else -> error("unreachable")
                    }
                }
                else -> error("unreachable")
            }
    }
}

public open class Accepting : State<ServerConnectionData> {
    public override fun handle(cx: ServerContext, m: Message): Result<State<ServerConnectionData>, Error> = Result.Err<State<ServerConnectionData>, Error>(Error.General("unreachable state".into()))

    public override fun intoOwned(): NextState = this

    public companion object
}

public sealed class EarlyDataState {
    public data object New : EarlyDataState()
    public data class Accepted(public var received: ChunkVecBuffer, public var left: Int) : EarlyDataState()
    public data object Rejected : EarlyDataState()

    public open fun reject() {
        var selfMut = this
        selfMut = EarlyDataState.Rejected
    }

    public open fun accept(maxSize: Int) {
        var selfMut = this
        selfMut = EarlyDataState.Accepted(received = ChunkVecBuffer.new(maxSize), left = maxSize)
    }

    public open fun wasAccepted(): Boolean =
        when (this) {
            else -> true
            else -> false
        }

    public open fun wasRejected(): Boolean =
        when (this) {
            EarlyDataState.Rejected -> true
            else -> false
        }

    public open fun peek(): List<UByte>? =
        when (this) {
            else -> {
                val received = this.received
                received.peek()
            }
            else -> null
        }

    public open fun pop(): List<UByte>? =
        when (this) {
            else -> {
                val received = this.received
                received.pop()
            }
            else -> null
        }

    public open fun read(buf: MutableList<UByte>): Result<Int, io.github.kotlinmania.rustlang.core.error.Error> =
        when (this) {
            else -> {
                val received = this.received
                received.read(buf)
            }
            else -> Result.Err<Int, io.github.kotlinmania.rustlang.core.error.Error>(io.github.kotlinmania.rustlang.core.error.Error.from(ErrorKind.BrokenPipe))
        }

    public open fun readBuf(cursor: BorrowedCursor): Result<Unit, io.github.kotlinmania.rustlang.core.error.Error> =
        when (this) {
            else -> {
                val received = this.received
                received.readBuf(cursor)
            }
            else -> Result.Err<Unit, io.github.kotlinmania.rustlang.core.error.Error>(io.github.kotlinmania.rustlang.core.error.Error.from(ErrorKind.BrokenPipe))
        }

    public open fun takeReceivedPlaintext(bytes: Payload): Boolean {
        val available = bytes.bytes().len()
        val (received, left) = this ?: return false
        if (received.applyLimit(available) != available || available > left) {
            return false
        }
        received.append(bytes.intoVec())
        left -= available
        return true
    }

    public open fun fmt(f: Formatter) {
        when (this) {
            EarlyDataState.New -> f.append("EarlyDataState::New")
            else -> {
                val received = this.received
                val left = this.left
                f.append("EarlyDataState::Accepted { received: ${received.len()}, left: $left }")
            }
            EarlyDataState.Rejected -> f.append("EarlyDataState::Rejected")
        }
    }
}

public fun ConnectionCore.Companion.forServer(config: ServerConfig, extraExts: ServerExtensionsInput): Result<ConnectionCore<ServerConnectionData>, Error> {
    val common = CommonState.new(Side.Server)
    when (val tryResult = common.setMaxFragmentSize(config.maxFragmentSize)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ConnectionCore<ServerConnectionData>, Error>(tryResult.errValue()) }
    common.enableSecretExtraction = config.enableSecretExtraction
    common.fips = config.fips()
    return Result.Ok<ConnectionCore<ServerConnectionData>, Error>(ConnectionCore.new(ExpectClientHello.new(config, extraExts), ServerConnectionData.default(), common))
}

public fun ConnectionCore<ServerConnectionData>.rejectEarlyData() {
    check(this.commonState.isHandshaking()) { "cannot retroactively reject early data" }
    this.data.earlyData.reject()
}

public fun ConnectionCore<ServerConnectionData>.getSniStr(): String? = this.data.getSniStr()

/**
 * State associated with a server connection.
 */
public open class ServerConnectionData(
    public var sni: DnsName?,
    public var receivedResumptionData: List<UByte>?,
    public var resumptionData: List<UByte>,
    public var earlyData: EarlyDataState,
) : SideData {
    public open fun getSniStr(): String? = this.sni?.let({ it.asRef() })

    public companion object
}
