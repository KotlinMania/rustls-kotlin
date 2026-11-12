// port-lint: source server/server_conn.rs
package io.github.kotlinmania.rustls.server.serverconn

import io.github.kotlinmania.rustls.conn.ConnectionCore
import io.github.kotlinmania.rustls.conn.SideData
import io.github.kotlinmania.rustls.conn.TlsIoError
import io.github.kotlinmania.rustls.conn.TlsIoErrorKind
import io.github.kotlinmania.rustls.enums.CertificateType
import io.github.kotlinmania.rustls.enums.CipherSuite
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.codec.ByteSlice
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.msgs.enums.NamedGroup
import io.github.kotlinmania.rustls.msgs.handshake.DistinguishedName
import io.github.kotlinmania.rustls.msgs.handshake.ProtocolName
import io.github.kotlinmania.rustls.vecbuf.ChunkVecBuffer
import io.github.kotlinmania.rustls.vecbuf.ReadBuffer
import io.github.kotlinmania.rustlspkitypes.DnsName

/**
 * A struct representing the received Client Hello
 */
public class ClientHello internal constructor(
    private val serverName: DnsName?,
    private val signatureSchemes: List<SignatureScheme>,
    private val alpn: List<ProtocolName>?,
    private val serverCertTypes: List<CertificateType>?,
    private val clientCertTypes: List<CertificateType>?,
    private val cipherSuites: List<CipherSuite>,
    /**
     * The [certificateAuthorities] extension, if it was sent by the client.
     *
     * [certificateAuthorities]: https://datatracker.ietf.org/doc/html/rfc8446#section-4.2.4
     */
    private val certificateAuthorities: List<DistinguishedName>?,
    private val namedGroups: List<NamedGroup>?,
) {
    /**
     * Get the server name indicator.
     *
     * Returns `null` if the client did not supply a SNI.
     */

    public fun serverName(): String? = serverName?.asRef()

    /**
     * Get the compatible signature schemes.
     *
     * Returns standard-specified default if the client omitted this extension.
     */
    public fun signatureSchemes(): List<SignatureScheme> = this.signatureSchemes

    /**
     * Get the ALPN protocol identifiers submitted by the client.
     *
     * Returns `null` if the client did not include an ALPN extension.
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

    public fun alpn(): Iterator<List<UByte>>? = alpn?.map { it.asRef() }?.iterator()

    /**
     * Get cipher suites.
     */
    public fun cipherSuites(): List<CipherSuite> = this.cipherSuites

    /**
     * Get the server certificate types offered in the ClientHello.
     *
     * Returns `null` if the client did not include a certificate type extension.
     */
    public fun serverCertTypes(): List<CertificateType>? = this.serverCertTypes

    /**
     * Get the client certificate types offered in the ClientHello.
     *
     * Returns `null` if the client did not include a certificate type extension.
     */
    public fun clientCertTypes(): List<CertificateType>? = this.clientCertTypes

    /**
     * Get the [certificateAuthorities] extension sent by the client.
     *
     * Returns `null` if the client did not send this extension.
     *
     * [certificateAuthorities]: https://datatracker.ietf.org/doc/html/rfc8446#section-4.2.4
     */
    public fun certificateAuthorities(): List<DistinguishedName>? = this.certificateAuthorities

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
    public fun namedGroups(): List<NamedGroup>? = this.namedGroups
    public override fun toString(): String = "ClientHello { server_name: ${serverOption(serverName)}, signature_schemes: $signatureSchemes, alpn: ${serverOption(alpn)}, server_cert_types: ${serverOption(serverCertTypes)}, client_cert_types: ${serverOption(clientCertTypes)}, cipher_suites: $cipherSuites, certificate_authorities: ${serverOption(certificateAuthorities)}, named_groups: ${serverOption(namedGroups)} }"
}

/**
 * Allows reading of early data in resumed TLS1.3 connections.
 *
 * "Early data" is also known as "0-RTT data".
 *
 * This structure implements [ReadEarlyData.read].
 */
public class ReadEarlyData internal constructor(
    private val earlyData: EarlyDataState,
    private val ensureOwnerActive: (() -> Unit)? = null,
) {
    public fun read(buf: MutableByteSlice): Result<Int> {
        ensureOwnerActive?.invoke()
        return earlyData.read(buf)
    }

    public companion object {
        internal fun new(earlyData: EarlyDataState): ReadEarlyData = ReadEarlyData(earlyData)
    }
    internal fun readBuf(cursor: ReadBuffer): Result<Unit> {
        ensureOwnerActive?.invoke()
        return earlyData.readBuf(cursor)
    }
}

internal class EarlyDataState private constructor(
    private var value: Value = Value.New,
) {
    private sealed class Value {
        data object New : Value()
        class Accepted(
            val received: ChunkVecBuffer,
            var left: Int,
        ) : Value()
        data object Rejected : Value()
    }

    internal fun reject() {
        value = Value.Rejected
    }

    internal fun accept(maxSize: Int) {
        require(maxSize >= 0)
        value = Value.Accepted(ChunkVecBuffer.new(maxSize), maxSize)
    }

    internal fun wasAccepted(): Boolean = value is Value.Accepted

    internal fun wasRejected(): Boolean = value == Value.Rejected

    internal fun peek(): ByteSlice? = (value as? Value.Accepted)?.received?.peek()

    internal fun pop(): ByteArray? = (value as? Value.Accepted)?.received?.pop()

    internal fun read(buf: MutableByteSlice): Result<Int> = (value as? Value.Accepted)?.received?.read(buf) ?: Result.failure(TlsIoError(TlsIoErrorKind.BrokenPipe, "broken pipe"))

    internal fun takeReceivedPlaintext(bytes: Payload): Boolean {
        val available = bytes.bytes().size
        val accepted = value as? Value.Accepted ?: return false
        if (accepted.received.applyLimit(available) != available || available > accepted.left) return false
        accepted.received.append(bytes.intoVec().map { it.toByte() }.toByteArray())
        accepted.left -= available
        return true
    }

    internal fun fmt(f: StringBuilder) {
        f.append(
            when (val state = value) {
                Value.New -> "EarlyDataState::New"
                Value.Rejected -> "EarlyDataState::Rejected"
                is Value.Accepted -> "EarlyDataState::Accepted { received: ${state.received.len()}, left: ${state.left} }"
            },
        )
    }

    internal fun readBuf(cursor: ReadBuffer): Result<Unit> = (value as? Value.Accepted)?.received?.readBuf(cursor) ?: Result.failure(TlsIoError(TlsIoErrorKind.BrokenPipe, "broken pipe"))
    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()
    internal companion object {
        internal fun default(): EarlyDataState = EarlyDataState()
    }
}

/**
 * State associated with a server connection.
 */
public class ServerConnectionData internal constructor() : SideData {
    internal var sni: DnsName? = null
    internal var receivedResumptionData: List<UByte>? = null
    internal var resumptionData: List<UByte> = emptyList()
    internal val earlyData: EarlyDataState = EarlyDataState.default()

    internal fun getSniStr(): String? = sni?.asRef()

    override fun toString(): String = "ServerConnectionData { sni: ${sni?.let { "Some($it)" } ?: "None"}, received_resumption_data: ${receivedResumptionData?.let { "Some($it)" } ?: "None"}, resumption_data: $resumptionData, early_data: $earlyData }"
    public companion object {
        public fun default(): ServerConnectionData = ServerConnectionData()
    }
}

internal fun ConnectionCore<ServerConnectionData>.rejectEarlyData() {
    check(this.commonState.isHandshaking()) { "cannot retroactively reject early data" }
    this.data.earlyData.reject()
}
internal fun ConnectionCore<ServerConnectionData>.getSniStr(): String? {
    commonState
    return this.data.getSniStr()
}

private fun <T> serverOption(value: T?): String = value?.let { "Some($it)" } ?: "None"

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
     * Find a value with the given `key`.  Return it, or `null`
     * if it doesn't exist.
     */
    public fun get(key: List<UByte>): List<UByte>?

    /**
     * Find a value with the given `key`.  Return it and delete it;
     * or `null` if it doesn't exist.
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
     * Returns the lifetime in seconds of tickets produced now.
     * The lifetime is provided as a hint to clients that the
     * ticket will not be useful after the given time.
     *
     * This lifetime must be implemented by key rolling and
     * erasure, *not* by storing a lifetime in the ticket.
     *
     * The objective is to limit damage to forward secrecy caused
     * by tickets, not just limiting their lifetime.
     */
    public fun lifetime(): UInt

    /**
     * Encrypt and authenticate `plain`, returning the resulting
     * ticket.  Return `null` if `plain` cannot be encrypted for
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
