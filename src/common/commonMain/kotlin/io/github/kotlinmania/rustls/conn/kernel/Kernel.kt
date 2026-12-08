// port-lint: source conn/kernel.rs
package io.github.kotlinmania.rustls.conn.kernel

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.client.clientconn.ClientConnectionData
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.Protocol
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.msgs.handshake.CertificateChain
import io.github.kotlinmania.rustls.msgs.handshake.NewSessionTicketPayloadTls13
import io.github.kotlinmania.rustls.quic.Quic
import io.github.kotlinmania.rustls.suites.ConnectionTrafficSecrets
import io.github.kotlinmania.rustls.suites.SupportedCipherSuite

// Kernel connection API.
//
// This module gives you the bare minimum you need to implement a TLS connection
// that does its own encryption and decryption while still using rustls to manage
// connection secrets and session tickets. It is intended for use cases like kTLS
// where you want to use rustls to establish the connection but want to use
// something else to do the encryption/decryption after that.
//
// There are only two things that [KernelConnection] is able to do:
// 1. Compute new traffic secrets when a key update occurs.
// 2. Save received session tickets sent by a server peer.
//
// That's it. Everything else you will need to implement yourself.
//
// # Entry Point
// The entry points into this API are
// [`UnbufferedClientConnection.dangerousIntoKernelConnection`][client-into]
// and
// [`UnbufferedServerConnection.dangerousIntoKernelConnection`][server-into].
//
// In order to actually create an [KernelConnection] all of the following
// must be true:
// - the connection must have completed its handshake,
// - the connection must have no buffered TLS data waiting to be sent, and,
// - the config used to create the connection must have `enableExtractSecrets`
//   set to true.
//
// This sounds fairly complicated to achieve at first glance. However, if you
// drive an unbuffered connection through the handshake until it returns
// [WriteTraffic] then it will end up in an appropriate state to convert
// into an external connection.
//
// # Cipher Suite Confidentiality Limits
// Some cipher suites (notably AES-GCM) have vulnerabilities where they are no
// longer secure once a certain number of messages have been sent. Normally,
// rustls tracks how many messages have been written or read and will
// automatically either refresh keys or emit an error when approaching the
// confidentiality limit of the cipher suite.
//
// [KernelConnection] has no way to track this. It is the responsibility
// of the user of the API to track approximately how many messages have been
// sent and either refresh the traffic keys or abort the connection before the
// confidentiality limit is reached.
//
// You can find the current confidentiality limit by looking at
// [CipherSuiteCommon.confidentialityLimit] for the cipher suite selected
// by the connection.

/**
 * A kernel connection.
 *
 * This does not directly wrap a kernel connection, rather it gives you the
 * minimal interfaces you need to implement a well-behaved TLS connection on
 * top of kTLS.
 *
 * See the [kernel] module docs for more details.
 */
public open class KernelConnection<Data>(
    public var state: KernelState,
    public var peerCertificates: CertificateChain?,
    public var quic: Quic,
    public var negotiatedVersion: ProtocolVersion,
    public var protocol: Protocol,
    public var suite: SupportedCipherSuite,
    public var data: Unit,
) {
    /**
     * Retrieves the ciphersuite agreed with the peer.
     */
    public open fun negotiatedCipherSuite(): SupportedCipherSuite = this.suite

    /**
     * Retrieves the protocol version agreed with the peer.
     */
    public open fun protocolVersion(): ProtocolVersion = this.negotiatedVersion

    /**
     * Update the traffic secret used for encrypting messages sent to the peer.
     *
     * Returns the new traffic secret and initial sequence number to use.
     *
     * In order to use the new secret you should send a TLS 1.3 key update to
     * the peer and then use the new traffic secrets to encrypt any future
     * messages.
     *
     * Note that it is only possible to update the traffic secrets on a TLS 1.3
     * connection. Attempting to do so on a non-TLS 1.3 connection will result
     * in an error.
     */
    public open fun updateTxSecret(): Result<Pair<ULong, ConnectionTrafficSecrets>, Error> {
        // The sequence number always starts at 0 after a key update.
        return this.state.updateSecrets(Direction.Transmit).map({ secret -> Pair(0, secret) })
    }

    /**
     * Update the traffic secret used for decrypting messages received from the
     * peer.
     *
     * Returns the new traffic secret and initial sequence number to use.
     *
     * You should call this method once you receive a TLS 1.3 key update message
     * from the peer.
     *
     * Note that it is only possible to update the traffic secrets on a TLS 1.3
     * connection. Attempting to do so on a non-TLS 1.3 connection will result
     * in an error.
     */
    public open fun updateRxSecret(): Result<Pair<ULong, ConnectionTrafficSecrets>, Error> {
        // The sequence number always starts at 0 after a key update.
        return this.state.updateSecrets(Direction.Receive).map({ secret -> Pair(0, secret) })
    }

    public companion object {
        public fun <Data> new(state: KernelState, common: CommonState): Result<KernelConnection<Data>, Error> {
            return Result.Ok<KernelConnection<Data>, Error>(KernelConnection(state = state, peerCertificates = common.peerCertificates, quic = common.quic, negotiatedVersion = when (val tryResult = common.negotiatedVersion.okOr(Error.HandshakeNotComplete)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<KernelConnection<Data>, Error>(tryResult.errValue()) }, protocol = common.protocol, suite = when (val tryResult = common.suite.okOr(Error.HandshakeNotComplete)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<KernelConnection<Data>, Error>(tryResult.errValue()) }, data = Unit))
        }
    }
}

/**
 * Handle a `newSessionTicket` message from the peer.
 *
 * This will register the session ticket within with rustls so that it can
 * be used to establish future TLS connections.
 *
 * # Getting the right payload
 *
 * This method expects to be passed the inner payload of the handshake
 * message. This means that you will need to parse the header of the
 * handshake message in order to determine the correct payload to pass in.
 * The message format is described in [RFC 8446 section 4][0]. `payload`
 * should not include the `msgType` or `length` fields.
 *
 * Code to parse out the payload should look something like this
 * ```kotlin
 * @file:OptIn(ExperimentalUnsignedTypes.cls)
 *
 * import rustls.ContentType
 * import rustls.HandshakeType
 * import rustls.client.ClientConnectionData
 * import rustls.kernel.KernelConnection
 *
 * public fun doctestEntry(): Result<Unit> {
 *     fun doctest(conn: KernelConnection<ClientConnectionData>, typ: ContentType, message: List<UByte>): Result<Unit> {
 *         var message = message
 *         val conn1: KernelConnection<ClientConnectionData> = conn
 *         val typ1: ContentType = typ
 *         var message1: List<UByte> = message
 *         // Processing for other messages not included in this example
 *         check(typ1 == ContentType.Handshake)
 *         // There may be multiple handshake payloads within a single handshake message.
 *         while (!message1.isEmpty()) {
 *             val (typ3, len, rest1) = when {
 *                 message1.size >= 4 -> {
 *                     val typ2 = message1[0]
 *                     val a = message1[1]
 *                     val b = message1[2]
 *                     val c = message1[3]
 *                     val rest = message1.subList(4, message1.size)
 *                     Triple(HandshakeType.from(typ2), (run { val bytesTmp0 = ubyteArrayOf(0u.toUByte(), a, b, c); ((bytesTmp0[0].toUInt() shl 24) or (bytesTmp0[1].toUInt() shl 16) or (bytesTmp0[2].toUInt() shl 8) or bytesTmp0[3].toUInt()) }).toInt(), rest)
 *                 }
 *                 else -> error("error handling not included in this example")
 *             }
 *             // Processing for other messages not included in this example.
 *             check(typ3 == HandshakeType.NewSessionTicket)
 *             check(rest1.len() >= len) { "invalid handshake message" }
 *             val (payload, rest2) = rest1.splitAt(len)
 *             message1 = rest2
 *             conn1.handleNewSessionTicket(payload).getOrElse { return Result.failure(it) }
 *         }
 *         return Result.success(Unit)
 *     }
 *     return Result.success(Unit)
 * }
 * ```
 *
 * # Errors
 * This method will return an error if:
 * - This connection is not a TLS 1.3 connection (in TLS 1.2 session tickets
 *   are sent as part of the handshake).
 * - The provided payload is not a valid `newSessionTicket` payload or has
 *   extra unparsed trailing data.
 * - An error occurs while the connection updates the session ticket store.
 *
 * [0]: https://datatracker.ietf.org/doc/html/rfc8446#section-4
 */
public fun KernelConnection<ClientConnectionData>.handleNewSessionTicket(payload: List<UByte>): Result<Unit, Error> {
    // We want to return a more specific error here first if this is called
    // on a non-TLS 1.3 connection since a parsing error isn't the real issue
    // here.
    if (this.protocolVersion() != ProtocolVersion.Tlsv13) {
        return Result.Err<Unit, Error>(Error.General("TLS 1.2 session tickets may not be sent once the handshake has completed".into()))
    }
    val nst = when (val tryResult = NewSessionTicketPayloadTls13.readBytes(payload)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
    val cx = KernelContext(peerCertificates = this.peerCertificates, protocol = this.protocol, quic = this.quic)
    return this.state.handleNewSessionTicket(cx, nst)
}

public interface KernelState {
    /**
     * Update the traffic secret for the specified direction on the connection.
     */
    public fun updateSecrets(dir: Direction): Result<ConnectionTrafficSecrets, Error>

    /**
     * Handle a new session ticket.
     *
     * This will only ever be called for client connections, as [KernelConnection]
     * only exposes the relevant API for client connections.
     */
    public fun handleNewSessionTicket(cx: KernelContext, message: NewSessionTicketPayloadTls13): Result<Unit, Error>
}

public open class KernelContext(
    public var peerCertificates: CertificateChain?,
    public var protocol: Protocol,
    public var quic: Quic,
) {
    public open fun isQuic(): Boolean = this.protocol == Protocol.Quic

    public companion object
}

public sealed class Direction {
    public data object Transmit : Direction()
    public data object Receive : Direction()

    public fun rustEquals(other: Direction): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
        Transmit -> 0
        Receive -> 1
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
