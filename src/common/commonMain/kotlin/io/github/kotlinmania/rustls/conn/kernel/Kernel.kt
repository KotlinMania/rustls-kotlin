// port-lint: source conn/kernel.rs
package io.github.kotlinmania.rustls.conn.kernel

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.InvalidMessage
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.Protocol
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.handshake.CertificateChain
import io.github.kotlinmania.rustls.msgs.handshake.NewSessionTicketPayloadTls13
import io.github.kotlinmania.rustls.quic.Quic
import io.github.kotlinmania.rustls.suites.ConnectionTrafficSecrets
import io.github.kotlinmania.rustls.suites.SupportedCipherSuite
import io.github.kotlinmania.rustls.suites.TrafficSecretsWithSequence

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
public sealed class KernelConnection private constructor(
    private val ownedState: KernelState,
    internal val peerCertificates: CertificateChain?,
    internal val quic: Quic,
    private val negotiatedVersion: ProtocolVersion,
    internal val protocol: Protocol,
    private val suite: SupportedCipherSuite,
) : AutoCloseable {
    /**
     * Retrieves the ciphersuite agreed with the peer.
     */

    public fun negotiatedCipherSuite(): SupportedCipherSuite {
        ensureOpen()
        return suite.clone()
    }

    /**
     * Retrieves the protocol version agreed with the peer.
     */

    public fun protocolVersion(): ProtocolVersion {
        ensureOpen()
        return negotiatedVersion
    }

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

    public fun updateTxSecret(): Result<TrafficSecretsWithSequence> {
        ensureOpen()
        return ownedState.updateSecrets(Direction.Transmit).map { TrafficSecretsWithSequence(0uL, it) }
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

    public fun updateRxSecret(): Result<TrafficSecretsWithSequence> {
        ensureOpen()
        return ownedState.updateSecrets(Direction.Receive).map { TrafficSecretsWithSequence(0uL, it) }
    }

    internal fun handleClientTicket(payload: List<UByte>): Result<Unit> {
        ensureOpen()
        if (protocolVersion() != ProtocolVersion.Tlsv13) return Result.failure(Error.General("TLS 1.2 session tickets may not be sent once the handshake has completed"))
        val ticket = NewSessionTicketPayloadTls13.readBytes(payload).getOrElse { return Result.failure(if (it is InvalidMessage) Error.InvalidMessage(it) else it) }
        return ownedState.handleNewSessionTicket(KernelContext(peerCertificates, protocol, quic), ticket)
    }

    public companion object {
        internal fun new(state: KernelState, common: CommonState): Result<KernelConnection> {
            var result: KernelConnection? = null
            var detachedQuic: Quic? = null
            var transferred = false
            try {
                val version = common.negotiatedVersion ?: return Result.failure(Error.HandshakeNotComplete)
                val suite = common.suite ?: return Result.failure(Error.HandshakeNotComplete)
                val quic = common.takeQuic()
                detachedQuic = quic
                result = if (common.side == Side.Client) Client(state, common.peerCertificates, quic, version, common.protocol, suite) else Server(state, common.peerCertificates, quic, version, common.protocol, suite)
                detachedQuic = null
                common.close()
                transferred = true
                return Result.success(result)
            } finally {
                if (!transferred) {
                    try {
                        if (result != null) result.close() else state.close()
                    } finally {
                        try {
                            detachedQuic?.close()
                        } finally {
                            common.close()
                        }
                    }
                }
            }
        }
    }

    public class Client internal constructor(
        state: KernelState,
        certificates: CertificateChain?,
        quic: Quic,
        version: ProtocolVersion,
        protocol: Protocol,
        suite: SupportedCipherSuite,
    ) : KernelConnection(state, certificates, quic, version, protocol, suite) {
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
         * var offset = 0
         * while (offset < message.size) {
         *     require(message.size-offset >= 4)
         *     require(message[offset] == 4u.toUByte())
         *     val len = (message[offset+1].toInt() shl 16) or
         *         (message[offset+2].toInt() shl 8) or message[offset+3].toInt()
         *     offset += 4
         *     require(len <= message.size-offset)
         *     connection.handleNewSessionTicket(message.subList(offset,offset+len)).getOrThrow()
         *     offset += len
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

        public fun handleNewSessionTicket(payload: List<UByte>): Result<Unit> = handleClientTicket(payload)
    }
    public class Server internal constructor(
        state: KernelState,
        certificates: CertificateChain?,
        quic: Quic,
        version: ProtocolVersion,
        protocol: Protocol,
        suite: SupportedCipherSuite,
    ) : KernelConnection(state, certificates, quic, version, protocol, suite)
    private var closed = false
    private fun ensureOpen() {
        check(!closed) { "kernel connection has been closed" }
    }
    public override fun close() {
        if (!closed) {
            closed = true
            try {
                ownedState.close()
            } finally {
                quic.close()
            }
        }
    }
}

internal interface KernelState : AutoCloseable {
    /** Release the owned connection state and secrets. Closing must be idempotent. */
    override fun close()

    /** Update the traffic secret for the specified direction on the connection. */
    fun updateSecrets(dir: Direction): Result<ConnectionTrafficSecrets>

    /** Handle a new session ticket, used only for client connections. */
    fun handleNewSessionTicket(cx: KernelContext, message: NewSessionTicketPayloadTls13): Result<Unit>
}

internal class KernelContext(
    internal val peerCertificates: CertificateChain?,
    internal val protocol: Protocol,
    internal val quic: Quic,
) {
    internal fun isQuic(): Boolean = protocol == Protocol.Quic
}

internal enum class Direction {
    Transmit,
    Receive,
}
