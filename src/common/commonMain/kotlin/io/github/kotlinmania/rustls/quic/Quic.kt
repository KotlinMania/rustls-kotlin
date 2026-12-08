// port-lint: source quic.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.quic

import io.github.kotlinmania.rustlang.alloc.alloc.Global
import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.fmt.DebugStruct
import io.github.kotlinmania.rustlang.core.mem.RustMutableReference
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.client.clientconn.ClientConfig
import io.github.kotlinmania.rustls.client.clientconn.ClientConnectionData
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.DEFAULT_BUFFER_LIMIT
import io.github.kotlinmania.rustls.commonstate.Protocol
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.conn.ConnectionCore
import io.github.kotlinmania.rustls.crypto.cipher.AeadKey
import io.github.kotlinmania.rustls.crypto.cipher.Iv
import io.github.kotlinmania.rustls.crypto.tls13.Hkdf
import io.github.kotlinmania.rustls.crypto.tls13.HkdfExpander
import io.github.kotlinmania.rustls.crypto.tls13.OkmBlock
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.deframer.buffers.DeframerVecBuffer
import io.github.kotlinmania.rustls.msgs.deframer.buffers.Locator
import io.github.kotlinmania.rustls.msgs.handshake.ClientExtensionsInput
import io.github.kotlinmania.rustls.msgs.handshake.ServerExtensionsInput
import io.github.kotlinmania.rustls.msgs.handshake.TransportParameters
import io.github.kotlinmania.rustls.msgs.message.inbound.InboundPlainMessage
import io.github.kotlinmania.rustls.server.serverconn.ServerConfig
import io.github.kotlinmania.rustls.server.serverconn.ServerConnectionData
import io.github.kotlinmania.rustls.tls13.Tls13CipherSuite
import io.github.kotlinmania.rustls.tls13.keyschedule.hkdfExpandLabel
import io.github.kotlinmania.rustls.tls13.keyschedule.hkdfExpandLabelAeadKey
import io.github.kotlinmania.rustls.tls13.keyschedule.hkdfExpandLabelBlock
import io.github.kotlinmania.rustls.vecbuf.ChunkVecBuffer

/**
 * A QUIC client or server connection.
 */
public sealed class Connection {
    /**
     * A client connection
     */
    public data class Client(public var value: ClientConnection) : Connection()
    /**
     * A server connection
     */
    public data class Server(public var value: ServerConnection) : Connection()

    /**
     * Return the TLS-encoded transport parameters for the session's peer.
     *
     * See [ConnectionCommon.quicTransportParameters] for more details.
     */
    public open fun quicTransportParameters(): List<UByte>? =
        when (this) {
            is Client -> {
                val (conn) = this as Client
                conn.quicTransportParameters()
            }
            is Server -> {
                val (conn1) = this as Server
                conn1.quicTransportParameters()
            }
        }

    /**
     * Compute the keys for encrypting/decrypting 0-RTT packets, if available
     */
    public open fun zeroRttKeys(): DirectionalKeys? =
        when (this) {
            is Client -> {
                val (conn) = this as Client
                conn.zeroRttKeys()
            }
            is Server -> {
                val (conn1) = this as Server
                conn1.zeroRttKeys()
            }
        }

    /**
     * Consume unencrypted TLS handshake data.
     *
     * Handshake data obtained from separate encryption levels should be supplied in separate calls.
     */
    public open fun readHs(plaintext: List<UByte>): Result<Unit, Error> =
        when (this) {
            is Client -> {
                val (conn) = this as Client
                conn.readHs(plaintext)
            }
            is Server -> {
                val (conn1) = this as Server
                conn1.readHs(plaintext)
            }
        }

    /**
     * Emit unencrypted TLS handshake data.
     *
     * When this returns `Some(_)`, the new keys must be used for future handshake data.
     */
    public open fun writeHs(buf: MutableList<UByte>): KeyChange? =
        when (this) {
            is Client -> {
                val (conn) = this as Client
                conn.writeHs(buf)
            }
            is Server -> {
                val (conn1) = this as Server
                conn1.writeHs(buf)
            }
        }

    /**
     * Emit the TLS description code of a fatal alert, if one has arisen.
     *
     * Check after `readHs` returns `Err(_)`.
     */
    public open fun alert(): AlertDescription? =
        when (this) {
            is Client -> {
                val (conn) = this as Client
                conn.alert()
            }
            is Server -> {
                val (conn1) = this as Server
                conn1.alert()
            }
        }

    /**
     * Derives key material from the agreed connection secrets.
     *
     * This function fills in `output` with `output.len()` bytes of key
     * material derived from the master session secret using `label`
     * and `context` for diversification. Ownership of the buffer is taken
     * by the function and returned via the Ok result to ensure no key
     * material leaks if the function fails.
     *
     * See RFC5705 for more details on what this does and is for.
     *
     * For TLS1.3 connections, this function does not use the
     * "early" exporter at any point.
     *
     * This function fails if called prior to the handshake completing;
     * check with [CommonState.isHandshaking] first.
     */
    public open fun <T : AsMut<List<UByte>>> exportKeyingMaterial(output: T, label: List<UByte>, context: List<UByte>?): Result<T, Error> =
        when (this) {
            is Client -> {
                val (conn) = this as Client
                conn.core.exportKeyingMaterial(output, label, context)
            }
            is Server -> {
                val (conn1) = this as Server
                conn1.core.exportKeyingMaterial(output, label, context)
            }
        }

    public open fun deref(): CommonState =
        when (this) {
            is Client -> {
                val (conn) = this as Client
                conn.core.commonState
            }
            is Server -> {
                val (conn1) = this as Server
                conn1.core.commonState
            }
        }

    public open fun derefMut(): CommonState =
        when (this) {
            is Client -> {
                val (conn) = this as Client
                conn.core.commonState
            }
            is Server -> {
                val (conn1) = this as Server
                conn1.core.commonState
            }
        }

    public companion object {
        public fun from(c: ClientConnection): Connection = Connection.Client(c)

        public fun from(c: ServerConnection): Connection = Connection.Server(c)
    }
}

/**
 * A QUIC client connection.
 */
public open class ClientConnection internal constructor(
    innerCtorArg: ConnectionCommon<ClientConnectionData>,
) {
    public var inner: ConnectionCommon<ClientConnectionData> = innerCtorArg
        internal set

    /**
     * Returns True if the server signalled it will process early data.
     *
     * If you sent early data and this returns false at the end of the
     * handshake then the server will not process the data.  This
     * is not an error, but you may wish to resend the data.
     */
    public open fun isEarlyDataAccepted(): Boolean = this.inner.core.isEarlyDataAccepted()

    /**
     * Returns the number of TLS1.3 tickets that have been received.
     */
    public open fun tls13TicketsReceived(): UInt = this.inner.tls13TicketsReceived

    public open fun deref(): ConnectionCommon<ClientConnectionData> = this.inner

    public open fun derefMut(): ConnectionCommon<ClientConnectionData> = this.inner

    public open fun fmt(f: StringBuilder) {
        DebugStruct(f, "quic::ClientConnection").finish()
    }

    public companion object {
        public operator fun invoke(
            inner: ConnectionCommon<ClientConnectionData>,
        ): ClientConnection = ClientConnection(
            innerCtorArg = inner,
        )

        /**
         * Make a new QUIC ClientConnection.
         *
         * This differs from `ClientConnection.new()` in that it takes an extra `params` argument,
         * which contains the TLS-encoded transport parameters to send.
         */
        public fun new(config: ClientConfig, quicVersion: Version, name: ServerName, params: List<UByte>): Result<ClientConnection, Error> = ClientConnection.newWithAlpn(config.clone(), quicVersion, name, params, config.alpnProtocols.clone())

        /**
         * Make a new QUIC ClientConnection with custom ALPN protocols.
         */
        public fun newWithAlpn(config: ClientConfig, quicVersion: Version, name: ServerName, params: List<UByte>, alpnProtocols: List<List<UByte>>): Result<ClientConnection, Error> {
            if (!config.supportsVersion(ProtocolVersion.Tlsv13)) {
                return Result.Err<ClientConnection, Error>(Error.General("TLS 1.3 support is required for QUIC".into()))
            }
            if (!config.supportsProtocol(Protocol.Quic)) {
                return Result.Err<ClientConnection, Error>(Error.General("at least one ciphersuite must support QUIC".into()))
            }
            val exts =
                ClientExtensionsInput.fromAlpn(alpnProtocols).copy(transportParameters = when (quicVersion) {
                    Version.V1Draft -> TransportParameters.QuicDraft(Payload.new(params))
                    Version.V1, Version.V2 -> TransportParameters.Quic(Payload.new(params))
                })
            var inner = when (val tryResult = ConnectionCore.forClient(config, name, exts, Protocol.Quic)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ClientConnection, Error>(tryResult.errValue()) }
            inner.commonState.quic.version = quicVersion
            return Result.Ok<ClientConnection, Error>(ClientConnection(inner = inner.into()))
        }
    }
}

/**
 * A QUIC server connection.
 */
public open class ServerConnection internal constructor(
    innerCtorArg: ConnectionCommon<ServerConnectionData>,
) {
    public var inner: ConnectionCommon<ServerConnectionData> = innerCtorArg
        internal set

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

    public open fun deref(): ConnectionCommon<ServerConnectionData> = this.inner

    public open fun derefMut(): ConnectionCommon<ServerConnectionData> = this.inner

    public open fun fmt(f: StringBuilder) {
        DebugStruct(f, "quic::ServerConnection").finish()
    }

    public companion object {
        public operator fun invoke(
            inner: ConnectionCommon<ServerConnectionData>,
        ): ServerConnection = ServerConnection(
            innerCtorArg = inner,
        )

        /**
         * Make a new QUIC ServerConnection.
         *
         * This differs from `ServerConnection.new()` in that it takes an extra `params` argument,
         * which contains the TLS-encoded transport parameters to send.
         */
        public fun new(config: ServerConfig, quicVersion: Version, params: List<UByte>): Result<ServerConnection, Error> {
            if (!config.supportsVersion(ProtocolVersion.Tlsv13)) {
                return Result.Err<ServerConnection, Error>(Error.General("TLS 1.3 support is required for QUIC".into()))
            }
            if (!config.supportsProtocol(Protocol.Quic)) {
                return Result.Err<ServerConnection, Error>(Error.General("at least one ciphersuite must support QUIC".into()))
            }
            if (config.maxEarlyDataSize != 0u && config.maxEarlyDataSize != 0xffffffffu) {
                return Result.Err<ServerConnection, Error>(Error.General("QUIC sessions must set a max early data of 0 or 2^32-1".into()))
            }
            val exts =
                ServerExtensionsInput(transportParameters = when (quicVersion) {
                    Version.V1Draft -> TransportParameters.QuicDraft(Payload.new(params))
                    Version.V1, Version.V2 -> TransportParameters.Quic(Payload.new(params))
                })
            val core = when (val tryResult = ConnectionCore.forServer(config, exts)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ServerConnection, Error>(tryResult.errValue()) }
            core.commonState.protocol = Protocol.Quic
            core.commonState.quic.version = quicVersion
            return Result.Ok<ServerConnection, Error>(ServerConnection(inner = core.into()))
        }
    }
}

/**
 * A shared interface for QUIC connections.
 */
public open class ConnectionCommon<Data>(
    public var core: ConnectionCore<Data>,
    public var deframerBuffer: DeframerVecBuffer,
    public var sendablePlaintext: ChunkVecBuffer,
) {
    /**
     * Return the TLS-encoded transport parameters for the session's peer.
     *
     * While the transport parameters are technically available prior to the
     * completion of the handshake, they cannot be fully trusted until the
     * handshake completes, and reliance on them should be minimized.
     * However, any tampering with the parameters will cause the handshake
     * to fail.
     */
    public open fun quicTransportParameters(): List<UByte>? = this.core.commonState.quic.params?.let({ v -> v.asRef() })

    /**
     * Compute the keys for encrypting/decrypting 0-RTT packets, if available
     */
    public open fun zeroRttKeys(): DirectionalKeys? {
        val suite = (this.core.commonState.suite.andThen({ suite -> suite.tls13() }) ?: return null)
        return DirectionalKeys.new(suite, (suite.quic ?: return null), (this.core.commonState.quic.earlySecret ?: return null), this.core.commonState.quic.version)
    }

    /**
     * Consume unencrypted TLS handshake data.
     *
     * Handshake data obtained from separate encryption levels should be supplied in separate calls.
     */
    public open fun readHs(plaintext: List<UByte>): Result<Unit, Error> {
        val range = this.deframerBuffer.extend(plaintext)
        this.core.hsDeframer.inputMessage(InboundPlainMessage(typ = ContentType.Handshake, version = ProtocolVersion.Tlsv13, payload = this.deframerBuffer.filled()[range.clone()]), Locator.new(this.deframerBuffer.filled()), range.end)
        when (val tryResult = this.core.hsDeframer.coalesce(this.deframerBuffer.filledMut())) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
        when (val tryResult = this.core.processNewPackets(this.deframerBuffer, this.sendablePlaintext)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
        return Result.Ok<Unit, Error>(Unit)
    }

    /**
     * Emit unencrypted TLS handshake data.
     *
     * When this returns `Some(_)`, the new keys must be used for future handshake data.
     */
    public open fun writeHs(buf: MutableList<UByte>): KeyChange? = this.core.commonState.quic.writeHs(buf)

    /**
     * Emit the TLS description code of a fatal alert, if one has arisen.
     *
     * Check after `readHs` returns `Err(_)`.
     */
    public open fun alert(): AlertDescription? = this.core.commonState.quic.alert

    public open fun deref(): CommonState = this.core.commonState

    public open fun derefMut(): CommonState = this.core.commonState

    public companion object {
        public fun <Data> from(core: ConnectionCore<Data>): ConnectionCommon<Data> = ConnectionCommon(core = core, deframerBuffer = DeframerVecBuffer.default(), sendablePlaintext = ChunkVecBuffer.new(DEFAULT_BUFFER_LIMIT))
    }
}

public open class Quic internal constructor(
    /**
     * QUIC transport parameters received from the peer during the handshake
     */
    public var params: List<UByte>?,
    public var alert: AlertDescription?,
    hsQueueCtorArg: VecDeque<Pair<Boolean, List<UByte>>, Global>,
    public var earlySecret: OkmBlock?,
    public var hsSecrets: Secrets?,
    public var trafficSecrets: Secrets?,
    /**
     * Whether keys derived from trafficSecrets have been passed to the QUIC implementation
     */
    public var returnedTrafficKeys: Boolean,
    public var version: Version,
) {
    public var hsQueue: VecDeque<Pair<Boolean, List<UByte>>, Global> = hsQueueCtorArg
        internal set

    public open fun writeHs(buf: MutableList<UByte>): KeyChange? {
        while (true) {
            val matchVal = this.hsQueue.removeFirstOrNull()
            if (matchVal == null) break
            val msg = matchVal.second
            buf.addAll(msg)
            run {
                val matchVal1 = this.hsQueue.front()
                if (matchVal1 != null && matchVal1.first == true) {
                    if (this.hsSecrets != null) {
                        // Allow the caller to switch keys before proceeding.
                        break
                    }
                }
            }
        }
        when (val matchVal2 = this.hsSecrets.also { this.hsSecrets = null }) {
            null -> {}
            else -> {
                val secrets = matchVal2
                return KeyChange.Handshake(keys = Keys.new(secrets))
            }
        }
        when (val matchVal3 = this.trafficSecrets.also { this.trafficSecrets = null }) {
            null -> {}
            else -> {
                val secrets1 = matchVal3
                if (!this.returnedTrafficKeys) {
                    this.returnedTrafficKeys = true
                    val keys = Keys.new(secrets1)
                    secrets1.update()
                    return KeyChange.OneRtt(keys = keys, next = secrets1)
                }
            }
        }
        return null
    }

    public companion object {
        public operator fun invoke(
            params: List<UByte>?,
            alert: AlertDescription?,
            hsQueue: VecDeque<Pair<Boolean, List<UByte>>, Global>,
            earlySecret: OkmBlock?,
            hsSecrets: Secrets?,
            trafficSecrets: Secrets?,
            returnedTrafficKeys: Boolean,
            version: Version,
        ): Quic = Quic(
            params = params,
            alert = alert,
            hsQueueCtorArg = hsQueue,
            earlySecret = earlySecret,
            hsSecrets = hsSecrets,
            trafficSecrets = trafficSecrets,
            returnedTrafficKeys = returnedTrafficKeys,
            version = version,
        )
    }
}

/**
 * Secrets used to encrypt/decrypt traffic
 */
public open class Secrets(
    /**
     * Secret used to encrypt packets transmitted by the client
     */
    public var client: OkmBlock,
    /**
     * Secret used to encrypt packets transmitted by the server
     */
    public var server: OkmBlock,
    /**
     * Cipher suite used with these secrets
     */
    public var suite: Tls13CipherSuite,
    public var quic: Algorithm,
    public var side: Side,
    public var version: Version,
) {
    public open fun clone(): Secrets = Secrets(client, server, suite, quic, side, version)

    /**
     * Derive the next set of packet keys
     */
    public open fun nextPacketKeys(): PacketKeySet {
        val keys = PacketKeySet.new(this)
        this.update()
        return keys
    }

    public open fun update() {
        this.client = hkdfExpandLabelBlock(this.suite.hkdfProvider.expanderForOkm(this.client).asRef(), this.version.keyUpdateLabel(), listOf())
        this.server = hkdfExpandLabelBlock(this.suite.hkdfProvider.expanderForOkm(this.server).asRef(), this.version.keyUpdateLabel(), listOf())
    }

    public open fun localRemote(): Pair<OkmBlock, OkmBlock> =
        when (this.side) {
            Side.Client -> Pair(this.client, this.server)
            Side.Server -> Pair(this.server, this.client)
        }

    public companion object {
        public fun new(client: OkmBlock, server: OkmBlock, suite: Tls13CipherSuite, quic: Algorithm, side: Side, version: Version): Secrets = Secrets(client = client, server = server, suite = suite, quic = quic, side = side, version = version)
    }
}

/**
 * Keys used to communicate in a single direction
 */
public open class DirectionalKeys(
    /**
     * Encrypts or decrypts a packet's headers
     */
    public var header: HeaderProtectionKey,
    /**
     * Encrypts or decrypts the payload of a packet
     */
    public var packet: PacketKey,
) {
    public companion object {
        public fun new(suite: Tls13CipherSuite, quic: Algorithm, secret: OkmBlock, version: Version): DirectionalKeys {
            val builder = KeyBuilder.new(secret, version, quic, suite.hkdfProvider)
            return DirectionalKeys(header = builder.headerProtectionKey(), packet = builder.packetKey())
        }
    }
}

/**
 * All AEADs we support have 16-byte tags.
 */
public val TAG_LEN: Int = 16

/**
 * Authentication tag from an AEAD seal operation.
 */
public open class Tag(
    public var value: UByteArray,
) : AsRef<List<UByte>> {
    public var field0: UByteArray
        get() = value
        set(v) {
            value = v
        }

    public open fun asRef(): List<UByte> = this.value

    public companion object {
        public fun from(value: List<UByte>): Tag {
            val array = UByteArray(TAG_LEN) { 0u.toUByte() }
            run { val dstTmp0 = array; val srcTmp0 = value; for (idxTmp0 in srcTmp0.indices) dstTmp0[idxTmp0] = srcTmp0[idxTmp0] }
            return Tag(array)
        }
    }
}

/**
 * How a `Tls13CipherSuite` generates `PacketKey`s and `HeaderProtectionKey`s.
 */
public interface Algorithm {
    /**
     * Produce a `PacketKey` encrypter/decrypter for this suite.
     *
     * `suite` is the entire suite this `Algorithm` appeared in.
     * `key` and `iv` is the key material to use.
     */
    public fun packetKey(key: AeadKey, iv: Iv): PacketKey

    /**
     * Produce a `HeaderProtectionKey` encrypter/decrypter for this suite.
     *
     * `key` is the key material, which is `aeadKeyLen()` bytes in length.
     */
    public fun headerProtectionKey(key: AeadKey): HeaderProtectionKey

    /**
     * The length in bytes of keys for this Algorithm.
     *
     * This controls the size of `AeadKey`s presented to `packetKey()` and `headerProtectionKey()`.
     */
    public fun aeadKeyLen(): Int

    /**
     * Whether this algorithm is FIPS-approved.
     */
    public fun fips(): Boolean = false
}

/**
 * A QUIC header protection key
 */
public interface HeaderProtectionKey {
    /**
     * Adds QUIC Header Protection.
     *
     * `sample` must contain the sample of encrypted payload; see
     * [Header Protection Sample].
     *
     * `first` must reference the first byte of the header, referred to as
     * `packet[0]` in [Header Protection Application].
     *
     * `packetNumber` must reference the Packet Number field; this is
     * `packet[pnOffset: pnOffset + pnLength]` in [Header Protection Application].
     *
     * Returns an error without modifying anything if `sample` is not
     * the correct length (see [Header Protection Sample] and [Self.sampleLen]),
     * or `packetNumber` is longer than allowed (see [Packet Number Encoding and Decoding]).
     *
     * Otherwise, `first` and `packetNumber` will have the header protection added.
     *
     * [Header Protection Application]: https://datatracker.ietf.org/doc/html/rfc9001#section-5.4.1
     * [Header Protection Sample]: https://datatracker.ietf.org/doc/html/rfc9001#section-5.4.2
     * [Packet Number Encoding and Decoding]: https://datatracker.ietf.org/doc/html/rfc9000#section-17.1
     */
    public fun encryptInPlace(sample: List<UByte>, first: RustMutableReference<UByte>, packetNumber: MutableList<UByte>): Result<Unit, Error>

    /**
     * Removes QUIC Header Protection.
     *
     * `sample` must contain the sample of encrypted payload; see
     * [Header Protection Sample].
     *
     * `first` must reference the first byte of the header, referred to as
     * `packet[0]` in [Header Protection Application].
     *
     * `packetNumber` must reference the Packet Number field; this is
     * `packet[pnOffset: pnOffset + pnLength]` in [Header Protection Application].
     *
     * Returns an error without modifying anything if `sample` is not
     * the correct length (see [Header Protection Sample] and [Self.sampleLen]),
     * or `packetNumber` is longer than allowed (see
     * [Packet Number Encoding and Decoding]).
     *
     * Otherwise, `first` and `packetNumber` will have the header protection removed.
     *
     * [Header Protection Application]: https://datatracker.ietf.org/doc/html/rfc9001#section-5.4.1
     * [Header Protection Sample]: https://datatracker.ietf.org/doc/html/rfc9001#section-5.4.2
     * [Packet Number Encoding and Decoding]: https://datatracker.ietf.org/doc/html/rfc9000#section-17.1
     */
    public fun decryptInPlace(sample: List<UByte>, first: RustMutableReference<UByte>, packetNumber: MutableList<UByte>): Result<Unit, Error>

    /**
     * Expected sample length for the key's algorithm
     */
    public fun sampleLen(): Int
}

/**
 * Keys to encrypt or decrypt the payload of a packet
 */
public interface PacketKey {
    /**
     * Encrypt a QUIC packet
     *
     * Takes a `packetNumber`, used to derive the nonce; the packet `header`, which is used as
     * the additional authenticated data; and the `payload`. The authentication tag is returned if
     * encryption succeeds.
     *
     * Fails if and only if the payload is longer than allowed by the cipher suite's AEAD algorithm.
     */
    public fun encryptInPlace(packetNumber: ULong, header: List<UByte>, payload: MutableList<UByte>): Result<Tag, Error>

    /**
     * Encrypts a multipath QUIC packet
     *
     * Takes a `pathId` and `packetNumber`, used to derive the nonce; the packet `header`, which is used as
     * the additional authenticated data; and the `payload`. The authentication tag is returned if
     * encryption succeeds.
     *
     * Fails if and only if the payload is longer than allowed by the cipher suite's AEAD algorithm.
     *
     * See <https://www.ietf.org/archive/id/draft-ietf-quic-multipath-11.html#name-nonce-calculation>.
     */
    public fun encryptInPlaceForPath(pathId: UInt, packetNumber: ULong, header: List<UByte>, payload: MutableList<UByte>): Result<Tag, Error> = Result.Err<Tag, Error>(Error.EncryptError)

    /**
     * Decrypt a QUIC packet
     *
     * Takes the packet `header`, which is used as the additional authenticated data, and the
     * `payload`, which includes the authentication tag.
     *
     * If the return value is `Ok`, the decrypted payload can be found in `payload`, up to the
     * length found in the return value.
     */
    public fun decryptInPlace(packetNumber: ULong, header: List<UByte>, payload: MutableList<UByte>): Result<List<UByte>, Error>

    /**
     * Decrypt a multipath QUIC packet
     *
     * Takes a `pathId` and `packetNumber`, used to derive the nonce; the packet `header`, which is used as
     * the additional authenticated data; and the `payload`. The authentication tag is returned if
     * encryption succeeds.
     *
     * If the return value is `Ok`, the decrypted payload can be found in `payload`, up to the
     * length found in the return value.
     *
     * See <https://www.ietf.org/archive/id/draft-ietf-quic-multipath-11.html#name-nonce-calculation>.
     */
    public fun decryptInPlaceForPath(pathId: UInt, packetNumber: ULong, header: List<UByte>, payload: MutableList<UByte>): Result<List<UByte>, Error> = Result.Err<List<UByte>, Error>(Error.DecryptError)

    /**
     * Tag length for the underlying AEAD algorithm
     */
    public fun tagLen(): Int

    /**
     * Number of QUIC messages that can be safely encrypted with a single key of this type.
     *
     * Once a `MessageEncrypter` produced for this suite has encrypted more than
     * `confidentialityLimit` messages, an attacker gains an advantage in distinguishing it
     * from an ideal pseudorandom permutation (PRP).
     *
     * This is to be set on the assumption that messages are maximally sized --
     * 2 ** 16. For non-QUIC TCP connections see [`CipherSuiteCommon.confidentialityLimit`][csc-limit].
     */
    public fun confidentialityLimit(): ULong

    /**
     * Number of QUIC messages that can be safely decrypted with a single key of this type
     *
     * Once a `MessageDecrypter` produced for this suite has failed to decrypt `integrityLimit`
     * messages, an attacker gains an advantage in forging messages.
     *
     * This is not relevant for TLS over TCP (which is also implemented in this crate)
     * because a single failed decryption is fatal to the connection.
     * However, this quantity is used by QUIC.
     */
    public fun integrityLimit(): ULong
}

/**
 * Packet protection keys for bidirectional 1-RTT communication
 */
public open class PacketKeySet(
    /**
     * Encrypts outgoing packets
     */
    public var local: PacketKey,
    /**
     * Decrypts incoming packets
     */
    public var remote: PacketKey,
) {
    public companion object {
        public fun new(secrets: Secrets): PacketKeySet {
            val (local, remote) = secrets.localRemote()
            val (version, alg, hkdf) = Triple(secrets.version, secrets.quic, secrets.suite.hkdfProvider)
            return PacketKeySet(local = KeyBuilder.new(local, version, alg, hkdf).packetKey(), remote = KeyBuilder.new(remote, version, alg, hkdf).packetKey())
        }
    }
}

public open class KeyBuilder(
    public var expander: HkdfExpander,
    public var version: Version,
    public var alg: Algorithm,
) {
    /**
     * Derive packet keys
     */
    public open fun packetKey(): PacketKey {
        val aeadKeyLen = this.alg.aeadKeyLen()
        val packetKey = hkdfExpandLabelAeadKey(this.expander.asRef(), aeadKeyLen, this.version.packetKeyLabel(), listOf())
        val packetIv = hkdfExpandLabel(this.expander.asRef(), this.version.packetIvLabel(), listOf())
        return this.alg.packetKey(packetKey, packetIv)
    }

    /**
     * Derive header protection keys
     */
    public open fun headerProtectionKey(): HeaderProtectionKey {
        val headerKey = hkdfExpandLabelAeadKey(this.expander.asRef(), this.alg.aeadKeyLen(), this.version.headerKeyLabel(), listOf())
        return this.alg.headerProtectionKey(headerKey)
    }

    public companion object {
        public fun new(secret: OkmBlock, version: Version, alg: Algorithm, hkdf: Hkdf): KeyBuilder = KeyBuilder(expander = hkdf.expanderForOkm(secret), version = version, alg = alg)
    }
}

/**
 * Produces QUIC initial keys from a TLS 1.3 ciphersuite and a QUIC key generation algorithm.
 */
public open class Suite(
    /**
     * The TLS 1.3 ciphersuite used to derive keys.
     */
    public var suite: Tls13CipherSuite,
    /**
     * The QUIC key generation algorithm used to derive keys.
     */
    public var quic: Algorithm,
) {
    public open fun clone(): Suite = Suite(suite, quic)

    /**
     * Produce a set of initial keys given the connection ID, side and version
     */
    public open fun keys(clientDstConnectionId: List<UByte>, side: Side, version: Version): Keys = Keys.initial(version, this.suite, this.quic, clientDstConnectionId, side)

    public companion object
}

/**
 * Complete set of keys used to communicate with the peer
 */
public open class Keys(
    /**
     * Encrypts outgoing packets
     */
    public var local: DirectionalKeys,
    /**
     * Decrypts incoming packets
     */
    public var remote: DirectionalKeys,
) {
    public companion object {
        /**
         * Construct keys for use with initial packets
         */
        public fun initial(version: Version, suite: Tls13CipherSuite, quic: Algorithm, clientDstConnectionId: List<UByte>, side: Side): Keys {
            val CLIENT_LABEL: List<UByte> = "client in".encodeToByteArray().map { it.toUByte() }
            val SERVER_LABEL: List<UByte> = "server in".encodeToByteArray().map { it.toUByte() }
            val salt = version.initialSalt()
            val hsSecret = suite.hkdfProvider.extractFromSecret(salt, clientDstConnectionId)
            val secrets = Secrets(version = version, client = hkdfExpandLabelBlock(hsSecret.asRef(), CLIENT_LABEL, listOf()), server = hkdfExpandLabelBlock(hsSecret.asRef(), SERVER_LABEL, listOf()), suite = suite, quic = quic, side = side)
            return Keys.new(secrets)
        }

        public fun new(secrets: Secrets): Keys {
            val (local, remote) = secrets.localRemote()
            return Keys(local = DirectionalKeys.new(secrets.suite, secrets.quic, local, secrets.version), remote = DirectionalKeys.new(secrets.suite, secrets.quic, remote, secrets.version))
        }
    }
}

/**
 * Key material for use in QUIC packet spaces
 *
 * QUIC uses 4 different sets of keys (and progressive key updates for long-running connections):
 *
 * * Initial: these can be created from [Keys.initial]
 * * 0-RTT keys: can be retrieved from [ConnectionCommon.zeroRttKeys]
 * * Handshake: these are returned from [ConnectionCommon.writeHs] after `ClientHello` and
 *   `ServerHello` messages have been exchanged
 * * 1-RTT keys: these are returned from [ConnectionCommon.writeHs] after the handshake is done
 *
 * Once the 1-RTT keys have been exchanged, either side may initiate a key update. Progressive
 * update keys can be obtained from the [Secrets] returned in [KeyChange.OneRtt]. Note that
 * only packet keys are updated by key updates; header protection keys remain the same.
 */
public sealed class KeyChange {
    /**
     * Keys for the handshake space
     */
    public data class Handshake(public var keys: Keys) : KeyChange()
    /**
     * Keys for 1-RTT data
     */
    public data class OneRtt(public var keys: Keys, public var next: Secrets) : KeyChange()
}

/**
 * QUIC protocol version
 *
 * Governs version-specific behavior in the TLS layer
 */
public sealed class Version {
    /**
     * Draft versions 29, 30, 31 and 32
     */
    public data object V1Draft : Version()
    /**
     * First stable RFC
     */
    public data object V1 : Version()
    /**
     * Anti-ossification variant of V1
     */
    public data object V2 : Version()

    private fun kmDiscriminant(): Int =
        when (this) {
        V1Draft -> 0
        V1 -> 1
        V2 -> 2
        }

    public fun toByte(): Byte = kmDiscriminant().toByte()

    public fun toUByte(): UByte = kmDiscriminant().toUByte()

    public fun toShort(): Short = kmDiscriminant().toShort()

    public fun toUShort(): UShort = kmDiscriminant().toUShort()

    public fun toInt(): Int = kmDiscriminant()

    public fun toUInt(): UInt = kmDiscriminant().toUInt()

    public fun toLong(): Long = kmDiscriminant().toLong()

    public fun toULong(): ULong = kmDiscriminant().toULong()

    public open fun initialSalt(): UByteArray =
        when (this) {
            Version.V1Draft -> listOf(0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99)
            Version.V1 -> listOf(0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a)
            Version.V2 -> listOf(0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9)
        }

    /**
     * Key derivation label for packet keys.
     */
    public open fun packetKeyLabel(): List<UByte> =
        when (this) {
            Version.V1Draft, Version.V1 -> "quic key".encodeToByteArray()
            Version.V2 -> "quicv2 key".encodeToByteArray()
        }

    /**
     * Key derivation label for packet "IV"s.
     */
    public open fun packetIvLabel(): List<UByte> =
        when (this) {
            Version.V1Draft, Version.V1 -> "quic iv".encodeToByteArray()
            Version.V2 -> "quicv2 iv".encodeToByteArray()
        }

    /**
     * Key derivation for header keys.
     */
    public open fun headerKeyLabel(): List<UByte> =
        when (this) {
            Version.V1Draft, Version.V1 -> "quic hp".encodeToByteArray()
            Version.V2 -> "quicv2 hp".encodeToByteArray()
        }

    public open fun keyUpdateLabel(): List<UByte> =
        when (this) {
            Version.V1Draft, Version.V1 -> "quic ku".encodeToByteArray()
            Version.V2 -> "quicv2 ku".encodeToByteArray()
        }
}
