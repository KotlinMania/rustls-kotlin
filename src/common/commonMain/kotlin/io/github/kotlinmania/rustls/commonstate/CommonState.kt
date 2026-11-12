// port-lint: source common_state.rs
package io.github.kotlinmania.rustls.commonstate

import io.github.kotlinmania.log.Arguments
import io.github.kotlinmania.log.debug
import io.github.kotlinmania.log.error
import io.github.kotlinmania.log.warn
import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.InvalidMessage
import io.github.kotlinmania.rustls.PeerMisbehaved
import io.github.kotlinmania.rustls.conn.kernel.KernelState
import io.github.kotlinmania.rustls.conn.unbuffered.EncryptError
import io.github.kotlinmania.rustls.conn.unbuffered.InsufficientSizeError
import io.github.kotlinmania.rustls.crypto.SupportedKxGroup
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.HandshakeType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.hashhs.HandshakeHash
import io.github.kotlinmania.rustls.msgs.alert.AlertMessagePayload
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.codec.MutableByteSlice
import io.github.kotlinmania.rustls.msgs.enums.AlertLevel
import io.github.kotlinmania.rustls.msgs.enums.KeyUpdateRequest
import io.github.kotlinmania.rustls.msgs.fragmenter.MessageFragmenter
import io.github.kotlinmania.rustls.msgs.handshake.CertificateChain
import io.github.kotlinmania.rustls.msgs.handshake.HandshakeMessagePayload
import io.github.kotlinmania.rustls.msgs.handshake.ProtocolName
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.msgs.message.MessagePayload
import io.github.kotlinmania.rustls.msgs.message.PlainMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundChunks
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundOpaqueMessage
import io.github.kotlinmania.rustls.msgs.message.outbound.OutboundPlainMessage
import io.github.kotlinmania.rustls.quic.QueuedHandshake
import io.github.kotlinmania.rustls.quic.Quic
import io.github.kotlinmania.rustls.recordlayer.PreEncryptAction
import io.github.kotlinmania.rustls.recordlayer.RecordLayer
import io.github.kotlinmania.rustls.suites.PartiallyExtractedSecrets
import io.github.kotlinmania.rustls.suites.SupportedCipherSuite
import io.github.kotlinmania.rustls.tls12.ConnectionSecrets
import io.github.kotlinmania.rustls.vecbuf.ChunkVecBuffer
import io.github.kotlinmania.rustlspkitypes.CertificateDer

/**
 * Connection state common to both client and server connections.
 */
public class CommonState private constructor(
    internal val side: Side,
) : AutoCloseable {
    internal var negotiatedVersion: ProtocolVersion? = null
    internal var handshakeKind: HandshakeKind? = null
    internal val recordLayer: RecordLayer = RecordLayer.new()
    internal var suite: SupportedCipherSuite? = null
    internal var kxState: KxState = KxState.none()
    internal var alpnProtocol: ProtocolName? = null
    internal var alignedHandshake: Boolean = true
    internal var maySendApplicationData: Boolean = false
    internal var mayReceiveApplicationData: Boolean = false
    internal var earlyTraffic: Boolean = false
    private var sentFatalAlert = false

    /** If we signaled end of stream. */
    internal var hasSentCloseNotify = false

    /** If the peer has signaled end of stream. */
    internal var hasReceivedCloseNotify = false
    internal var hasSeenEof = false
    internal var peerCertificates: CertificateChain? = null
    private val messageFragmenter = MessageFragmenter.default()
    internal val receivedPlaintext = ChunkVecBuffer.new(defaultReceivedPlaintextLimit)
    internal val sendableTls = ChunkVecBuffer.new(DEFAULT_BUFFER_LIMIT)
    private var queuedKeyUpdateMessage: List<UByte>? = null

    /** Protocol whose key schedule should be used; unused for TLS below1.3. */
    internal var protocol = Protocol.Tcp
    private var ownedQuic: Quic? = Quic.default()
    internal val quic: Quic get() {
        ensureOpen()
        return checkNotNull(ownedQuic) { "QUIC state has been transferred" }
    }
    internal fun takeQuic(): Quic {
        ensureOpen()
        val result = quic
        ownedQuic = null
        return result
    }
    internal var enableSecretExtraction = false
    private val temperCounters = TemperCounters.default()
    internal var refreshTrafficKeysPending = false
    internal var fips = false
    internal var tls13TicketsReceived = 0u
    private var disposed = false
    private fun ensureOpen() {
        check(!disposed) { "common connection state has been closed" }
    }
    public override fun close() {
        if (!disposed) {
            disposed = true
            try {
                recordLayer.close()
            } finally {
                val remainingQuic = ownedQuic
                ownedQuic = null
                remainingQuic?.close()
            }
        }
    }

    /**
     * Returns true if the caller should call [Connection.writeTls] as soon as possible.
     */
    public fun wantsWrite(): Boolean {
        ensureOpen()
        return !sendableTls.isEmpty()
    }

    /**
     * Returns true if the connection is currently performing the TLS handshake.
     *
     * During this time plaintext written to the connection is buffered in memory. After
     * [Connection.processNewPackets] has been called, this might start to return `false`
     * while the final handshake packets still need to be extracted from the connection's buffers.
     */
    public fun isHandshaking(): Boolean {
        ensureOpen()
        return !(maySendApplicationData && mayReceiveApplicationData)
    }

    /**
     * Retrieves the certificate chain or the raw public key used by the peer to authenticate.
     *
     * The order of the certificate chain is as it appears in the TLS
     * protocol: the first certificate relates to the peer, the
     * second certifies the first, the third certifies the second, and
     * so on.
     *
     * When using raw public keys, the first and only element is the raw public key.
     *
     * This is made available for both full and resumed handshakes.
     *
     * For clients, this is the certificate chain or the raw public key of the server.
     *
     * For servers, this is the certificate chain or the raw public key of the client,
     * if client authentication was completed.
     *
     * The return value is null until this value is available.
     *
     * Note: the return type of the 'certificate', when using raw public keys is `CertificateDer`
     * even though this should technically be a `SubjectPublicKeyInfoDer`.
     * This choice simplifies the API and ensures backwards compatibility.
     */
    public fun peerCertificates(): List<CertificateDer>? {
        ensureOpen()
        return peerCertificates?.deref()
    }

    /**
     * Retrieves the protocol agreed with the peer via ALPN.
     *
     * A return value of null after handshake completion
     * means no protocol was agreed (because no protocols
     * were offered or accepted by the peer).
     */
    public fun alpnProtocol(): List<UByte>? {
        ensureOpen()
        return getAlpnProtocol()
    }

    /**
     * Retrieves the ciphersuite agreed with the peer.
     *
     * This returns None until the ciphersuite is agreed.
     */
    public fun negotiatedCipherSuite(): SupportedCipherSuite? {
        ensureOpen()
        return suite?.clone()
    }

    /**
     * Retrieves the key exchange group agreed with the peer.
     *
     * This function may return null depending on the state of the connection,
     * the type of handshake, and the protocol version.
     *
     * If [CommonState.isHandshaking] is true this function will return null.
     * Similarly, if the [CommonState.handshakeKind] is [HandshakeKind.Resumed]
     * and the [CommonState.protocolVersion] is TLS 1.2, then no key exchange will have
     * occurred and this function will return null.
     */
    public fun negotiatedKeyExchangeGroup(): SupportedKxGroup? {
        ensureOpen()
        return kxState.completedGroup()
    }

    /**
     * Retrieves the protocol version agreed with the peer.
     *
     * This returns null until the version is agreed.
     */
    public fun protocolVersion(): ProtocolVersion? {
        ensureOpen()
        return negotiatedVersion
    }

    /**
     * Which kind of handshake was performed.
     *
     * This tells you whether the handshake was a resumption or not.
     *
     * This will return null before it is known which sort of
     * handshake occurred.
     */
    public fun handshakeKind(): HandshakeKind? {
        ensureOpen()
        return handshakeKind
    }

    internal fun isTls13(): Boolean {
        ensureOpen()
        return negotiatedVersion == ProtocolVersion.Tlsv13
    }

    internal fun <Data> processMainProtocol(msg: Message, state: State<Data>, data: Data, sendablePlaintext: ChunkVecBuffer?): Result<State<Data>> {
        ensureOpen()
        if (mayReceiveApplicationData && !isTls13()) {
            val reject = if (side == Side.Client) HandshakeType.HelloRequest else HandshakeType.ClientHello
            if (msg.isHandshakeType(reject)) {
                temperCounters.receivedRenegotiationRequest().getOrElse {
                    state.close()
                    return Result.failure(it)
                }
                sendWarningAlert(AlertDescription.NoRenegotiation)
                return Result.success(state)
            }
        }
        val result = state.handle(Context(this, data, sendablePlaintext), msg)
        return result.fold({ Result.success(it.intoOwned()) }, { error ->
            if (error is Error.InappropriateMessage || error is Error.InappropriateHandshakeMessage) {
                Result.failure(sendFatalAlert(AlertDescription.UnexpectedMessage, error))
            } else {
                Result.failure(error)
            }
        })
    }

    internal fun writePlaintext(payload: OutboundChunks, outgoingTls: MutableByteSlice): Result<Int> {
        ensureOpen()
        if (payload.isEmpty()) return Result.success(0)
        val fragments = messageFragmenter.fragmentPayload(ContentType.ApplicationData, ProtocolVersion.Tlsv12, payload.clone())
        for (index in 0 until fragments.len()) {
            when (recordLayer.preEncryptAction(index.toULong())) {
                PreEncryptAction.Nothing -> Unit
                PreEncryptAction.RefreshOrClose ->
                    if (negotiatedVersion == ProtocolVersion.Tlsv13) {
                        refreshTrafficKeysPending = true
                    } else {
                        error(Arguments("traffic keys exhausted, closing connection to prevent security failure", emptyList()))
                        sendCloseNotify()
                        return Result.failure(EncryptError.EncryptExhausted)
                    }
                PreEncryptAction.Refuse -> return Result.failure(EncryptError.EncryptExhausted)
            }
        }
        perhapsWriteKeyUpdate()
        checkRequiredSize(outgoingTls, fragments).getOrElse { return Result.failure(it) }
        return Result.success(writeFragments(outgoingTls, messageFragmenter.fragmentPayload(ContentType.ApplicationData, ProtocolVersion.Tlsv12, payload)))
    }

    // Changing the keys must not span any fragmented handshake
    // messages.  Otherwise the defragmented messages will have
    // been protected with two different record layer protections,
    // which is illegal.  Not mentioned in RFC.
    internal fun checkAlignedHandshake(): Result<Unit> {
        ensureOpen()
        return if (!alignedHandshake) Result.failure(sendFatalAlert(AlertDescription.UnexpectedMessage, Error.PeerMisbehaved(PeerMisbehaved.KeyEpochWithPendingFragment))) else Result.success(Unit)
    }

    /**
     * Fragment `m`, encrypt the fragments, and then queue
     * the encrypted fragments for sending.
     */
    internal fun sendMsgEncrypt(m: PlainMessage) {
        ensureOpen()
        val fragments = messageFragmenter.fragmentMessage(m)
        for (fragment in fragments) sendSingleFragment(fragment)
    }

    /**
     * Like sendMsgEncrypt, but operate on an appdata directly.
     */
    private fun sendAppdataEncrypt(payload: OutboundChunks, limit: Limit): Int {
        ensureOpen()
        // The encrypted-data buffer limit is applied to plaintext here, differing by predictable cipher/record overhead.
        val len = if (limit == Limit.Yes) sendableTls.applyLimit(payload.len()) else payload.len()
        val fragments = messageFragmenter.fragmentPayload(ContentType.ApplicationData, ProtocolVersion.Tlsv12, payload.splitAt(len).before)
        for (fragment in fragments) sendSingleFragment(fragment)
        return len
    }

    private fun sendSingleFragment(m: OutboundPlainMessage) {
        if (m.typ == ContentType.Alert) {
            queueTlsMessage(recordLayer.encryptOutgoing(m))
            return
        }
        when (recordLayer.nextPreEncryptAction()) {
            PreEncryptAction.Nothing -> Unit
            PreEncryptAction.RefreshOrClose -> {
                if (negotiatedVersion == ProtocolVersion.Tlsv13) {
                    refreshTrafficKeysPending = true
                } else {
                    error(Arguments("traffic keys exhausted, closing connection to prevent security failure", emptyList()))
                    sendCloseNotify()
                    return
                }
            }
            PreEncryptAction.Refuse -> return
        }
        queueTlsMessage(recordLayer.encryptOutgoing(m))
    }

    private fun sendPlainNonBuffering(payload: OutboundChunks, limit: Limit): Int {
        check(maySendApplicationData && recordLayer.isEncrypting())
        if (payload.isEmpty()) return 0
        return sendAppdataEncrypt(payload, limit)
    }

    /**
     * Mark the connection as ready to send application data.
     *
     * Also flush `sendablePlaintext` if it is `Some`.
     */
    internal fun startOutgoingTraffic(sendablePlaintext: ChunkVecBuffer?) {
        ensureOpen()
        maySendApplicationData = true
        if (sendablePlaintext != null) flushPlaintext(sendablePlaintext)
    }

    /**
     * Mark the connection as ready to send and receive application data.
     *
     * Also flush `sendablePlaintext` if it is `Some`.
     */
    internal fun startTraffic(sendablePlaintext: ChunkVecBuffer?) {
        ensureOpen()
        mayReceiveApplicationData = true
        startOutgoingTraffic(sendablePlaintext)
    }

    /**
     * Send any buffered plaintext.  Plaintext is buffered if
     * written during handshake.
     */
    private fun flushPlaintext(sendablePlaintext: ChunkVecBuffer) {
        if (!maySendApplicationData) return
        while (true) {
            val bytes = sendablePlaintext.pop() ?: break
            sendPlainNonBuffering(OutboundChunks.from(bytes.map { it.toUByte() }), Limit.No)
        }
    }

    // Put m into sendableTls for writing.
    private fun queueTlsMessage(m: OutboundOpaqueMessage) {
        perhapsWriteKeyUpdate()
        sendableTls.append(m.encode().map { it.toByte() }.toByteArray())
    }

    internal fun perhapsWriteKeyUpdate() {
        ensureOpen()
        val message = queuedKeyUpdateMessage
        queuedKeyUpdateMessage = null
        if (message != null) sendableTls.append(message.map { it.toByte() }.toByteArray())
    }

    /**
     * Send a raw TLS message, fragmenting it if needed.
     */
    internal fun sendMsg(m: Message, mustEncrypt: Boolean) {
        ensureOpen()
        if (protocol == Protocol.Quic) {
            val payload = m.takePayload()
            if (payload is MessagePayload.Alert) {
                quic.alert = payload.value.description
            } else {
                check(payload is MessagePayload.Handshake || payload is MessagePayload.HandshakeFlight) { "QUIC uses TLS for the cryptographic handshake only" }
                val bytes = mutableListOf<UByte>()
                payload.encode(bytes)
                quic.hsQueue.addLast(QueuedHandshake(mustEncrypt, bytes))
            }
            return
        }
        val plain = PlainMessage.from(m)
        if (!mustEncrypt) {
            for (fragment in messageFragmenter.fragmentMessage(plain)) queueTlsMessage(fragment.toUnencryptedOpaque())
        } else {
            sendMsgEncrypt(plain)
        }
    }

    internal fun takeReceivedPlaintext(bytes: Payload) {
        ensureOpen()
        temperCounters.receivedAppData()
        receivedPlaintext.append(bytes.bytes().map { it.toByte() }.toByteArray())
    }

    internal fun startEncryptionTls12(secrets: ConnectionSecrets, side: Side) {
        ensureOpen()
        secrets.makeCipherPair(side).use { pair ->
            recordLayer.prepareMessageEncrypter(pair.takeEncrypter(), secrets.suite().common.confidentialityLimit)
            recordLayer.prepareMessageDecrypter(pair.takeDecrypter())
        }
    }

    internal fun missingExtension(why: PeerMisbehaved): Error = sendFatalAlert(AlertDescription.MissingExtension, Error.PeerMisbehaved(why))

    private fun sendWarningAlert(desc: AlertDescription) {
        warn(Arguments("Sending warning alert $desc", emptyList()))
        sendWarningAlertNoLog(desc)
    }

    internal fun processAlert(alert: AlertMessagePayload): Result<Unit> {
        ensureOpen()
        if (alert.level is AlertLevel.Unknown) return Result.failure(sendFatalAlert(AlertDescription.IllegalParameter, Error.AlertReceived(alert.description)))
        if (mayReceiveApplicationData && alert.description == AlertDescription.CloseNotify) {
            hasReceivedCloseNotify = true
            return Result.success(Unit)
        }
        val err = Error.AlertReceived(alert.description)
        if (alert.level == AlertLevel.Warning) {
            temperCounters.receivedWarningAlert().getOrElse { return Result.failure(it) }
            if (isTls13() && alert.description != AlertDescription.UserCanceled) return Result.failure(sendFatalAlert(AlertDescription.DecodeError, err))
            if (alert.description != AlertDescription.UserCanceled) warn(Arguments("TLS alert warning received: $alert", emptyList()))
            return Result.success(Unit)
        }
        return Result.failure(err)
    }

    internal fun sendCertVerifyErrorAlert(err: Error): Error =
        sendFatalAlert(
            when (err) {
                is Error.InvalidCertificate -> err.error.toAlertDescription()
                is Error.PeerMisbehaved -> AlertDescription.IllegalParameter
                else -> AlertDescription.HandshakeFailure
            },
            err,
        )

    internal fun sendFatalAlert(desc: AlertDescription, err: Throwable): Error {
        ensureOpen()
        check(!sentFatalAlert)
        sendMsg(Message.buildAlert(AlertLevel.Fatal, desc), recordLayer.isEncrypting())
        sentFatalAlert = true
        return tlsError(err)
    }

    /**
     * Queues a `closeNotify` warning alert to be sent in the next
     * [Connection.writeTls] call.  This informs the peer that the
     * connection is being closed.
     *
     * Does nothing if any `closeNotify` or fatal alert was already sent.
     */
    public fun sendCloseNotify() {
        ensureOpen()
        if (sentFatalAlert) return
        debug(Arguments("Sending warning alert ${AlertDescription.CloseNotify}", emptyList()))
        sentFatalAlert = true
        hasSentCloseNotify = true
        sendWarningAlertNoLog(AlertDescription.CloseNotify)
    }

    internal fun eagerSendCloseNotify(outgoingTls: MutableByteSlice): Result<Int> {
        sendCloseNotify()
        checkRequiredSize(outgoingTls, emptyList<OutboundPlainMessage>().iterator()).getOrElse { return Result.failure(it) }
        return Result.success(writeFragments(outgoingTls, emptyList<OutboundPlainMessage>().iterator()))
    }

    private fun sendWarningAlertNoLog(desc: AlertDescription) {
        sendMsg(Message.buildAlert(AlertLevel.Warning, desc), recordLayer.isEncrypting())
    }

    private fun checkRequiredSize(outgoingTls: MutableByteSlice, fragments: Iterator<OutboundPlainMessage>): Result<Unit> {
        var required = sendableTls.len().toLong()
        for (message in fragments) required += message.encodedLen(recordLayer)
        require(required <= Int.MAX_VALUE)
        return if (required > outgoingTls.size) Result.failure(EncryptError.InsufficientSize(InsufficientSizeError(required.toInt()))) else Result.success(Unit)
    }

    private fun writeFragments(outgoingTls: MutableByteSlice, fragments: Iterator<OutboundPlainMessage>): Int {
        var written = 0
        // Pre-existing TLS messages must precede the newly encrypted fragments.
        while (true) {
            val message = sendableTls.pop() ?: break
            for (index in message.indices) outgoingTls[written + index] = message[index].toUByte()
            written += message.size
        }
        for (message in fragments) {
            val encoded = recordLayer.encryptOutgoing(message).encode()
            for (index in encoded.indices) outgoingTls[written + index] = encoded[index]
            written += encoded.size
        }
        return written
    }

    internal fun setMaxFragmentSize(new: Int?): Result<Unit> {
        ensureOpen()
        return messageFragmenter.setMaxFragmentSize(new)
    }

    internal fun getAlpnProtocol(): List<UByte>? {
        ensureOpen()
        return alpnProtocol?.asRef()
    }

    /**
     * Returns true if the caller should call [Connection.readTls] as soon
     * as possible.
     *
     * If there is pending plaintext data to read with [Connection.reader],
     * this returns false.  If your application respects this mechanism,
     * only one full TLS message will be buffered by rustls.
     */
    public fun wantsRead(): Boolean {
        ensureOpen()
        return receivedPlaintext.isEmpty() && !hasReceivedCloseNotify && (maySendApplicationData || sendableTls.isEmpty())
    }

    internal fun currentIoState(): IoState {
        ensureOpen()
        return IoState(sendableTls.len(), receivedPlaintext.len(), hasReceivedCloseNotify)
    }

    internal fun isQuic(): Boolean {
        ensureOpen()
        return protocol == Protocol.Quic
    }

    internal fun shouldUpdateKey(keyUpdateRequest: KeyUpdateRequest): Result<Boolean> {
        ensureOpen()
        temperCounters.receivedKeyUpdateRequest().getOrElse { return Result.failure(it) }
        return when (keyUpdateRequest) {
            KeyUpdateRequest.UpdateNotRequested -> Result.success(false)
            KeyUpdateRequest.UpdateRequested -> Result.success(queuedKeyUpdateMessage == null)
            else -> Result.failure(sendFatalAlert(AlertDescription.IllegalParameter, InvalidMessage.InvalidKeyUpdate))
        }
    }

    internal fun enqueueKeyUpdateNotification() {
        ensureOpen()
        val message = PlainMessage.from(Message.buildKeyUpdateNotify())
        queuedKeyUpdateMessage = recordLayer.encryptOutgoing(message.borrowOutbound()).encode()
    }

    internal fun receivedTls13ChangeCipherSpec(): Result<Unit> {
        ensureOpen()
        return temperCounters.receivedTls13ChangeCipherSpec()
    }

    /**
     * Send plaintext application data, fragmenting and
     * encrypting it as it goes out.
     *
     * If internal buffers are too small, this function will not accept
     * all the data.
     */
    internal fun bufferPlaintext(payload: OutboundChunks, sendablePlaintext: ChunkVecBuffer): Int {
        ensureOpen()
        perhapsWriteKeyUpdate()
        return sendPlain(payload, Limit.Yes, sendablePlaintext)
    }

    internal fun sendEarlyPlaintext(data: List<UByte>): Int {
        ensureOpen()
        check(earlyTraffic && recordLayer.isEncrypting())
        if (data.isEmpty()) return 0
        return sendAppdataEncrypt(OutboundChunks.from(data), Limit.Yes)
    }

    /**
     * Encrypt and send some plaintext `data`.  `limit` controls
     * whether the per-connection buffer limits apply.
     *
     * Returns the number of bytes written from `data`: this might
     * be less than `data.len()` if buffer limits were exceeded.
     */
    private fun sendPlain(payload: OutboundChunks, limit: Limit, sendablePlaintext: ChunkVecBuffer): Int {
        if (!maySendApplicationData) return if (limit == Limit.Yes) sendablePlaintext.appendLimitedCopy(payload) else sendablePlaintext.append(payload.toVec().map { it.toByte() }.toByteArray())
        return sendPlainNonBuffering(payload, limit)
    }

    public companion object {
        internal fun new(side: Side): CommonState = CommonState(side)
    }
}

/**
 * Describes which sort of handshake happened.
 */
public enum class HandshakeKind {
    /**
     * A full handshake.
     *
     * This is the typical TLS connection initiation process when resumption is
     * not yet unavailable, and the initial `ClientHello` was accepted by the server.
     */
    Full,

    /**
     * A full TLS1.3 handshake, with an extra round-trip for a `HelloRetryRequest`.
     *
     * The server can respond with a `HelloRetryRequest` if the initial `ClientHello`
     * is unacceptable for several reasons, the most likely if no supported key
     * shares were offered by the client.
     */
    FullWithHelloRetryRequest,

    /**
     * A resumed handshake.
     *
     * Resumed handshakes involve fewer round trips and less cryptography than
     * full ones, but can only happen when the peers have previously done a full
     * handshake together, and then remember data about it.
     */
    Resumed,
}

/**
 * Side of the connection.
 */
public enum class Side {
    /**
     * A client initiates the connection.
     */
    Client,

    /**
     * A server waits for a client to connect.
     */
    Server,

    ;

    internal fun peer(): Side =
        when (this) {
            Side.Client -> Side.Server
            Side.Server -> Side.Client
        }
}

internal enum class Protocol {
    Tcp,
    Quic,
}

public class IoState internal constructor(
    private val tlsBytesToWrite: Int,
    private val plaintextBytesToRead: Int,
    private val peerHasClosed: Boolean,
) {
    init {
        require(tlsBytesToWrite >= 0 && plaintextBytesToRead >= 0)
    }
    override fun equals(other: Any?): Boolean = other is IoState && tlsBytesToWrite == other.tlsBytesToWrite && plaintextBytesToRead == other.plaintextBytesToRead && peerHasClosed == other.peerHasClosed
    override fun hashCode(): Int = 31 * (31 * tlsBytesToWrite + plaintextBytesToRead) + peerHasClosed.hashCode()
    override fun toString(): String = "IoState { tls_bytes_to_write: $tlsBytesToWrite, plaintext_bytes_to_read: $plaintextBytesToRead, peer_has_closed: $peerHasClosed }"

    /** How many TLS bytes could be written without further protocol work. */
    public fun tlsBytesToWrite(): Int = tlsBytesToWrite

    /** How many plaintext bytes could be read without further IO. */
    public fun plaintextBytesToRead(): Int = plaintextBytesToRead

    /** Whether the peer has signaled a clean half-close. */
    public fun peerHasClosed(): Boolean = peerHasClosed
}

internal interface State<Data> : AutoCloseable {
    /** Handle a message, consuming this state and returning its successor. */
    fun handle(cx: Context<Data>, message: Message): Result<State<Data>>
    override fun close()
    fun exportKeyingMaterial(output: ByteArray, label: List<UByte>, context: List<UByte>?): Result<Unit> = Result.failure(Error.HandshakeNotComplete)
    fun extractSecrets(): Result<PartiallyExtractedSecrets> = Result.failure(Error.HandshakeNotComplete)
    fun sendKeyUpdateRequest(common: CommonState): Result<Unit> = Result.failure(Error.HandshakeNotComplete)
    fun handleDecryptError() {}
    fun intoExternalState(): Result<KernelState> {
        close()
        return Result.failure(Error.HandshakeNotComplete)
    }
    fun intoOwned(): State<Data>
}

internal class Context<Data>(
    internal val common: CommonState,
    internal val data: Data,
    internal var sendablePlaintext: ChunkVecBuffer?,
)

private enum class Limit { Yes, No }

private class TemperCounters private constructor() {
    private var allowedWarningAlerts = 4
    private var allowedRenegotiationRequests = 1
    private var allowedKeyUpdateRequests = initialKeyUpdateRequests
    private var allowedMiddleboxCcs = 2
    fun receivedWarningAlert(): Result<Unit> {
        if (allowedWarningAlerts == 0) return Result.failure(Error.PeerMisbehaved(PeerMisbehaved.TooManyWarningAlertsReceived))
        allowedWarningAlerts--
        return Result.success(Unit)
    }
    fun receivedRenegotiationRequest(): Result<Unit> {
        if (allowedRenegotiationRequests == 0) return Result.failure(Error.PeerMisbehaved(PeerMisbehaved.TooManyRenegotiationRequests))
        allowedRenegotiationRequests--
        return Result.success(Unit)
    }
    fun receivedKeyUpdateRequest(): Result<Unit> {
        if (allowedKeyUpdateRequests == 0) return Result.failure(Error.PeerMisbehaved(PeerMisbehaved.TooManyKeyUpdateRequests))
        allowedKeyUpdateRequests--
        return Result.success(Unit)
    }
    fun receivedTls13ChangeCipherSpec(): Result<Unit> {
        if (allowedMiddleboxCcs == 0) return Result.failure(Error.PeerMisbehaved(PeerMisbehaved.IllegalMiddleboxChangeCipherSpec))
        allowedMiddleboxCcs--
        return Result.success(Unit)
    }
    fun receivedAppData() {
        allowedKeyUpdateRequests = initialKeyUpdateRequests
    }
    companion object {
        private const val initialKeyUpdateRequests = 32
        fun default(): TemperCounters = TemperCounters()
    }
}

internal class KxState private constructor(
    private var group: SupportedKxGroup?,
    private var completed: Boolean,
) {
    internal fun complete() {
        check(group != null && !completed)
        completed = true
    }
    internal fun completedGroup(): SupportedKxGroup? = if (completed) group else null
    internal companion object {
        internal fun none(): KxState = KxState(null, false)
        internal fun start(group: SupportedKxGroup): KxState = KxState(group, false)
        internal fun completed(group: SupportedKxGroup): KxState = KxState(group, true)
    }
}

internal abstract class HandshakeFlight protected constructor(
    private val hash: HandshakeHash,
    private val tls13: Boolean,
) {
    private val body = mutableListOf<UByte>()
    private var finished = false
    internal val transcript: HandshakeHash
        get() {
            check(!finished)
            return hash
        }
    internal fun add(hs: HandshakeMessagePayload) {
        check(!finished)
        val start = body.size
        hs.encode(body)
        transcript.add(body.subList(start, body.size))
    }
    internal fun finish(common: CommonState) {
        check(!finished)
        finished = true
        common.sendMsg(Message(if (tls13) ProtocolVersion.Tlsv13 else ProtocolVersion.Tlsv12, MessagePayload.HandshakeFlight(Payload.new(body))), tls13)
    }
}
internal class HandshakeFlightTls12 private constructor(
    transcript: HandshakeHash,
) : HandshakeFlight(transcript, false) {
    internal companion object {
        internal fun new(transcript: HandshakeHash): HandshakeFlightTls12 = HandshakeFlightTls12(transcript)
    }
}
internal class HandshakeFlightTls13 private constructor(
    transcript: HandshakeHash,
) : HandshakeFlight(transcript, true) {
    internal companion object {
        internal fun new(transcript: HandshakeHash): HandshakeFlightTls13 = HandshakeFlightTls13(transcript)
    }
}

private fun tlsError(error: Throwable): Error =
    when (error) {
        is Error -> error
        is InvalidMessage -> Error.InvalidMessage(error)
        else -> throw IllegalArgumentException("unsupported TLS error conversion", error)
    }
private const val defaultReceivedPlaintextLimit = 16 * 1024
internal const val DEFAULT_BUFFER_LIMIT = 64 * 1024
