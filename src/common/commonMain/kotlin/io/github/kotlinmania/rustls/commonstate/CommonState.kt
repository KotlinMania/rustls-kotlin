// port-lint: source common_state.rs
package io.github.kotlinmania.rustls.commonstate

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.slice.splitAt
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustlang.core.str.splitAt
import io.github.kotlinmania.rustls.conn.kernel.KernelState
import io.github.kotlinmania.rustls.conn.unbuffered.EncryptError
import io.github.kotlinmania.rustls.conn.unbuffered.InsufficientSizeError
import io.github.kotlinmania.rustls.crypto.SupportedKxGroup
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.ContentType
import io.github.kotlinmania.rustls.enums.HandshakeType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.error.Error
import io.github.kotlinmania.rustls.error.InvalidMessage
import io.github.kotlinmania.rustls.error.PeerMisbehaved
import io.github.kotlinmania.rustls.hashhs.HandshakeHash
import io.github.kotlinmania.rustls.msgs.alert.AlertMessagePayload
import io.github.kotlinmania.rustls.msgs.base.Payload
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
import io.github.kotlinmania.rustls.recordlayer.PreEncryptAction
import io.github.kotlinmania.rustls.recordlayer.RecordLayer
import io.github.kotlinmania.rustls.suites.PartiallyExtractedSecrets
import io.github.kotlinmania.rustls.suites.SupportedCipherSuite
import io.github.kotlinmania.rustls.tls12.ConnectionSecrets
import io.github.kotlinmania.rustls.vecbuf.ChunkVecBuffer
import io.github.kotlinmania.rustls.versions.TLS13
import io.github.kotlinmania.rustls.warn

/**
 * Connection state common to both client and server connections.
 */
public open class CommonState(
    public var negotiatedVersion: ProtocolVersion?,
    public var handshakeKind: HandshakeKind?,
    public var side: Side,
    public var recordLayer: RecordLayer,
    public var suite: SupportedCipherSuite?,
    public var kxState: KxState,
    public var alpnProtocol: ProtocolName?,
    public var alignedHandshake: Boolean,
    public var maySendApplicationData: Boolean,
    public var mayReceiveApplicationData: Boolean,
    public var earlyTraffic: Boolean,
    public var sentFatalAlert: Boolean,
    /**
     * If we signaled end of stream.
     */
    public var hasSentCloseNotify: Boolean,
    /**
     * If the peer has signaled end of stream.
     */
    public var hasReceivedCloseNotify: Boolean,
    public var hasSeenEof: Boolean,
    public var peerCertificates: CertificateChain?,
    public var messageFragmenter: MessageFragmenter,
    public var receivedPlaintext: ChunkVecBuffer,
    public var sendableTls: ChunkVecBuffer,
    public var queuedKeyUpdateMessage: List<UByte>?,
    /**
     * Protocol whose key schedule should be used. Unused for TLS < 1.3.
     */
    public var protocol: Protocol,
    public var quic: io.github.kotlinmania.rustls.quic.Quic,
    public var enableSecretExtraction: Boolean,
    public var temperCounters: TemperCounters,
    public var refreshTrafficKeysPending: Boolean,
    public var fips: Boolean,
    public var tls13TicketsReceived: UInt,
) {
    /**
     * Returns true if the caller should call [Connection.writeTls] as soon as possible.
     */
    public open fun wantsWrite(): Boolean = !this.sendableTls.isEmpty()

    /**
     * Returns true if the connection is currently performing the TLS handshake.
     *
     * During this time plaintext written to the connection is buffered in memory. After
     * [Connection.processNewPackets] has been called, this might start to return `false`
     * while the final handshake packets still need to be extracted from the connection's buffers.
     */
    public open fun isHandshaking(): Boolean = !(this.maySendApplicationData && this.mayReceiveApplicationData)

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
     * The return value is None until this value is available.
     *
     * Note: the return type of the `certificate`, when using raw public keys is `CertificateDer<>`
     * even though this should technically be a `SubjectPublicKeyInfoDer<>`.
     * This choice simplifies the API and ensures backwards compatibility.
     */
    public open fun peerCertificates(): List<CertificateDer>? = this.peerCertificates

    /**
     * Retrieves the protocol agreed with the peer via ALPN.
     *
     * A return value of `None` after handshake completion
     * means no protocol was agreed (because no protocols
     * were offered or accepted by the peer).
     */
    public open fun alpnProtocol(): List<UByte>? = this.getAlpnProtocol()

    /**
     * Retrieves the ciphersuite agreed with the peer.
     *
     * This returns None until the ciphersuite is agreed.
     */
    public open fun negotiatedCipherSuite(): SupportedCipherSuite? = this.suite

    /**
     * Retrieves the key exchange group agreed with the peer.
     *
     * This function may return `None` depending on the state of the connection,
     * the type of handshake, and the protocol version.
     *
     * If [CommonState.isHandshaking] is true this function will return `None`.
     * Similarly, if the [CommonState.handshakeKind] is [HandshakeKind.Resumed]
     * and the [CommonState.protocolVersion] is TLS 1.2, then no key exchange will have
     * occurred and this function will return `None`.
     */
    public open fun negotiatedKeyExchangeGroup(): SupportedKxGroup? =
        when (val matchVal = this.kxState) {
            is KxState.Complete -> {
                val (group) = matchVal
                group
            }
            else -> null
        }

    /**
     * Retrieves the protocol version agreed with the peer.
     *
     * This returns `None` until the version is agreed.
     */
    public open fun protocolVersion(): ProtocolVersion? = this.negotiatedVersion

    /**
     * Which kind of handshake was performed.
     *
     * This tells you whether the handshake was a resumption or not.
     *
     * This will return `None` before it is known which sort of
     * handshake occurred.
     */
    public open fun handshakeKind(): HandshakeKind? = this.handshakeKind

    public open fun isTls13(): Boolean =
        when (val matchVal = this.negotiatedVersion) {
            ProtocolVersion.Tlsv13 -> true
            else -> false
        }

    public open fun <Data> processMainProtocol(msg: Message, state: State<Data>, data: Data, sendablePlaintext: ChunkVecBuffer?): Result<State<Data>, Error> {
        var state1 = state
        // For TLS1.2, outside of the handshake, send rejection alerts for
        // renegotiation requests.  These can occur any time.
        if (this.mayReceiveApplicationData && !this.isTls13()) {
            val rejectTy =
                when (this.side) {
                    Side.Client -> HandshakeType.HelloRequest
                    Side.Server -> HandshakeType.ClientHello
                }
            if (msg.isHandshakeType(rejectTy)) {
                when (val tryResult = this.temperCounters.receivedRenegotiationRequest()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<State<Data>, Error>(tryResult.errValue()) }
                this.sendWarningAlert(AlertDescription.NoRenegotiation)
                return Result.Ok<State<Data>, Error>(state1)
            }
        }
        val cx = Context(common = this, data = data, sendablePlaintext = sendablePlaintext)
        return run {
            val matchVal = state1.handle(cx, msg)
            when {
                matchVal is Result.Ok<*, *> -> {
                    val next = matchVal.okValue()
                    state1 = next.intoOwned()
                    Result.Ok<State<Data>, Error>(state1)
                }
                matchVal is Result.Err<*, *> && matchVal.errValue() is Error.InappropriateMessage -> {
                    val e = matchVal.errValue()
                    Result.Err<State<Data>, Error>(this.sendFatalAlert(AlertDescription.UnexpectedMessage, e))
                }
                matchVal is Result.Err<*, *> && matchVal.errValue() is Error.InappropriateHandshakeMessage -> {
                    val e1 = matchVal.errValue()
                    Result.Err<State<Data>, Error>(this.sendFatalAlert(AlertDescription.UnexpectedMessage, e1))
                }
                else -> {
                    val e2 = matchVal.errValue()
                    Result.Err<State<Data>, Error>(e2)
                }
            }
        }
    }

    public open fun writePlaintext(payload: OutboundChunks, outgoingTls: MutableList<UByte>): Result<Int, EncryptError> {
        if (payload.isEmpty()) {
            return Result.Ok<Int, EncryptError>(0)
        }
        val fragments = this.messageFragmenter.fragmentPayload(ContentType.ApplicationData, ProtocolVersion.Tlsv12, payload.clone())
        for (f in 0 until fragments.len()) {
            when (this.recordLayer.preEncryptAction(f.toULong())) {
                PreEncryptAction.Nothing -> {}
                PreEncryptAction.RefreshOrClose -> when (val matchVal = this.negotiatedVersion) {
                    ProtocolVersion.Tlsv13 -> {
                        // driven by caller, as we don't have the `State` here
                        this.refreshTrafficKeysPending = true
                    }
                    else -> {
                        this.sendCloseNotify()
                        return Result.Err<Int, EncryptError>(EncryptError.EncryptExhausted)
                    }
                }
                PreEncryptAction.Refuse -> {
                    return Result.Err<Int, EncryptError>(EncryptError.EncryptExhausted)
                }
            }
        }
        this.perhapsWriteKeyUpdate()
        when (val tryResult = this.checkRequiredSize(outgoingTls, fragments)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Int, EncryptError>(tryResult.errValue()) }
        val fragments1 = this.messageFragmenter.fragmentPayload(ContentType.ApplicationData, ProtocolVersion.Tlsv12, payload)
        return Result.Ok<Int, EncryptError>(this.writeFragments(outgoingTls, fragments1))
    }

    // Changing the keys must not span any fragmented handshake
    // messages.  Otherwise the defragmented messages will have
    // been protected with two different record layer protections,
    // which is illegal.  Not mentioned in RFC.
    public open fun checkAlignedHandshake(): Result<Unit, Error> =
        if (!this.alignedHandshake) {
            Result.Err<Unit, Error>(this.sendFatalAlert(AlertDescription.UnexpectedMessage, PeerMisbehaved.KeyEpochWithPendingFragment))
        } else {
            Result.Ok<Unit, Error>(Unit)
        }

    /**
     * Fragment `m`, encrypt the fragments, and then queue
     * the encrypted fragments for sending.
     */
    public open fun sendMsgEncrypt(m: PlainMessage) {
        val iter = this.messageFragmenter.fragmentMessage(m)
        for (m1 in iter) {
            this.sendSingleFragment(m1)
        }
    }

    /**
     * Like sendMsgEncrypt, but operate on an appdata directly.
     */
    public open fun sendAppdataEncrypt(payload: OutboundChunks, limit: Limit): Int {
        // Here, the limit on sendableTls applies to encrypted data,
        // but we're respecting it for plaintext data -- so we'll
        // be out by whatever the cipher+record overhead is.  That's a
        // constant and predictable amount, so it's not a terrible issue.
        val len =
            when (limit) {
                Limit.Yes -> this.sendableTls.applyLimit(payload.len())
                Limit.No -> payload.len()
            }
        val iter = this.messageFragmenter.fragmentPayload(ContentType.ApplicationData, ProtocolVersion.Tlsv12, payload.splitAt(len).first)
        for (m in iter) {
            this.sendSingleFragment(m)
        }
        return len
    }

    public open fun sendSingleFragment(m: OutboundPlainMessage) {
        if (m.typ == ContentType.Alert) {
            // Alerts are always sendable -- never quashed by a PreEncryptAction.
            val em = this.recordLayer.encryptOutgoing(m)
            this.queueTlsMessage(em)
            return
        }
        when (this.recordLayer.nextPreEncryptAction()) {
            PreEncryptAction.Nothing -> {}
            // Close connection once we start to run out of
            // sequence space.
            PreEncryptAction.RefreshOrClose -> {
                when (val matchVal = this.negotiatedVersion) {
                    ProtocolVersion.Tlsv13 -> {
                        // driven by caller, as we don't have the `State` here
                        this.refreshTrafficKeysPending = true
                    }
                    else -> {
                        this.sendCloseNotify()
                        return
                    }
                }
            }
            // Refuse to wrap counter at all costs.  This
            // is basically untestable unfortunately.
            PreEncryptAction.Refuse -> {
                return
            }
        }
        val em1 = this.recordLayer.encryptOutgoing(m)
        this.queueTlsMessage(em1)
    }

    public open fun sendPlainNonBuffering(payload: OutboundChunks, limit: Limit): Int {
        check(this.maySendApplicationData)
        check(this.recordLayer.isEncrypting())
        if (payload.isEmpty()) {
            // Don't send empty fragments.
            return 0
        }
        return this.sendAppdataEncrypt(payload, limit)
    }

    /**
     * Mark the connection as ready to send application data.
     *
     * Also flush `sendablePlaintext` if it is `Some`.
     */
    public open fun startOutgoingTraffic(sendablePlaintext: ChunkVecBuffer?) {
        this.maySendApplicationData = true
        if (sendablePlaintext != null) {
            val sendablePlaintext1 = sendablePlaintext
            this.flushPlaintext(sendablePlaintext1)
        }
    }

    /**
     * Mark the connection as ready to send and receive application data.
     *
     * Also flush `sendablePlaintext` if it is `Some`.
     */
    public open fun startTraffic(sendablePlaintext: ChunkVecBuffer?) {
        this.mayReceiveApplicationData = true
        this.startOutgoingTraffic(sendablePlaintext)
    }

    /**
     * Send any buffered plaintext.  Plaintext is buffered if
     * written during handshake.
     */
    public open fun flushPlaintext(sendablePlaintext: ChunkVecBuffer) {
        if (!this.maySendApplicationData) {
            return
        }
        while (true) {
            val matchVal = sendablePlaintext.pop()
            if (matchVal == null) break
            val buf = matchVal
            this.sendPlainNonBuffering(buf.asSlice().into(), Limit.No)
        }
    }

    // Put m into sendableTls for writing.
    public open fun queueTlsMessage(m: OutboundOpaqueMessage) {
        this.perhapsWriteKeyUpdate()
        this.sendableTls.append(m.encode())
    }

    public open fun perhapsWriteKeyUpdate() {
        when (val matchVal = this.queuedKeyUpdateMessage.also { this.queuedKeyUpdateMessage = null }) {
            null -> {}
            else -> {
                val message = matchVal
                this.sendableTls.append(message)
            }
        }
    }

    /**
     * Send a raw TLS message, fragmenting it if needed.
     */
    public open fun sendMsg(m: Message, mustEncrypt: Boolean) {
        if (this.protocol == Protocol.Quic) {
            when (val matchVal1 = m.payload) {
                is MessagePayload.Alert -> {
                    val (alert) = matchVal1
                    this.quic.alert = alert.description
                }
                else -> {
                    check(when (val matchVal = m.payload) {
                        is MessagePayload.Handshake -> true
                        is MessagePayload.HandshakeFlight -> true
                        else -> false
                    }) { "QUIC uses TLS for the cryptographic handshake only" }
                    val bytes = mutableListOf()
                    m.payload.encode(bytes)
                    this.quic.hsQueue.addLast(Pair(mustEncrypt, bytes))
                }
            }
            return
        }
        if (!mustEncrypt) {
            val msg = m.into()
            val iter = this.messageFragmenter.fragmentMessage(msg)
            for (m1 in iter) {
                this.queueTlsMessage(m1.toUnencryptedOpaque())
            }
        } else {
            this.sendMsgEncrypt(m.into())
        }
    }

    public open fun takeReceivedPlaintext(bytes: Payload) {
        this.temperCounters.receivedAppData()
        this.receivedPlaintext.append(bytes.intoVec())
    }

    public open fun startEncryptionTls12(secrets: ConnectionSecrets, side: Side) {
        val (dec, enc) = secrets.makeCipherPair(side)
        this.recordLayer.prepareMessageEncrypter(enc, secrets.suite().common.confidentialityLimit)
        this.recordLayer.prepareMessageDecrypter(dec)
    }

    public open fun missingExtension(why: PeerMisbehaved): Error = this.sendFatalAlert(AlertDescription.MissingExtension, why)

    public open fun sendWarningAlert(desc: AlertDescription) {
        warn("Sending warning alert {desc:?}")
        this.sendWarningAlertNoLog(desc)
    }

    public open fun processAlert(alert: AlertMessagePayload): Result<Unit, Error> {
        // Reject unknown AlertLevels.
        when (val matchVal = alert.level) {
            is AlertLevel.Unknown -> {
                return Result.Err<Unit, Error>(this.sendFatalAlert(AlertDescription.IllegalParameter, Error.AlertReceived(alert.description)))
            }
            else -> {}
        }
        // If we get a CloseNotify, make a note to declare EOF to our
        // caller.  But do not treat unauthenticated alerts like this.
        if (this.mayReceiveApplicationData && alert.description == AlertDescription.CloseNotify) {
            this.hasReceivedCloseNotify = true
            return Result.Ok<Unit, Error>(Unit)
        }
        // Warnings are nonfatal for TLS1.2, but outlawed in TLS1.3
        // (except, for no good reason, userCancelled).
        val err = Error.AlertReceived(alert.description)
        if (alert.level == AlertLevel.Warning) {
            when (val tryResult = this.temperCounters.receivedWarningAlert()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
            if (this.isTls13() && alert.description != AlertDescription.UserCanceled) {
                return Result.Err<Unit, Error>(this.sendFatalAlert(AlertDescription.DecodeError, err))
            }
            // Some implementations send pointless `userCanceled` alerts, don't log them
            // in release mode (https://bugs.openjdk.org/browse/JDK-8323517).
            if (alert.description != AlertDescription.UserCanceled || false) {
                warn("TLS alert warning received: {alert:?}")
            }
            return Result.Ok<Unit, Error>(Unit)
        }
        return Result.Err<Unit, Error>(err)
    }

    public open fun sendCertVerifyErrorAlert(err: Error): Error =
        this.sendFatalAlert(when (err) {
            is Error.InvalidCertificate -> {
                val (e) = err
                e.clone().into()
            }
            is Error.PeerMisbehaved -> AlertDescription.IllegalParameter
            else -> AlertDescription.HandshakeFailure
        }, err)

    public open fun sendFatalAlert(desc: AlertDescription, err: Any): Error {
        check(!this.sentFatalAlert)
        val m = Message.buildAlert(AlertLevel.Fatal, desc)
        this.sendMsg(m, this.recordLayer.isEncrypting())
        this.sentFatalAlert = true
        return err.into()
    }

    /**
     * Queues a `closeNotify` warning alert to be sent in the next
     * [Connection.writeTls] call.  This informs the peer that the
     * connection is being closed.
     *
     * Does nothing if any `closeNotify` or fatal alert was already sent.
     */
    public open fun sendCloseNotify() {
        if (this.sentFatalAlert) {
            return
        }
        this.sentFatalAlert = true
        this.hasSentCloseNotify = true
        this.sendWarningAlertNoLog(AlertDescription.CloseNotify)
    }

    public open fun eagerSendCloseNotify(outgoingTls: MutableList<UByte>): Result<Int, EncryptError> {
        this.sendCloseNotify()
        when (val tryResult = this.checkRequiredSize(outgoingTls, listOf().intoIter())) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Int, EncryptError>(tryResult.errValue()) }
        return Result.Ok<Int, EncryptError>(this.writeFragments(outgoingTls, listOf().intoIter()))
    }

    public open fun sendWarningAlertNoLog(desc: AlertDescription) {
        val m = Message.buildAlert(AlertLevel.Warning, desc)
        this.sendMsg(m, this.recordLayer.isEncrypting())
    }

    public open fun checkRequiredSize(outgoingTls: MutableList<UByte>, fragments: Any): Result<Unit, EncryptError> {
        var requiredSize = this.sendableTls.len()
        for (m in fragments) {
            requiredSize += m.encodedLen(this.recordLayer)
        }
        if (requiredSize > outgoingTls.size) {
            return Result.Err<Unit, EncryptError>(EncryptError.InsufficientSize(InsufficientSizeError(requiredSize = requiredSize)))
        }
        return Result.Ok<Unit, EncryptError>(Unit)
    }

    public open fun writeFragments(outgoingTls: MutableList<UByte>, fragments: Any): Int {
        var written = 0
        // Any pre-existing encrypted messages in `sendableTls` must
        // be output before encrypting any of the `fragments`.
        while (true) {
            val matchVal = this.sendableTls.pop()
            if (matchVal == null) break
            val message = matchVal
            val len = message.len()
            run { val dstTmp0 = outgoingTls; val srcTmp0 = message; for (idxTmp0 in srcTmp0.indices) dstTmp0[(written) + idxTmp0] = srcTmp0[idxTmp0] }
            written += len
        }
        for (m in fragments) {
            val em = this.recordLayer.encryptOutgoing(m).encode()
            val len1 = em.len()
            run { val dstTmp1 = outgoingTls; val srcTmp1 = em; for (idxTmp1 in srcTmp1.indices) dstTmp1[(written) + idxTmp1] = srcTmp1[idxTmp1] }
            written += len1
        }
        return written
    }

    public open fun setMaxFragmentSize(new: Int?): Result<Unit, Error> = this.messageFragmenter.setMaxFragmentSize(new)

    public open fun getAlpnProtocol(): List<UByte>? = this.alpnProtocol?.let({ it.asRef() })

    /**
     * Returns true if the caller should call [Connection.readTls] as soon
     * as possible.
     *
     * If there is pending plaintext data to read with [Connection.reader],
     * this returns false.  If your application respects this mechanism,
     * only one full TLS message will be buffered by rustls.
     */
    public open fun wantsRead(): Boolean {
        // We want to read more data all the time, except when we have unprocessed plaintext.
        // This provides back-pressure to the TCP buffers. We also don't want to read more after
        // the peer has sent us a close notification.
        //
        // In the handshake case we don't have readable plaintext before the handshake has
        // completed, but also don't want to read if we still have sendable tls.
        return this.receivedPlaintext.isEmpty() && !this.hasReceivedCloseNotify && (this.maySendApplicationData || this.sendableTls.isEmpty())
    }

    public open fun currentIoState(): IoState = IoState(tlsBytesToWrite = this.sendableTls.len(), plaintextBytesToRead = this.receivedPlaintext.len(), peerHasClosed = this.hasReceivedCloseNotify)

    public open fun isQuic(): Boolean = this.protocol == Protocol.Quic

    public open fun shouldUpdateKey(keyUpdateRequest: KeyUpdateRequest): Result<Boolean, Error> {
        when (val tryResult = this.temperCounters.receivedKeyUpdateRequest()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, Error>(tryResult.errValue()) }
        return when (keyUpdateRequest) {
            KeyUpdateRequest.UpdateNotRequested -> Result.Ok<Boolean, Error>(false)
            KeyUpdateRequest.UpdateRequested -> Result.Ok<Boolean, Error>(this.queuedKeyUpdateMessage == null)
            else -> Result.Err<Boolean, Error>(this.sendFatalAlert(AlertDescription.IllegalParameter, InvalidMessage.InvalidKeyUpdate))
        }
    }

    public open fun enqueueKeyUpdateNotification() {
        val message = PlainMessage.from(Message.buildKeyUpdateNotify())
        this.queuedKeyUpdateMessage = this.recordLayer.encryptOutgoing(message.borrowOutbound()).encode()
    }

    public open fun receivedTls13ChangeCipherSpec(): Result<Unit, Error> = this.temperCounters.receivedTls13ChangeCipherSpec()

    /**
     * Send plaintext application data, fragmenting and
     * encrypting it as it goes out.
     *
     * If internal buffers are too small, this function will not accept
     * all the data.
     */
    public open fun bufferPlaintext(payload: OutboundChunks, sendablePlaintext: ChunkVecBuffer): Int {
        this.perhapsWriteKeyUpdate()
        return this.sendPlain(payload, Limit.Yes, sendablePlaintext)
    }

    public open fun sendEarlyPlaintext(data: List<UByte>): Int {
        check(this.earlyTraffic)
        check(this.recordLayer.isEncrypting())
        if (data.isEmpty()) {
            // Don't send empty fragments.
            return 0
        }
        return this.sendAppdataEncrypt(data.into(), Limit.Yes)
    }

    /**
     * Encrypt and send some plaintext `data`.  `limit` controls
     * whether the per-connection buffer limits apply.
     *
     * Returns the number of bytes written from `data`: this might
     * be less than `data.len()` if buffer limits were exceeded.
     */
    public open fun sendPlain(payload: OutboundChunks, limit: Limit, sendablePlaintext: ChunkVecBuffer): Int {
        if (!this.maySendApplicationData) {
            // If we haven't completed handshaking, buffer
            // plaintext to send once we do.
            val len =
                when (limit) {
                    Limit.Yes -> sendablePlaintext.appendLimitedCopy(payload)
                    Limit.No -> sendablePlaintext.append(payload.toVec())
                }
            return len
        }
        return this.sendPlainNonBuffering(payload, limit)
    }

    public companion object {
        public fun new(side: Side): CommonState = CommonState(negotiatedVersion = null, handshakeKind = null, side = side, recordLayer = RecordLayer.new(), suite = null, kxState = KxState.default(), alpnProtocol = null, alignedHandshake = true, maySendApplicationData = false, mayReceiveApplicationData = false, earlyTraffic = false, sentFatalAlert = false, hasSentCloseNotify = false, hasReceivedCloseNotify = false, hasSeenEof = false, peerCertificates = null, messageFragmenter = MessageFragmenter.default(), receivedPlaintext = ChunkVecBuffer.new(DEFAULT_RECEIVED_PLAINTEXT_LIMIT), sendableTls = ChunkVecBuffer.new(DEFAULT_BUFFER_LIMIT), queuedKeyUpdateMessage = null, protocol = Protocol.Tcp, quic = io.github.kotlinmania.rustls.quic.Quic.default(), enableSecretExtraction = false, temperCounters = TemperCounters.default(), refreshTrafficKeysPending = false, fips = false, tls13TicketsReceived = 0u)
    }
}

/**
 * Describes which sort of handshake happened.
 */
public sealed class HandshakeKind {
    /**
     * A full handshake.
     *
     * This is the typical TLS connection initiation process when resumption is
     * not yet unavailable, and the initial `ClientHello` was accepted by the server.
     */
    public data object Full : HandshakeKind()
    /**
     * A full TLS1.3 handshake, with an extra round-trip for a `HelloRetryRequest`.
     *
     * The server can respond with a `HelloRetryRequest` if the initial `ClientHello`
     * is unacceptable for several reasons, the most likely if no supported key
     * shares were offered by the client.
     */
    public data object FullWithHelloRetryRequest : HandshakeKind()
    /**
     * A resumed handshake.
     *
     * Resumed handshakes involve fewer round trips and less cryptography than
     * full ones, but can only happen when the peers have previously done a full
     * handshake together, and then remember data about it.
     */
    public data object Resumed : HandshakeKind()

    public fun rustEquals(other: HandshakeKind): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
        Full -> 0
        FullWithHelloRetryRequest -> 1
        Resumed -> 2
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
 * Values of this structure are returned from [Connection.processNewPackets]
 * and tell the caller the current I/O state of the TLS connection.
 */
public open class IoState(
    public var tlsBytesToWrite: Int,
    public var plaintextBytesToRead: Int,
    public var peerHasClosed: Boolean,
) {
    /**
     * How many bytes could be written by [Connection.writeTls] if called
     * right now.  A non-zero value implies [CommonState.wantsWrite].
     */
    public open fun tlsBytesToWrite(): Int = this.tlsBytesToWrite

    /**
     * How many plaintext bytes could be obtained via [std.io.Read]
     * without further I/O.
     */
    public open fun plaintextBytesToRead(): Int = this.plaintextBytesToRead

    /**
     * True if the peer has sent us a closeNotify alert.  This is
     * the TLS mechanism to securely half-close a TLS connection,
     * and signifies that the peer will not send any further data
     * on this connection.
     *
     * This is also signalled via returning `Ok(0)` from
     * [std.io.Read], after all the received bytes have been
     * retrieved.
     */
    public open fun peerHasClosed(): Boolean = this.peerHasClosed

    public companion object
}

public interface State<Data> {
    public fun handle(cx: Context<Data>, message: Message): Result<State<Data>, Error>

    public fun exportKeyingMaterial(output: MutableList<UByte>, label: List<UByte>, context: List<UByte>?): Result<Unit, Error> = Result.Err<Unit, Error>(Error.HandshakeNotComplete)

    public fun extractSecrets(): Result<PartiallyExtractedSecrets, Error> = Result.Err<PartiallyExtractedSecrets, Error>(Error.HandshakeNotComplete)

    public fun sendKeyUpdateRequest(common: CommonState): Result<Unit, Error> = Result.Err<Unit, Error>(Error.HandshakeNotComplete)

    public fun handleDecryptError() {}

    public fun intoExternalState(): Result<KernelState, Error> = Result.Err<KernelState, Error>(Error.HandshakeNotComplete)

    public fun intoOwned(): State<Data>
}

public open class Context<Data>(
    public var common: CommonState,
    public var data: Data,
    /**
     * Buffered plaintext. This is `Some` if any plaintext was written during handshake and `None`
     * otherwise.
     */
    public var sendablePlaintext: ChunkVecBuffer?,
) {
    public companion object
}

/**
 * Side of the connection.
 */
public sealed class Side {
    /**
     * A client initiates the connection.
     */
    public data object Client : Side()
    /**
     * A server waits for a client to connect.
     */
    public data object Server : Side()

    public fun rustEquals(other: Side): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
        Client -> 0
        Server -> 1
        }

    public fun toByte(): Byte = kmDiscriminant().toByte()

    public fun toUByte(): UByte = kmDiscriminant().toUByte()

    public fun toShort(): Short = kmDiscriminant().toShort()

    public fun toUShort(): UShort = kmDiscriminant().toUShort()

    public fun toInt(): Int = kmDiscriminant()

    public fun toUInt(): UInt = kmDiscriminant().toUInt()

    public fun toLong(): Long = kmDiscriminant().toLong()

    public fun toULong(): ULong = kmDiscriminant().toULong()

    public open fun peer(): Side =
        when (this) {
            Side.Client -> Side.Server
            Side.Server -> Side.Client
        }
}

public sealed class Protocol {
    public data object Tcp : Protocol()
    public data object Quic : Protocol()

    public fun rustEquals(other: Protocol): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
        Tcp -> 0
        Quic -> 1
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

public sealed class Limit {
    public data object Yes : Limit()
    public data object No : Limit()

    private fun kmDiscriminant(): Int =
        when (this) {
        Yes -> 0
        No -> 1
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
 * Tracking technically-allowed protocol actions
 * that we limit to avoid denial-of-service vectors.
 */
public open class TemperCounters(
    public var allowedWarningAlerts: UByte,
    public var allowedRenegotiationRequests: UByte,
    public var allowedKeyUpdateRequests: UByte,
    public var allowedMiddleboxCcs: UByte,
) {
    public open fun receivedWarningAlert(): Result<Unit, Error> =
        when (this.allowedWarningAlerts) {
            0u.toUByte() -> Result.Err<Unit, Error>(PeerMisbehaved.TooManyWarningAlertsReceived.into())
            else -> {
                this.allowedWarningAlerts -= 1u.toUByte()
                Result.Ok<Unit, Error>(Unit)
            }
        }

    public open fun receivedRenegotiationRequest(): Result<Unit, Error> =
        when (this.allowedRenegotiationRequests) {
            0u.toUByte() -> Result.Err<Unit, Error>(PeerMisbehaved.TooManyRenegotiationRequests.into())
            else -> {
                this.allowedRenegotiationRequests -= 1u.toUByte()
                Result.Ok<Unit, Error>(Unit)
            }
        }

    public open fun receivedKeyUpdateRequest(): Result<Unit, Error> =
        when (this.allowedKeyUpdateRequests) {
            0u.toUByte() -> Result.Err<Unit, Error>(PeerMisbehaved.TooManyKeyUpdateRequests.into())
            else -> {
                this.allowedKeyUpdateRequests -= 1u.toUByte()
                Result.Ok<Unit, Error>(Unit)
            }
        }

    public open fun receivedTls13ChangeCipherSpec(): Result<Unit, Error> =
        when (this.allowedMiddleboxCcs) {
            0u.toUByte() -> Result.Err<Unit, Error>(PeerMisbehaved.IllegalMiddleboxChangeCipherSpec.into())
            else -> {
                this.allowedMiddleboxCcs -= 1u.toUByte()
                Result.Ok<Unit, Error>(Unit)
            }
        }

    public open fun receivedAppData() {
        this.allowedKeyUpdateRequests = TemperCounters.INITIAL_KEY_UPDATE_REQUESTS
    }

    public companion object {
        // cf. BoringSSL `kMaxKeyUpdates`
        // <https://github.com/google/boringssl/blob/dec5989b793c56ad4dd32173bd2d8595ca78b398/ssl/tls13Both.cc#L35-L38>
        public val INITIAL_KEY_UPDATE_REQUESTS: UByte = 32u.toUByte()

        public fun default(): TemperCounters = TemperCounters(allowedWarningAlerts = 4u.toUByte(), allowedRenegotiationRequests = 1u.toUByte(), allowedKeyUpdateRequests = TemperCounters.INITIAL_KEY_UPDATE_REQUESTS, allowedMiddleboxCcs = 2u.toUByte())
    }
}

public sealed class KxState {
    public data object None : KxState()
    public data class Start(public var value: SupportedKxGroup) : KxState()
    public data class Complete(public var value: SupportedKxGroup) : KxState()

    public open fun complete() {
        var selfMut = this
        check(when (selfMut) {
            is Start -> true
            else -> false
        })
        if (selfMut is Start) {
            val (group) = selfMut
            selfMut = KxState.Complete(group)
        }
    }
}

public open class HandshakeFlight(
    public var transcript: HandshakeHash,
    public var body: List<UByte>,
) {
    public val tls13: Boolean = false

    public open fun add(hs: HandshakeMessagePayload) {
        val startLen = this.body.size
        hs.encode(this.body)
        this.transcript.add(((this.body).subList(startLen, (this.body).size)))
    }

    public open fun finish(common: CommonState) {
        common.sendMsg(Message(version = when (TLS13) {
            true -> ProtocolVersion.Tlsv13
            false -> ProtocolVersion.Tlsv12
        }, payload = MessagePayload.HandshakeFlight(Payload.new(this.body))), TLS13)
    }

    public companion object {
        public fun new(transcript: HandshakeHash, tls13: Boolean): HandshakeFlight = HandshakeFlight(transcript = transcript, body = mutableListOf())
    }
}

public typealias HandshakeFlightTls12 = HandshakeFlight

public typealias HandshakeFlightTls13 = HandshakeFlight

public val DEFAULT_RECEIVED_PLAINTEXT_LIMIT: Int = 16 * 1024

public val DEFAULT_BUFFER_LIMIT: Int = 64 * 1024
