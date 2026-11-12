// port-lint: source client/tls13.rs
package io.github.kotlinmania.rustls.client.tls13

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.PeerMisbehaved
import io.github.kotlinmania.rustls.client.common.ClientHelloDetails
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.HandshakeFlightTls13
import io.github.kotlinmania.rustls.crypto.hmac.Tag
import io.github.kotlinmania.rustls.crypto.signer.Signer
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.hashhs.HandshakeHash
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.ccs.ChangeCipherSpecPayload
import io.github.kotlinmania.rustls.msgs.enums.ExtensionType
import io.github.kotlinmania.rustls.msgs.handshake.HandshakeMessagePayload
import io.github.kotlinmania.rustls.msgs.handshake.HandshakePayload
import io.github.kotlinmania.rustls.msgs.handshake.ServerExtensions
import io.github.kotlinmania.rustls.msgs.handshake.ServerHelloPayload
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.msgs.message.MessagePayload
import io.github.kotlinmania.rustls.tls13.constructClientVerifyMessage
import io.github.kotlinmania.rustls.verify.DigitallySignedStruct

// Extensions we expect in plaintext in the ServerHello.
private val allowedPlaintextExts: List<ExtensionType> = listOf(ExtensionType.KeyShare, ExtensionType.PreSharedKey, ExtensionType.SupportedVersions)

// Only the intersection of things we offer, and those disallowed
// in TLS1.3
private val disallowedTls13Exts: List<ExtensionType> = listOf(ExtensionType.ECPointFormats, ExtensionType.SessionTicket, ExtensionType.RenegotiationInfo, ExtensionType.ExtendedMasterSecret)

internal fun validateServerHello(common: CommonState, serverHello: ServerHelloPayload): Result<Unit> {
    if (!serverHello.extensions.onlyContains(allowedPlaintextExts)) {
        return Result.failure(common.sendFatalAlert(AlertDescription.UnsupportedExtension, Error.PeerMisbehaved(PeerMisbehaved.UnexpectedCleartextExtension)))
    }
    return Result.success(Unit)
}

internal fun validateEncryptedExtensions(common: CommonState, hello: ClientHelloDetails, exts: ServerExtensions): Result<Unit> {
    if (hello.serverSentUnsolicitedExtensions(exts, listOf())) {
        return Result.failure(common.sendFatalAlert(AlertDescription.UnsupportedExtension, Error.PeerMisbehaved(PeerMisbehaved.UnsolicitedEncryptedExtension)))
    }
    if (exts.containsAny(allowedPlaintextExts) || exts.containsAny(disallowedTls13Exts)) {
        return Result.failure(common.sendFatalAlert(AlertDescription.UnsupportedExtension, Error.PeerMisbehaved(PeerMisbehaved.DisallowedEncryptedExtension)))
    }
    return Result.success(Unit)
}

/**
 * Returns the updated sent flag, which the caller must store. This explicitly carries
 * the source's mutable flag reference; QUIC leaves that flag unchanged.
 */

internal fun emitFakeCcs(sentTls13FakeCcs: Boolean, common: CommonState): Boolean {
    if (common.isQuic()) {
        return sentTls13FakeCcs
    }
    if (sentTls13FakeCcs) {
        return true
    }
    val m = Message(version = ProtocolVersion.Tlsv12, payload = MessagePayload.ChangeCipherSpec(ChangeCipherSpecPayload()))
    common.sendMsg(m, false)
    return true
}

internal fun emitCertverifyTls13(flight: HandshakeFlightTls13, signer: Signer): Result<Unit> {
    val message = constructClientVerifyMessage(flight.transcript.currentHash())
    val scheme = signer.scheme()
    val sig = signer.sign(message.asRef()).getOrElse { return Result.failure(it) }
    val dss = DigitallySignedStruct.new(scheme, sig)
    flight.add(HandshakeMessagePayload(HandshakePayload.CertificateVerify(dss)))
    return Result.success(Unit)
}

internal fun emitFinishedTls13(flight: HandshakeFlightTls13, verifyData: Tag) {
    val verifyDataPayload = Payload.new(verifyData.asRef().toList())
    flight.add(HandshakeMessagePayload(HandshakePayload.Finished(verifyDataPayload)))
}

internal fun emitEndOfEarlyDataTls13(transcript: HandshakeHash, common: CommonState) {
    if (common.isQuic()) {
        return
    }
    val m = Message(version = ProtocolVersion.Tlsv13, payload = MessagePayload.handshake(HandshakeMessagePayload(HandshakePayload.EndOfEarlyData)))
    transcript.addMessage(m)
    common.sendMsg(m, true)
}
