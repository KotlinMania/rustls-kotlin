// port-lint: source client/tls12.rs
package io.github.kotlinmania.rustls.client.tls12

import io.github.kotlinmania.rustls.Error
import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.crypto.signer.Signer
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.hashhs.HandshakeHash
import io.github.kotlinmania.rustls.msgs.base.NonEmpty
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.base.PayloadU16
import io.github.kotlinmania.rustls.msgs.base.PayloadU8
import io.github.kotlinmania.rustls.msgs.ccs.ChangeCipherSpecPayload
import io.github.kotlinmania.rustls.msgs.handshake.CertificateChain
import io.github.kotlinmania.rustls.msgs.handshake.ClientDhParams
import io.github.kotlinmania.rustls.msgs.handshake.ClientEcdhParams
import io.github.kotlinmania.rustls.msgs.handshake.ClientKeyExchangeParams
import io.github.kotlinmania.rustls.msgs.handshake.HandshakeMessagePayload
import io.github.kotlinmania.rustls.msgs.handshake.HandshakePayload
import io.github.kotlinmania.rustls.msgs.handshake.KeyExchangeAlgorithm
import io.github.kotlinmania.rustls.msgs.message.Message
import io.github.kotlinmania.rustls.msgs.message.MessagePayload
import io.github.kotlinmania.rustls.tls12.ConnectionSecrets
import io.github.kotlinmania.rustls.verify.DigitallySignedStruct

internal fun emitCertificate(transcript: HandshakeHash, certChain: CertificateChain, common: CommonState) {
    val cert = Message(version = ProtocolVersion.Tlsv12, payload = MessagePayload.handshake(HandshakeMessagePayload(HandshakePayload.Certificate(certChain))))
    transcript.addMessage(cert)
    common.sendMsg(cert, false)
}

internal fun emitClientKx(transcript: HandshakeHash, kxa: KeyExchangeAlgorithm, common: CommonState, pubKey: List<UByte>) {
    val buf = mutableListOf<UByte>()
    when (kxa) {
        KeyExchangeAlgorithm.ECDHE -> ClientKeyExchangeParams.Ecdh(ClientEcdhParams(publicKey = PayloadU8.new(pubKey.toList(), NonEmpty)))
        KeyExchangeAlgorithm.DHE -> ClientKeyExchangeParams.Dh(ClientDhParams(publicKey = PayloadU16.new(pubKey.toList(), NonEmpty)))
    }.encode(buf)
    val pubkey = Payload.new(buf)
    val ckx = Message(version = ProtocolVersion.Tlsv12, payload = MessagePayload.handshake(HandshakeMessagePayload(HandshakePayload.ClientKeyExchange(pubkey))))
    transcript.addMessage(ckx)
    common.sendMsg(ckx, false)
}

internal fun emitCertverify(transcript: HandshakeHash, signer: Signer, common: CommonState): Result<Unit> {
    val message = transcript.takeHandshakeBuf() ?: return Result.failure(Error.General("Expected transcript"))
    val scheme = signer.scheme()
    val sig = signer.sign(message).getOrElse { return Result.failure(it) }
    val body = DigitallySignedStruct.new(scheme, sig)
    val m = Message(version = ProtocolVersion.Tlsv12, payload = MessagePayload.handshake(HandshakeMessagePayload(HandshakePayload.CertificateVerify(body))))
    transcript.addMessage(m)
    common.sendMsg(m, false)
    return Result.success(Unit)
}

internal fun emitCcs(common: CommonState) {
    val ccs = Message(version = ProtocolVersion.Tlsv12, payload = MessagePayload.ChangeCipherSpec(ChangeCipherSpecPayload()))
    common.sendMsg(ccs, false)
}

internal fun emitFinished(secrets: ConnectionSecrets, transcript: HandshakeHash, common: CommonState) {
    val vh = transcript.currentHash()
    val verifyData = secrets.clientVerifyData(vh)
    val verifyDataPayload = Payload.new(verifyData.map { it.toUByte() })
    val f = Message(version = ProtocolVersion.Tlsv12, payload = MessagePayload.handshake(HandshakeMessagePayload(HandshakePayload.Finished(verifyDataPayload))))
    transcript.addMessage(f)
    common.sendMsg(f, true)
}

internal class ServerKxDetails private constructor(
    internal val kxParams: List<UByte>,
    internal val kxSig: DigitallySignedStruct,
) {
    internal companion object {
        internal fun new(params: List<UByte>, sig: DigitallySignedStruct): ServerKxDetails = ServerKxDetails(kxParams = params.toList(), kxSig = sig.clone())
    }
}
