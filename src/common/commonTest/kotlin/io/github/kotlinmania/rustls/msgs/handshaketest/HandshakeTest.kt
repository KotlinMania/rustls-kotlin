// port-lint: tests msgs/handshake_test.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustls.msgs.handshaketest

import io.github.kotlinmania.rustls.InvalidMessage
import io.github.kotlinmania.rustls.enums.CertificateCompressionAlgorithm
import io.github.kotlinmania.rustls.enums.CertificateType
import io.github.kotlinmania.rustls.enums.CipherSuite
import io.github.kotlinmania.rustls.enums.HandshakeType
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.enums.SignatureScheme
import io.github.kotlinmania.rustls.msgs.base.NonEmpty
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.base.PayloadU16
import io.github.kotlinmania.rustls.msgs.base.PayloadU24
import io.github.kotlinmania.rustls.msgs.base.PayloadU8
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.codec.putU16
import io.github.kotlinmania.rustls.msgs.enums.ClientCertificateType
import io.github.kotlinmania.rustls.msgs.enums.Compression
import io.github.kotlinmania.rustls.msgs.enums.ECCurveType
import io.github.kotlinmania.rustls.msgs.enums.ExtensionType
import io.github.kotlinmania.rustls.msgs.enums.KeyUpdateRequest
import io.github.kotlinmania.rustls.msgs.enums.NamedGroup
import io.github.kotlinmania.rustls.msgs.handshake.CertificateChain
import io.github.kotlinmania.rustls.msgs.handshake.CertificateEntry
import io.github.kotlinmania.rustls.msgs.handshake.CertificateExtensions
import io.github.kotlinmania.rustls.msgs.handshake.CertificatePayloadTls13
import io.github.kotlinmania.rustls.msgs.handshake.CertificateRequestExtensions
import io.github.kotlinmania.rustls.msgs.handshake.CertificateRequestPayload
import io.github.kotlinmania.rustls.msgs.handshake.CertificateRequestPayloadTls13
import io.github.kotlinmania.rustls.msgs.handshake.CertificateStatus
import io.github.kotlinmania.rustls.msgs.handshake.CertificateStatusRequest
import io.github.kotlinmania.rustls.msgs.handshake.ClientExtensions
import io.github.kotlinmania.rustls.msgs.handshake.ClientHelloPayload
import io.github.kotlinmania.rustls.msgs.handshake.ClientSessionTicket
import io.github.kotlinmania.rustls.msgs.handshake.CompressedCertificatePayload
import io.github.kotlinmania.rustls.msgs.handshake.DistinguishedName
import io.github.kotlinmania.rustls.msgs.handshake.EcParameters
import io.github.kotlinmania.rustls.msgs.handshake.EncryptedClientHello
import io.github.kotlinmania.rustls.msgs.handshake.HandshakeMessagePayload
import io.github.kotlinmania.rustls.msgs.handshake.HandshakePayload
import io.github.kotlinmania.rustls.msgs.handshake.HelloRetryRequest
import io.github.kotlinmania.rustls.msgs.handshake.HelloRetryRequestExtensions
import io.github.kotlinmania.rustls.msgs.handshake.KeyShareEntry
import io.github.kotlinmania.rustls.msgs.handshake.NewSessionTicketExtensions
import io.github.kotlinmania.rustls.msgs.handshake.NewSessionTicketPayload
import io.github.kotlinmania.rustls.msgs.handshake.NewSessionTicketPayloadTls13
import io.github.kotlinmania.rustls.msgs.handshake.PresharedKeyBinder
import io.github.kotlinmania.rustls.msgs.handshake.PresharedKeyIdentity
import io.github.kotlinmania.rustls.msgs.handshake.PresharedKeyOffer
import io.github.kotlinmania.rustls.msgs.handshake.ProtocolName
import io.github.kotlinmania.rustls.msgs.handshake.PskKeyExchangeModes
import io.github.kotlinmania.rustls.msgs.handshake.Random
import io.github.kotlinmania.rustls.msgs.handshake.ServerDhParams
import io.github.kotlinmania.rustls.msgs.handshake.ServerEcdhParams
import io.github.kotlinmania.rustls.msgs.handshake.ServerEncryptedClientHello
import io.github.kotlinmania.rustls.msgs.handshake.ServerExtensions
import io.github.kotlinmania.rustls.msgs.handshake.ServerHelloPayload
import io.github.kotlinmania.rustls.msgs.handshake.ServerKeyExchange
import io.github.kotlinmania.rustls.msgs.handshake.ServerKeyExchangeParams
import io.github.kotlinmania.rustls.msgs.handshake.ServerKeyExchangePayload
import io.github.kotlinmania.rustls.msgs.handshake.ServerNamePayload
import io.github.kotlinmania.rustls.msgs.handshake.SessionId
import io.github.kotlinmania.rustls.msgs.handshake.SingleProtocolName
import io.github.kotlinmania.rustls.msgs.handshake.SupportedEcPointFormats
import io.github.kotlinmania.rustls.msgs.handshake.SupportedProtocolVersions
import io.github.kotlinmania.rustls.verify.DigitallySignedStruct
import io.github.kotlinmania.rustlspkitypes.CertificateDer
import io.github.kotlinmania.rustlspkitypes.DnsName
import kotlin.test.Test
import kotlin.test.assertEquals

class HandshakeTest {
    @Test
    public fun rejectsShortRandom() {
        val bytes = List<UByte>(31) { 0x01u }
        val rd = Reader.init(bytes)
        check(Random.read(rd).isFailure)
    }

    @Test
    public fun readsRandom() {
        val bytes = List<UByte>(32) { 0x01u }
        val rd = Reader.init(bytes)
        val rnd = Random.read(rd).getOrThrow()
        println("$rnd")
        check(!rd.anyLeft())
    }

    @Test
    public fun debugRandom() {
        check("0101010101010101010101010101010101010101010101010101010101010101" == "${Random.from(UByteArray(32) { 1u })}")
    }

    @Test
    public fun rejectsTruncatedSessionId() {
        val bytes = MutableList<UByte>(32) { 32u }
        val rd = Reader.init(bytes)
        check(SessionId.read(rd).isFailure)
    }

    @Test
    public fun rejectsSessionIdWithBadLength() {
        val bytes = MutableList<UByte>(33) { 33u }
        val rd = Reader.init(bytes)
        check(SessionId.read(rd).isFailure)
    }

    @Test
    public fun sessionIdWithDifferentLengthsAreUnequal() {
        val a = SessionId.read(Reader.init(listOf<UByte>(1u, 1u))).getOrThrow()
        val b = SessionId.read(Reader.init(listOf<UByte>(2u, 1u, 2u))).getOrThrow()
        check(a != b)
    }

    @Test
    public fun acceptsShortSessionId() {
        val bytes = MutableList<UByte>(2) { 1u }
        val rd = Reader.init(bytes)
        val sess = SessionId.read(rd).getOrThrow()
        println("$sess")
        check(!sess.isEmpty())
        check(sess != SessionId.empty())
        check(!rd.anyLeft())
    }

    @Test
    public fun acceptsEmptySessionId() {
        val bytes = MutableList<UByte>(1) { 0u }
        val rd = Reader.init(bytes)
        val sess = SessionId.read(rd).getOrThrow()
        println("$sess")
        check(sess.isEmpty())
        check(sess == SessionId.empty())
        check(!rd.anyLeft())
    }

    @Test
    public fun debugSessionId() {
        val bytes = listOf<UByte>(32u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u, 1u)
        val rd = Reader.init(bytes)
        val sess = SessionId.read(rd).getOrThrow()
        check("0101010101010101010101010101010101010101010101010101010101010101" == "$sess")
    }

    @Test
    public fun refusesClientExtsWithUnparsedBytes() {
        val bytes = listOf<UByte>(0x00u, 0x08u, 0x00u, 0x0bu, 0x00u, 0x04u, 0x02u, 0xf8u, 0x01u, 0x02u)
        check(ClientExtensions.readBytes(bytes).exceptionOrNull() == InvalidMessage.TrailingData("ClientExtensions"))
    }

    @Test
    public fun refusesServerExtWithUnparsedBytes() {
        val bytes = listOf<UByte>(0x00u, 0x08u, 0x00u, 0x0bu, 0x00u, 0x04u, 0x02u, 0xf8u, 0x01u, 0x02u)
        check(ServerExtensions.readBytes(bytes).exceptionOrNull() == InvalidMessage.TrailingData("ServerExtensions"))
    }

    @Test
    public fun refusesCertificateExtWithUnparsedBytes() {
        val bytes = listOf<UByte>(0x00u, 0x09u, 0x00u, 0x05u, 0x00u, 0x05u, 0x01u, 0x00u, 0x00u, 0x00u, 0x01u)
        check(CertificateExtensions.readBytes(bytes).exceptionOrNull() == InvalidMessage.TrailingData("CertificateExtensions"))
    }

    @Test
    public fun refusesCertificateExtWithUnknownType() {
        val bytes = listOf<UByte>(0x00u, 0x08u, 0x00u, 0x05u, 0x00u, 0x03u, 0x99u, 0x00u, 0x00u, 0x00u)
        check(CertificateExtensions.readBytes(bytes).exceptionOrNull() == InvalidMessage.InvalidCertificateStatusType)
    }

    @Test
    public fun refusesCertificateReqExtWithUnparsedBytes() {
        val bytes = listOf<UByte>(0x00u, 0x09u, 0x00u, 0x0du, 0x00u, 0x05u, 0x00u, 0x02u, 0x01u, 0x02u, 0xffu)
        check(CertificateRequestExtensions.readBytes(bytes).exceptionOrNull() == InvalidMessage.TrailingData("CertificateRequestExtensions"))
    }

    @Test
    public fun refusesCertificateReqExtWithDuplicate() {
        val bytes = listOf<UByte>(0x00u, 0x08u, 0x00u, 0x99u, 0x00u, 0x00u, 0x00u, 0x99u, 0x00u, 0x00u)
        check(CertificateRequestExtensions.readBytes(bytes).exceptionOrNull() == InvalidMessage.DuplicateExtension(0x0099u))
    }

    @Test
    public fun refusesNewSessionTicketExtWithUnparsedBytes() {
        val bytes = listOf<UByte>(0x00u, 0x09u, 0x00u, 0x2au, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u)
        check(NewSessionTicketExtensions.readBytes(bytes).exceptionOrNull() == InvalidMessage.TrailingData("NewSessionTicketExtensions"))
    }

    @Test
    public fun refusesNewSessionTicketExtWithDuplicateExtension() {
        val bytes = listOf<UByte>(0x00u, 0x08u, 0x00u, 0x99u, 0x00u, 0x00u, 0x00u, 0x99u, 0x00u, 0x00u)
        check(NewSessionTicketExtensions.readBytes(bytes).exceptionOrNull() == InvalidMessage.DuplicateExtension(0x0099u))
    }

    @Test
    public fun rejectsTruncatedSni() {
        val bytes = listOf<UByte>(0u, 1u, 0u)
        check(ServerNamePayload.read(Reader.init(bytes)).isFailure)
        val bytes1 = listOf<UByte>(0u, 2u, 0u, 1u)
        check(ServerNamePayload.read(Reader.init(bytes1)).isFailure)
        val bytes2 = listOf<UByte>(0u, 3u, 0u, 1u, 0u)
        check(ServerNamePayload.read(Reader.init(bytes2)).isFailure)
        val bytes3 = listOf<UByte>(0u, 4u, 0u, 2u, 0u, 0u)
        check(ServerNamePayload.read(Reader.init(bytes3)).isFailure)
        val bytes4 = listOf<UByte>(0u, 5u, 0u, 3u, 0u, 0u, 0u)
        check(ServerNamePayload.read(Reader.init(bytes4)).isFailure)
        val bytes5 = listOf<UByte>(0u, 5u, 0u, 3u, 0u, 0u, 1u)
        check(ServerNamePayload.read(Reader.init(bytes5)).isFailure)
        val bytes6 = listOf<UByte>(0u, 6u, 0u, 4u, 0u, 0u, 2u, 0x68u)
        check(ServerNamePayload.read(Reader.init(bytes6)).isFailure)
    }

    @Test
    public fun rejectsEmptySniExtension() {
        check(ClientExtensions.readBytes(listOf<UByte>(0u, 6u, 0u, 0u, 0u, 2u, 0u, 0u)).exceptionOrNull() == InvalidMessage.IllegalEmptyList("ServerNames"))
    }

    @Test
    public fun rejectsDuplicateNamesInSniExtension() {
        check(ClientExtensions.readBytes(listOf<UByte>(0u, 14u, 0u, 0u, 0u, 10u, 0u, 8u, 0u, 0u, 1u, 97u, 0u, 0u, 1u, 98u)).exceptionOrNull() == InvalidMessage.InvalidServerName)
    }

    @Test
    public fun canRoundTripPskIdentity() {
        val bytes = listOf<UByte>(0u, 1u, 0x99u, 0x11u, 0x22u, 0x33u, 0x44u)
        val pskId = PresharedKeyIdentity.read(Reader.init(bytes)).getOrThrow()
        println("$pskId")
        check(pskId.obfuscatedTicketAge == 0x11223344u)
        check(pskId.getEncoding() == bytes.toList())
        val bytes1 = listOf<UByte>(0u, 5u, 0x1u, 0x2u, 0x3u, 0x4u, 0x5u, 0x11u, 0x22u, 0x33u, 0x44u)
        val pskId1 = PresharedKeyIdentity.read(Reader.init(bytes1)).getOrThrow()
        println("$pskId")
        check(pskId1.identity.value == mutableListOf<UByte>(0x1u, 0x2u, 0x3u, 0x4u, 0x5u))
        check(pskId1.obfuscatedTicketAge == 0x11223344u)
        check(pskId1.getEncoding() == bytes1.toList())
    }

    @Test
    public fun canRoundTripPskOffer() {
        val bytes = listOf<UByte>(0u, 7u, 0u, 1u, 0x99u, 0x11u, 0x22u, 0x33u, 0x44u, 0u, 4u, 3u, 0x01u, 0x02u, 0x3u)
        val psko = PresharedKeyOffer.read(Reader.init(bytes)).getOrThrow()
        println("$psko")
        check(psko.identities.size == 1)
        check(psko.identities[0].identity.value == mutableListOf<UByte>(0x99u))
        check(psko.identities[0].obfuscatedTicketAge == 0x11223344u)
        check(psko.binders.size == 1)
        check(psko.binders[0].asRef() == listOf<UByte>(1u, 2u, 3u))
        check(psko.getEncoding() == bytes.toList())
    }

    @Test
    public fun canRoundTripCertStatusReqForOcsp() {
        val ext = CertificateStatusRequest.buildOcsp()
        println("$ext")
        val bytes = listOf<UByte>(0u, 11u, 1u, 0u, 5u, 0u, 3u, 0u, 1u, 1u, 0u, 1u, 2u)
        val csr = CertificateStatusRequest.read(Reader.init(bytes)).getOrThrow()
        println("$csr")
        check(csr.getEncoding() == bytes.toList())
    }

    @Test
    public fun canRoundTripCertStatusReqForOther() {
        val bytes = listOf<UByte>(0u, 5u, 2u, 1u, 2u, 3u, 4u)
        val csr = CertificateStatusRequest.read(Reader.init(bytes)).getOrThrow()
        println("$csr")
        check(csr.getEncoding() == bytes.toList())
    }

    @Test
    public fun canPrintAllClientExtensions() {
        println("client hello ${sampleClientHelloPayload()}")
    }

    @Test
    public fun canCloneAllClientExtensions() {
        val exts = sampleClientHelloPayload().extensions
        val exts2 = exts.clone()
        println("$exts, $exts2")
    }

    @Test
    public fun clientExtensionsBasics() {
        val src = ClientExtensions(earlyDataRequest = Unit)
        val target = ClientExtensions.default()
        check(src.collectUsed() == mutableListOf(ExtensionType.EarlyData))
        check(target.collectUsed().isEmpty())
        target.cloneOne(src, ExtensionType.EarlyData)
        check(target.collectUsed() == mutableListOf(ExtensionType.EarlyData))
    }

    @Test
    public fun clientExtensionsEmpty() {
        // both sides of empty-encoding branch
        check(ClientExtensions.default().getEncoding().isEmpty())
        check(
            ClientExtensions
                .readBytes(emptyList<UByte>())
                .getOrThrow()
                .collectUsed()
                .isEmpty(),
        )
        val earlyData = listOf<UByte>(0u, 4u, 0u, 42u, 0u, 0u)
        check(ClientExtensions(earlyDataRequest = Unit).getEncoding() == earlyData)
        check(ClientExtensions.readBytes(earlyData).getOrThrow().collectUsed() == mutableListOf(ExtensionType.EarlyData))
    }

    @Test
    public fun clientExtensionsDecodeChecksDuplicates() {
        // base
        ClientExtensions.readBytes(listOf<UByte>(0u, 4u, 0u, 42u, 0u, 0u)).getOrThrow()
        // duplicate known
        check(ClientExtensions.readBytes(listOf<UByte>(0u, 8u, 0u, 42u, 0u, 0u, 0u, 42u, 0u, 0u)).exceptionOrNull() == InvalidMessage.DuplicateExtension(0x002au))
        // duplicate unknown
        check(ClientExtensions.readBytes(listOf<UByte>(0u, 8u, 255u, 255u, 0u, 0u, 255u, 255u, 0u, 0u)).exceptionOrNull() == InvalidMessage.DuplicateExtension(0xffffu))
    }

    @Test
    public fun clientExtensionsOrdering() {
        fun encodingWithOrder(orderSeed: UShort, exts: ClientExtensions): List<UByte> {
            val e = exts.clone()
            e.orderSeed = orderSeed
            return e.getEncoding()
        }
        // the important thing here is that PSK requests come last,
        // ECH requests come second to last, and order of other extensions
        // do vary.
        val pskOffer = PresharedKeyOffer(identities = mutableListOf(), binders = mutableListOf())
        val pskAndEch = ClientExtensions(earlyDataRequest = Unit, extendedMasterSecretRequest = Unit, presharedKeyOffer = pskOffer.clone(), encryptedClientHello = EncryptedClientHello.Inner)
        val pskAndEchWithContiguous = pskAndEch.clone().also { it.contiguousExtensions = listOf(ExtensionType.ExtendedMasterSecret) }
        val ech = ClientExtensions(earlyDataRequest = Unit, extendedMasterSecretRequest = Unit, encryptedClientHello = EncryptedClientHello.Inner)
        val psk = ClientExtensions(earlyDataRequest = Unit, extendedMasterSecretRequest = Unit, presharedKeyOffer = pskOffer)
        val neither = ClientExtensions(earlyDataRequest = Unit, extendedMasterSecretRequest = Unit)
        check(encodingWithOrder(0u, pskAndEch) != encodingWithOrder(1u, pskAndEch))
        check(encodingWithOrder(0u, pskAndEchWithContiguous) == encodingWithOrder(1u, pskAndEchWithContiguous))
        check(encodingWithOrder(0u, ech) != encodingWithOrder(1u, ech))
        check(encodingWithOrder(0u, psk) != encodingWithOrder(1u, psk))
        check(encodingWithOrder(0u, neither) != encodingWithOrder(1u, neither))
        // check order invariants hold for all seeds
        for (seed in 0..0xffff) {
            // must end with ECH and then PSK
            check(encodingWithOrder(seed.toUShort(), pskAndEch).endsWith(listOf<UByte>(254u, 13u, 0u, 1u, 1u, 0u, 41u, 0u, 4u, 0u, 0u, 0u, 0u)))
            // must end with EMS, then ECH and then PSK
            check(encodingWithOrder(seed.toUShort(), pskAndEchWithContiguous).endsWith(listOf<UByte>(0u, 23u, 0u, 0u, 254u, 13u, 0u, 1u, 1u, 0u, 41u, 0u, 4u, 0u, 0u, 0u, 0u)))
            // just PSK
            check(encodingWithOrder(seed.toUShort(), psk).endsWith(listOf<UByte>(0u, 41u, 0u, 4u, 0u, 0u, 0u, 0u)))
            // just ECH
            check(encodingWithOrder(seed.toUShort(), ech).endsWith(listOf<UByte>(254u, 13u, 0u, 1u, 1u)))
        }
    }

    @Test
    public fun testTruncatedPskOffer() {
        val ext = PresharedKeyOffer(identities = mutableListOf(PresharedKeyIdentity.new(mutableListOf<UByte>(3u, 4u, 5u), 123456u)), binders = mutableListOf(PresharedKeyBinder.from(mutableListOf<UByte>(1u, 2u, 3u))))
        val enc = ext.getEncoding().toMutableList()
        println("testing $ext enc $enc")
        for (l in 0 until enc.size) {
            if (l == 9) {
                continue
            }
            putU16(l.toUShort(), enc)
            val rc = PresharedKeyOffer.readBytes(enc)
            check(rc.isFailure)
        }
    }

    @Test
    public fun testTruncatedClientHelloIsDetected() {
        val ch = sampleClientHelloPayload()
        val enc = ch.getEncoding()
        println("testing $ch enc $enc")
        for (l in 0 until enc.size) {
            println("len $l enc ${enc.take(l)}")
            if (l == 41) {
                continue
                // where extensions are empty
            }
            check(ClientHelloPayload.readBytes(enc.take(l)).isFailure)
        }
    }

    @Test
    public fun testTruncatedClientExtensionIsDetected() {
        val chp = sampleClientHelloPayload()
        val enc = chp.extensions.getEncoding()
        println("testing enc $enc")
        // "outer" truncation, i.e., where the extension-level length is longer than
        // the input
        for (l in 1 until enc.size) {
            check(ClientExtensions.readBytes(enc.take(l)).isFailure)
        }
    }

    @Test
    public fun testTruncatedHelloRetryExtensionIsDetected() {
        val hrr = sampleHelloRetryRequest()
        val enc = hrr.extensions.getEncoding().toMutableList()
        println("testing enc $enc")
        // "outer" truncation, i.e., where the extension-level length is longer than
        // the input
        for (l in 0 until enc.size) {
            check(HelloRetryRequestExtensions.readBytes(enc.take(l)).isFailure)
        }
        // "inner" truncation, where the extension-level length agrees with the input
        // length, but isn't long enough for the type of extension
        for (l1 in 0 until (enc.size - 4)) {
            putU16(l1.toUShort(), enc)
            println("  encoding $enc len $l1")
            check(HelloRetryRequestExtensions.readBytes(enc).isFailure)
        }
    }

    @Test
    public fun testTruncatedServerExtensionIsDetected() {
        val shp = sampleServerHelloPayload()
        val enc = shp.extensions.getEncoding().toMutableList()
        println("testing enc $enc")
        // "outer" truncation, i.e., where the extension-level length is longer than
        // the input
        for (l in 0 until enc.size) {
            check(ServerExtensions.readBytes(enc.take(l)).isFailure)
        }
        // "inner" truncation, where the extension-level length agrees with the input
        // length, but isn't long enough for the type of extension
        for (l1 in 0 until (enc.size - 4)) {
            putU16(l1.toUShort(), enc.subList(0, 2))
            println("  encoding $enc len $l1")
            check(ServerExtensions.readBytes(enc).isFailure)
        }
    }

    @Test
    public fun canPrintAllServerExtensions() {
        println("server hello ${sampleServerHelloPayload()}")
    }

    @Test
    public fun canCloneAllServerExtensions() {
        val exts = sampleServerHelloPayload().extensions
        val exts2 = exts.clone()
        println("$exts, $exts2")
    }

    @Test
    public fun canRoundTripAllTls12HandshakePayloads() {
        for (hm in allTls12HandshakePayloads()) {
            println("${hm.value.handshakeType()}")
            val bytes = hm.getEncoding()
            val rd = Reader.init(bytes)
            val other = HandshakeMessagePayload.read(rd).getOrThrow()
            check(!rd.anyLeft())
            check(hm.getEncoding() == other.getEncoding())
            println("$hm")
            println("$other")
        }
    }

    @Test
    public fun canIntoOwnedAllTls12HandshakePayloads() {
        for (hm in allTls12HandshakePayloads()) {
            val enc = hm.getEncoding()
            val debug = "$hm"
            val other = hm.intoOwned()
            check(enc == other.getEncoding())
            assertEquals(debug, "$other", "owned debug for ${hm.value.handshakeType()}")
        }
    }

    @Test
    public fun canDetectTruncationOfAllTls12HandshakePayloads() {
        for (hm in allTls12HandshakePayloads()) {
            val enc = hm.getEncoding().toMutableList()
            println("test $hm enc $enc")
            // outer truncation
            for (l in 0 until enc.size) {
                check(HandshakeMessagePayload.readBytes(enc.take(l)).isFailure)
            }
            // inner truncation
            for (l1 in 0 until enc.size - 4) {
                putU24(l1.toUInt(), enc.subList(1, enc.size))
                println("  check len $l1 enc $enc")
                val matchVal = Pair(hm.value.handshakeType(), l1)
                when {
                    matchVal.first == HandshakeType.ClientHello && matchVal.second == 41 -> {
                        continue
                    }
                    matchVal.first == HandshakeType.ServerHello && matchVal.second == 38 -> {
                        continue
                    }
                    matchVal.first == HandshakeType.ServerKeyExchange -> {
                        continue
                    }
                    matchVal.first == HandshakeType.ClientKeyExchange -> {
                        continue
                    }
                    matchVal.first == HandshakeType.Finished -> {
                        continue
                    }
                    matchVal.first is HandshakeType.Unknown -> {
                        continue
                    }
                    else -> {}
                }
                check(HandshakeMessagePayload.readVersion(Reader.init(enc), ProtocolVersion.Tlsv12).isFailure)
                check(HandshakeMessagePayload.readBytes(enc).isFailure)
            }
        }
    }

    @Test
    public fun canRoundTripAllTls13HandshakePayloads() {
        for (hm in allTls13HandshakePayloads()) {
            println("${hm.value.handshakeType()}")
            val bytes = hm.getEncoding()
            val rd = Reader.init(bytes)
            val other = HandshakeMessagePayload.readVersion(rd, ProtocolVersion.Tlsv13).getOrThrow()
            check(!rd.anyLeft())
            check(hm.getEncoding() == other.getEncoding())
            println("$hm")
            println("$other")
        }
    }

    @Test
    public fun canIntoOwnedAllTls13HandshakePayloads() {
        for (hm in allTls13HandshakePayloads()) {
            val enc = hm.getEncoding()
            val debug = "$hm"
            val other = hm.intoOwned()
            check(enc == other.getEncoding())
            assertEquals(debug, "$other", "owned debug for ${hm.value.handshakeType()}")
        }
    }

    @Test
    public fun canDetectTruncationOfAllTls13HandshakePayloads() {
        for (hm in allTls13HandshakePayloads()) {
            val enc = hm.getEncoding().toMutableList()
            println("test $hm enc $enc")
            // outer truncation
            for (l in 0 until enc.size) {
                check(HandshakeMessagePayload.readBytes(enc.take(l)).isFailure)
            }
            // inner truncation
            for (l1 in 0 until enc.size - 4) {
                putU24(l1.toUInt(), enc.subList(1, enc.size))
                println("  check len $l1 enc $enc")
                val matchVal = Pair(hm.value.handshakeType(), l1)
                when {
                    matchVal.first == HandshakeType.ClientHello && matchVal.second == 41 -> {
                        continue
                    }
                    matchVal.first == HandshakeType.ServerHello && matchVal.second == 38 -> {
                        continue
                    }
                    matchVal.first == HandshakeType.ServerKeyExchange -> {
                        continue
                    }
                    matchVal.first == HandshakeType.ClientKeyExchange -> {
                        continue
                    }
                    matchVal.first == HandshakeType.Finished -> {
                        continue
                    }
                    matchVal.first is HandshakeType.Unknown -> {
                        continue
                    }
                    else -> {}
                }
                check(HandshakeMessagePayload.readVersion(Reader.init(enc), ProtocolVersion.Tlsv13).isFailure)
            }
        }
    }

    private fun putU24(u: UInt, b: MutableList<UByte>) {
        b[0] = (u shr 16).toUByte()
        b[1] = (u shr 8).toUByte()
        b[2] = u.toUByte()
    }

    @Test
    public fun cannotReadMessageHashFromNetwork() {
        val mh = HandshakeMessagePayload(HandshakePayload.MessageHash(Payload.new(mutableListOf<UByte>(1u, 2u, 3u))))
        println("mh $mh")
        val enc = mh.getEncoding()
        check(HandshakeMessagePayload.readBytes(enc).isFailure)
    }

    @Test
    public fun cannotDecodeHugeCertificate() {
        val buf = MutableList<UByte>(65 * 1024) { 0u }
        // exactly 64KB decodes fine
        buf[0] = 0x0bu
        buf[1] = 0x01u
        buf[2] = 0x00u
        buf[3] = 0x03u
        buf[4] = 0x01u
        buf[5] = 0x00u
        buf[6] = 0x00u
        buf[7] = 0x00u
        buf[8] = 0xffu
        buf[9] = 0xfdu
        HandshakeMessagePayload.readBytes(buf.take(0x10000 + 7)).getOrThrow()
        // however 64KB + 1 byte does not
        buf[1] = 0x01u
        buf[2] = 0x00u
        buf[3] = 0x04u
        buf[4] = 0x01u
        buf[5] = 0x00u
        buf[6] = 0x01u
        check(HandshakeMessagePayload.readBytes(buf.take(0x10001 + 7)).exceptionOrNull() == InvalidMessage.CertificatePayloadTooLarge)
    }

// Upstream can_decode_server_hello_from_api_devicecheck_apple_com requires absent testdata/hello-api.devicecheck.apple.com.bin.

    @Test
    public fun wrappedDnEncoding() {
        val DER_SEQUENCE_TAG: UByte = 0x30u
        val subject = listOf<UByte>(115u, 117u, 98u, 106u, 101u, 99u, 116u)
        val dn = DistinguishedName.inSequence(subject)
        val expectedPrefix = mutableListOf(DER_SEQUENCE_TAG, subject.size.toUByte())
        check(dn.asRef() == expectedPrefix + subject)
    }

    private fun sampleHelloRetryRequest(): HelloRetryRequest = HelloRetryRequest(legacyVersion = ProtocolVersion.Tlsv12, sessionId = SessionId.empty(), cipherSuite = CipherSuite.TlsNullWithNullNull, extensions = HelloRetryRequestExtensions(keyShare = NamedGroup.X25519, cookie = PayloadU16.new(mutableListOf<UByte>(0u), NonEmpty), supportedVersions = ProtocolVersion.Tlsv12, encryptedClientHello = Payload.new(mutableListOf<UByte>(1u, 2u, 3u)), order = null))

    private fun sampleClientHelloPayload(): ClientHelloPayload = ClientHelloPayload(clientVersion = ProtocolVersion.Tlsv12, random = Random.from(UByteArray(32) { 0u }), sessionId = SessionId.empty(), cipherSuites = mutableListOf(CipherSuite.TlsNullWithNullNull), compressionMethods = mutableListOf(Compression.Null), extensions = ClientExtensions(serverName = ServerNamePayload.from(DnsName.tryFrom("hello").getOrThrow()), cookie = PayloadU16.new(mutableListOf<UByte>(1u, 2u, 3u), NonEmpty), signatureSchemes = mutableListOf(SignatureScheme.EcdsaNistp256Sha256), sessionTicket = ClientSessionTicket.Request, ecPointFormats = SupportedEcPointFormats.default(), namedGroups = mutableListOf(NamedGroup.X25519), protocols = mutableListOf(ProtocolName.from(mutableListOf<UByte>(0u))), supportedVersions = SupportedProtocolVersions(tls13 = true), keyShares = mutableListOf(KeyShareEntry.new(NamedGroup.X25519, listOf<UByte>(1u, 2u, 3u))), presharedKeyModes = PskKeyExchangeModes(pskDhe = true, psk = false), presharedKeyOffer = PresharedKeyOffer(identities = mutableListOf(PresharedKeyIdentity.new(mutableListOf<UByte>(3u, 4u, 5u), 123456u), PresharedKeyIdentity.new(mutableListOf<UByte>(6u, 7u, 8u), 7891011u)), binders = mutableListOf(PresharedKeyBinder.from(mutableListOf<UByte>(1u, 2u, 3u)), PresharedKeyBinder.from(mutableListOf<UByte>(3u, 4u, 5u)))), extendedMasterSecretRequest = Unit, certificateStatusRequest = CertificateStatusRequest.buildOcsp(), serverCertificateTypes = mutableListOf(CertificateType.RawPublicKey), clientCertificateTypes = mutableListOf(CertificateType.RawPublicKey), transportParameters = Payload.new(mutableListOf<UByte>(1u, 2u, 3u)), earlyDataRequest = Unit, certificateCompressionAlgorithms = mutableListOf(CertificateCompressionAlgorithm.Brotli), encryptedClientHello = EncryptedClientHello.Inner, encryptedClientHelloOuter = mutableListOf(ExtensionType.Sct)))

    private fun sampleServerHelloPayload(): ServerHelloPayload = ServerHelloPayload(legacyVersion = ProtocolVersion.Tlsv12, random = Random.from(UByteArray(32) { 0u }), sessionId = SessionId.empty(), cipherSuite = CipherSuite.TlsNullWithNullNull, compressionMethod = Compression.Null, extensions = ServerExtensions(ecPointFormats = SupportedEcPointFormats.default(), serverNameAck = Unit, sessionTicketAck = Unit, renegotiationInfo = PayloadU8.new(mutableListOf<UByte>(0u)), selectedProtocol = SingleProtocolName.new(ProtocolName.from(mutableListOf<UByte>(0u))), keyShare = KeyShareEntry.new(NamedGroup.X25519, listOf<UByte>(1u, 2u, 3u)), presharedKey = 3u, earlyDataAck = Unit, encryptedClientHelloAck = ServerEncryptedClientHello(retryConfigs = mutableListOf()), extendedMasterSecretAck = Unit, certificateStatusRequestAck = Unit, selectedVersion = ProtocolVersion.Tlsv12, transportParameters = Payload.new(mutableListOf<UByte>(1u, 2u, 3u)), transportParametersDraft = null, clientCertificateType = CertificateType.RawPublicKey, serverCertificateType = CertificateType.RawPublicKey, unknownExtensions = emptySet()))

    private fun allTls12HandshakePayloads(): List<HandshakeMessagePayload> = mutableListOf(HandshakeMessagePayload(HandshakePayload.HelloRequest), HandshakeMessagePayload(HandshakePayload.ClientHello(sampleClientHelloPayload())), HandshakeMessagePayload(HandshakePayload.ServerHello(sampleServerHelloPayload())), HandshakeMessagePayload(HandshakePayload.HelloRetryRequest(sampleHelloRetryRequest())), HandshakeMessagePayload(HandshakePayload.Certificate(CertificateChain(mutableListOf(CertificateDer.from(byteArrayOf(1, 2, 3)))))), HandshakeMessagePayload(HandshakePayload.ServerKeyExchange(sampleEcdheServerKeyExchangePayload())), HandshakeMessagePayload(HandshakePayload.ServerKeyExchange(sampleDheServerKeyExchangePayload())), HandshakeMessagePayload(HandshakePayload.ServerKeyExchange(sampleUnknownServerKeyExchangePayload())), HandshakeMessagePayload(HandshakePayload.CertificateRequest(sampleCertificateRequestPayload())), HandshakeMessagePayload(HandshakePayload.ServerHelloDone), HandshakeMessagePayload(HandshakePayload.ClientKeyExchange(Payload.Borrowed(listOf<UByte>(1u, 2u, 3u)))), HandshakeMessagePayload(HandshakePayload.NewSessionTicket(sampleNewSessionTicketPayload())), HandshakeMessagePayload(HandshakePayload.EncryptedExtensions(sampleEncryptedExtensions())), HandshakeMessagePayload(HandshakePayload.KeyUpdate(KeyUpdateRequest.UpdateRequested)), HandshakeMessagePayload(HandshakePayload.KeyUpdate(KeyUpdateRequest.UpdateNotRequested)), HandshakeMessagePayload(HandshakePayload.Finished(Payload.Borrowed(listOf<UByte>(1u, 2u, 3u)))), HandshakeMessagePayload(HandshakePayload.CertificateStatus(sampleCertificateStatus())), HandshakeMessagePayload(HandshakePayload.Unknown(Pair(HandshakeType.Unknown(99u), Payload.Borrowed(listOf<UByte>(1u, 2u, 3u))))))

    private fun allTls13HandshakePayloads(): List<HandshakeMessagePayload> = mutableListOf(HandshakeMessagePayload(HandshakePayload.HelloRequest), HandshakeMessagePayload(HandshakePayload.ClientHello(sampleClientHelloPayload())), HandshakeMessagePayload(HandshakePayload.ServerHello(sampleServerHelloPayload())), HandshakeMessagePayload(HandshakePayload.HelloRetryRequest(sampleHelloRetryRequest())), HandshakeMessagePayload(HandshakePayload.CertificateTls13(sampleCertificatePayloadTls13())), HandshakeMessagePayload(HandshakePayload.CompressedCertificate(sampleCompressedCertificate())), HandshakeMessagePayload(HandshakePayload.ServerKeyExchange(sampleEcdheServerKeyExchangePayload())), HandshakeMessagePayload(HandshakePayload.ServerKeyExchange(sampleDheServerKeyExchangePayload())), HandshakeMessagePayload(HandshakePayload.ServerKeyExchange(sampleUnknownServerKeyExchangePayload())), HandshakeMessagePayload(HandshakePayload.CertificateRequestTls13(sampleCertificateRequestPayloadTls13())), HandshakeMessagePayload(HandshakePayload.CertificateVerify(DigitallySignedStruct.new(SignatureScheme.EcdsaNistp256Sha256, mutableListOf<UByte>(1u, 2u, 3u)))), HandshakeMessagePayload(HandshakePayload.ServerHelloDone), HandshakeMessagePayload(HandshakePayload.ClientKeyExchange(Payload.Borrowed(listOf<UByte>(1u, 2u, 3u)))), HandshakeMessagePayload(HandshakePayload.NewSessionTicketTls13(sampleNewSessionTicketPayloadTls13())), HandshakeMessagePayload(HandshakePayload.EncryptedExtensions(sampleEncryptedExtensions())), HandshakeMessagePayload(HandshakePayload.KeyUpdate(KeyUpdateRequest.UpdateRequested)), HandshakeMessagePayload(HandshakePayload.KeyUpdate(KeyUpdateRequest.UpdateNotRequested)), HandshakeMessagePayload(HandshakePayload.Finished(Payload.Borrowed(listOf<UByte>(1u, 2u, 3u)))), HandshakeMessagePayload(HandshakePayload.CertificateStatus(sampleCertificateStatus())), HandshakeMessagePayload(HandshakePayload.Unknown(Pair(HandshakeType.Unknown(99u), Payload.Borrowed(listOf<UByte>(1u, 2u, 3u))))))

    private fun sampleCertificatePayloadTls13(): CertificatePayloadTls13 = CertificatePayloadTls13(context = PayloadU8.new(mutableListOf<UByte>(1u, 2u, 3u)), entries = mutableListOf(CertificateEntry(cert = CertificateDer.from(byteArrayOf(3, 4, 5)), extensions = CertificateExtensions(status = CertificateStatus(ocspResponse = PayloadU24(Payload.new(mutableListOf<UByte>(1u, 2u, 3u))))))))

    private fun sampleCompressedCertificate(): CompressedCertificatePayload = CompressedCertificatePayload(alg = CertificateCompressionAlgorithm.Brotli, uncompressedLen = 123u, compressed = PayloadU24(Payload.new(mutableListOf<UByte>(1u, 2u, 3u))))

    private fun sampleEcdheServerKeyExchangePayload(): ServerKeyExchangePayload = ServerKeyExchangePayload.Known(ServerKeyExchange(params = ServerKeyExchangeParams.Ecdh(ServerEcdhParams(curveParams = EcParameters(curveType = ECCurveType.NamedCurve, namedGroup = NamedGroup.X25519), publicKey = PayloadU8.new(mutableListOf<UByte>(1u, 2u, 3u), NonEmpty))), dss = DigitallySignedStruct.new(SignatureScheme.RsaPssSha256, mutableListOf<UByte>(1u, 2u, 3u))))

    private fun sampleDheServerKeyExchangePayload(): ServerKeyExchangePayload = ServerKeyExchangePayload.Known(ServerKeyExchange(params = ServerKeyExchangeParams.Dh(ServerDhParams(dhP = PayloadU16.new(mutableListOf<UByte>(1u, 2u, 3u), NonEmpty), dhG = PayloadU16.new(mutableListOf<UByte>(2u), NonEmpty), dhYs = PayloadU16.new(mutableListOf<UByte>(1u, 2u), NonEmpty))), dss = DigitallySignedStruct.new(SignatureScheme.RsaPssSha256, mutableListOf<UByte>(1u, 2u, 3u))))

    private fun sampleUnknownServerKeyExchangePayload(): ServerKeyExchangePayload = ServerKeyExchangePayload.Unknown(Payload.Borrowed(listOf<UByte>(1u, 2u, 3u)))

    private fun sampleCertificateRequestPayload(): CertificateRequestPayload = CertificateRequestPayload(certtypes = mutableListOf(ClientCertificateType.RSASign), sigschemes = mutableListOf(SignatureScheme.EcdsaNistp256Sha256), canames = mutableListOf(DistinguishedName.from(mutableListOf<UByte>(1u, 2u, 3u))))

    private fun sampleCertificateRequestPayloadTls13(): CertificateRequestPayloadTls13 = CertificateRequestPayloadTls13(context = PayloadU8.new(mutableListOf<UByte>(1u, 2u, 3u)), extensions = CertificateRequestExtensions(signatureAlgorithms = mutableListOf(SignatureScheme.EcdsaNistp256Sha256), authorityNames = mutableListOf(DistinguishedName.from(mutableListOf<UByte>(1u, 2u, 3u))), certificateCompressionAlgorithms = mutableListOf(CertificateCompressionAlgorithm.Zlib)))

    private fun sampleNewSessionTicketPayload(): NewSessionTicketPayload = NewSessionTicketPayload(lifetimeHint = 1234u, ticket = PayloadU16.new(mutableListOf<UByte>(1u, 2u, 3u)))

    private fun sampleNewSessionTicketPayloadTls13(): NewSessionTicketPayloadTls13 = NewSessionTicketPayloadTls13(lifetime = 123u, ageAdd = 1234u, nonce = PayloadU8.new(mutableListOf<UByte>(1u, 2u, 3u)), ticket = PayloadU16.new(mutableListOf<UByte>(4u, 5u, 6u)), extensions = NewSessionTicketExtensions(maxEarlyDataSize = 1234u))

    private fun sampleEncryptedExtensions(): ServerExtensions = sampleServerHelloPayload().extensions

    private fun sampleCertificateStatus(): CertificateStatus = CertificateStatus(ocspResponse = PayloadU24(Payload.new(mutableListOf<UByte>(1u, 2u, 3u))))

    private fun List<UByte>.endsWith(suffix: List<UByte>): Boolean = takeLast(suffix.size) == suffix
}
