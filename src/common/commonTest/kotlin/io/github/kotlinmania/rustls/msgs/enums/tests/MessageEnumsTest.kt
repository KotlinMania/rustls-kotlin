// port-lint: tests src/msgs/enums.rs
package io.github.kotlinmania.rustls.msgs.enums.tests

import io.github.kotlinmania.rustls.msgs.codec.Codec
import io.github.kotlinmania.rustls.msgs.codec.CodecReader
import io.github.kotlinmania.rustls.msgs.codec.encode
import io.github.kotlinmania.rustls.msgs.enums.AlertLevel
import io.github.kotlinmania.rustls.msgs.enums.CertificateStatusType
import io.github.kotlinmania.rustls.msgs.enums.ClientCertificateType
import io.github.kotlinmania.rustls.msgs.enums.Compression
import io.github.kotlinmania.rustls.msgs.enums.ECCurveType
import io.github.kotlinmania.rustls.msgs.enums.ECPointFormat
import io.github.kotlinmania.rustls.msgs.enums.ExtensionType
import io.github.kotlinmania.rustls.msgs.enums.HashAlgorithm
import io.github.kotlinmania.rustls.msgs.enums.HeartbeatMessageType
import io.github.kotlinmania.rustls.msgs.enums.HeartbeatMode
import io.github.kotlinmania.rustls.msgs.enums.KeyUpdateRequest
import io.github.kotlinmania.rustls.msgs.enums.NamedCurve
import io.github.kotlinmania.rustls.msgs.enums.NamedGroup
import io.github.kotlinmania.rustls.msgs.enums.PskKeyExchangeMode
import io.github.kotlinmania.rustls.msgs.enums.ServerNameType
import kotlin.test.Test

class MessageEnumsTest {
    @Test
    public fun testEnums() {
        testEnum8<HashAlgorithm>(HashAlgorithm.None, HashAlgorithm.Sha512, HashAlgorithm)
        testEnum8<ClientCertificateType>(ClientCertificateType.RSASign, ClientCertificateType.ECDSAFixedECDH, ClientCertificateType)
        testEnum8<Compression>(Compression.Null, Compression.Lsz, Compression)
        testEnum8<AlertLevel>(AlertLevel.Warning, AlertLevel.Fatal, AlertLevel)
        testEnum8<HeartbeatMessageType>(HeartbeatMessageType.Request, HeartbeatMessageType.Response, HeartbeatMessageType)
        testEnum16<ExtensionType>(ExtensionType.ServerName, ExtensionType.RenegotiationInfo, ExtensionType)
        testEnum8<ServerNameType>(ServerNameType.HostName, ServerNameType.HostName, ServerNameType)
        testEnum16<NamedCurve>(NamedCurve.Sect163k1, NamedCurve.ArbitraryExplicitChar2Curves, NamedCurve)
        testEnum16<NamedGroup>(NamedGroup.Secp256r1, NamedGroup.Ffdhe8192, NamedGroup)
        testEnum8<ECPointFormat>(ECPointFormat.Uncompressed, ECPointFormat.ANSIX962CompressedChar2, ECPointFormat)
        testEnum8<HeartbeatMode>(HeartbeatMode.PeerAllowedToSend, HeartbeatMode.PeerNotAllowedToSend, HeartbeatMode)
        testEnum8<ECCurveType>(ECCurveType.ExplicitPrime, ECCurveType.NamedCurve, ECCurveType)
        testEnum8<PskKeyExchangeMode>(PskKeyExchangeMode.PskKe, PskKeyExchangeMode.PskDheKe, PskKeyExchangeMode)
        testEnum8<KeyUpdateRequest>(KeyUpdateRequest.UpdateNotRequested, KeyUpdateRequest.UpdateRequested, KeyUpdateRequest)
        testEnum8<CertificateStatusType>(CertificateStatusType.Ocsp, CertificateStatusType.Ocsp, CertificateStatusType)
    }
}

internal fun <T : Codec> testEnum8(first: T, last: T, decoder: CodecReader<T>) {
    val firstV = get8(first)
    val lastV = get8(last)
    for (value in firstV.toInt() until lastV.toInt() + 1) {
        val buf = mutableListOf<UByte>()
        value.toUByte().encode(buf)
        check(buf.size == 1)
        val t = decoder.readBytes(buf).getOrThrow()
        check(value.toUByte() == get8(t))
    }
}

internal fun <T : Codec> testEnum16(first: T, last: T, decoder: CodecReader<T>) {
    val firstV = get16(first)
    val lastV = get16(last)
    for (value in firstV.toInt() until lastV.toInt() + 1) {
        val buf = mutableListOf<UByte>()
        value.toUShort().encode(buf)
        check(buf.size == 2)
        val t = decoder.readBytes(buf).getOrThrow()
        check(value.toUShort() == get16(t))
    }
}

private fun <T : Codec> get8(enumValue: T): UByte {
    val enc = enumValue.getEncoding()
    check(enc.size == 1)
    return enc[0]
}

private fun <T : Codec> get16(enumValue: T): UShort {
    val enc = enumValue.getEncoding()
    check(enc.size == 2)
    return ((enc[0].toUInt() shr 8) or enc[1].toUInt()).toUShort()
}
