// port-lint: tests msgs/enums.rs
package io.github.kotlinmania.rustls.msgs.enums

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustls.error.InvalidMessage
import io.github.kotlinmania.rustls.msgs.codec.Codec

public fun <T : Codec<T>> testEnum8(first: T, last: T, readBytesTFn: (List<UByte>) -> Result<T, InvalidMessage>) {
    val firstV = get8(first)
    val lastV = get8(last)
    for (value in firstV until lastV + 1) {
        val buf = mutableListOf()
        value.encode(buf)
        check(buf.size == 1)
        val t = readBytesTFn(buf).unwrap()
        check(value == get8(t))
    }
}

public fun <T : Codec<T>> testEnum16(first: T, last: T, readBytesTFn: (List<UByte>) -> Result<T, InvalidMessage>) {
    val firstV = get16(first)
    val lastV = get16(last)
    for (value in firstV until lastV + 1) {
        val buf = mutableListOf()
        value.encode(buf)
        check(buf.size == 2)
        val t = readBytesTFn(buf).unwrap()
        check(value == get16(t))
    }
}

public fun <T : Codec<T>> get8(enumValue: T): UByte {
    val enc = enumValue.getEncoding()
    check(enc.len() == 1)
    return enc[0]
}

public fun <T : Codec<T>> get16(enumValue: T): UShort {
    val enc = enumValue.getEncoding()
    check(enc.len() == 2)
    return (((enc[0].toUShort()).toUInt() shr 8).toUShort()) or (enc[1].toUShort())
}

public class EnumsInlineTests {
    @kotlin.test.Test
    public fun testEnums() {
        testEnum8<HashAlgorithm>(HashAlgorithm.None, HashAlgorithm.Sha512)
        testEnum8<ClientCertificateType>(ClientCertificateType.RSASign, ClientCertificateType.ECDSAFixedECDH)
        testEnum8<Compression>(Compression.Null, Compression.Lsz)
        testEnum8<AlertLevel>(AlertLevel.Warning, AlertLevel.Fatal)
        testEnum8<HeartbeatMessageType>(HeartbeatMessageType.Request, HeartbeatMessageType.Response)
        testEnum16<ExtensionType>(ExtensionType.ServerName, ExtensionType.RenegotiationInfo)
        testEnum8<ServerNameType>(ServerNameType.HostName, ServerNameType.HostName)
        testEnum16<NamedCurve>(NamedCurve.Sect163k1, NamedCurve.ArbitraryExplicitChar2Curves)
        testEnum16<NamedGroup>(NamedGroup.Secp256r1, NamedGroup.Ffdhe8192)
        testEnum8<ECPointFormat>(ECPointFormat.Uncompressed, ECPointFormat.ANSIX962CompressedChar2)
        testEnum8<HeartbeatMode>(HeartbeatMode.PeerAllowedToSend, HeartbeatMode.PeerNotAllowedToSend)
        testEnum8<ECCurveType>(ECCurveType.ExplicitPrime, ECCurveType.NamedCurve)
        testEnum8<PskKeyExchangeMode>(PskKeyExchangeMode.PskKe, PskKeyExchangeMode.PskDheKe)
        testEnum8<KeyUpdateRequest>(KeyUpdateRequest.UpdateNotRequested, KeyUpdateRequest.UpdateRequested)
        testEnum8<CertificateStatusType>(CertificateStatusType.Ocsp, CertificateStatusType.Ocsp)
    }
}
