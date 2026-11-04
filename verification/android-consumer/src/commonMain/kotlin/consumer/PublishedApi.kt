package consumer

import io.github.kotlinmania.rustls.CertificateError
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.alert.AlertMessagePayload
import io.github.kotlinmania.rustls.msgs.enums.AlertLevel
import io.github.kotlinmania.rustlspkitypes.UnixTime

fun negotiatedVersion(): ProtocolVersion = ProtocolVersion.from(0x0304u)

fun fatalHandshakeAlert(): AlertMessagePayload =
    AlertMessagePayload(AlertLevel.Fatal, AlertDescription.HandshakeFailure)

// UnixTime must resolve through Rustls's published public dependency metadata.
fun expiredCertificate(time: UnixTime, notAfter: UnixTime): CertificateError =
    CertificateError.ExpiredContext(time, notAfter)
