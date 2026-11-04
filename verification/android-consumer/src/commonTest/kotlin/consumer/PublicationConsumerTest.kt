package consumer

import io.github.kotlinmania.rustls.CertificateError
import io.github.kotlinmania.rustls.enums.ProtocolVersion
import io.github.kotlinmania.rustls.msgs.alert.AlertMessagePayload
import io.github.kotlinmania.rustlspkitypes.UnixTime
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

class PublicationConsumerTest {
    @Test
    fun publishedProtocolOrdinals() {
        assertEquals(ProtocolVersion.Tlsv13, negotiatedVersion())
        assertEquals("TLSv1_3", negotiatedVersion().asStr())
    }

    @Test
    fun publishedAlertCodec() {
        val alert = fatalHandshakeAlert()
        assertEquals(listOf(2u.toUByte(), 40u.toUByte()), alert.getEncoding())
        val decoded = AlertMessagePayload.readBytes(alert.getEncoding()).getOrThrow()
        assertEquals(alert.level, decoded.level)
        assertEquals(alert.description, decoded.description)
    }

    @Test
    fun publishedPkiSignatureDependency() {
        val now = UnixTime.sinceUnixEpoch(100uL)
        val expiration = UnixTime.sinceUnixEpoch(50uL)
        val error = assertIs<CertificateError.ExpiredContext>(expiredCertificate(now, expiration))
        assertEquals(now, error.time)
        assertEquals(expiration, error.notAfter)
    }
}
