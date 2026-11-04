import Testing
import Rustls

@Suite("Rustls protocol enums")
struct RustlsExportTests {
    @Test("The upstream content-type byte range is represented by known values")
    func contentTypes() {
        for raw in UInt8(20)...UInt8(24) {
            let value = enums.ContentType.Companion.shared.from(x: raw)
            #expect(value.asStr() != nil)
        }
        #expect(enums.ContentType.Companion.shared.from(x: 255).asStr() == nil)
    }

    @Test("Source protocol ordinals preserve their names and unknown values")
    func protocolOrdinals() {
        #expect(enums.AlertDescription.Companion.shared.from(x: 40).asStr() == "HandshakeFailure")
        #expect(ExportedKotlinPackages.io.github.kotlinmania.rustls.msgs.enums.AlertLevel.Companion.shared.from(x: 2).asStr() == "Fatal")
        #expect(enums.ProtocolVersion.Companion.shared.from(x: 0x0304).asStr() == "TLSv1_3")
        #expect(enums.ProtocolVersion.Companion.shared.from(x: 0xfefe).asStr() == nil)
    }
}
