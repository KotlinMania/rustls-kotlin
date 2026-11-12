// port-lint: tests msgs/handshake.rs
package io.github.kotlinmania.rustls.msgs.handshake
import io.github.kotlinmania.rustls.msgs.base.NonEmptyPayloadU16
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.enums.ExtensionType
import io.github.kotlinmania.rustls.msgs.enums.HpkeAead
import io.github.kotlinmania.rustls.msgs.enums.HpkeKdf
import io.github.kotlinmania.rustls.msgs.enums.HpkeKem
import io.github.kotlinmania.rustlspkitypes.DnsName
import kotlin.test.Test
class EchConfigTest {
    @Test
    public fun testEchConfigDupeExts() {
        val unknownExt = EchConfigExtension.Unknown(UnknownExtension(typ = ExtensionType.Unknown(0x42u), payload = Payload.new(mutableListOf<UByte>(0x42u))))
        val config = configTemplate()
        config.extensions = config.extensions + (unknownExt.clone())
        config.extensions = config.extensions + (unknownExt)
        check(config.hasDuplicateExtension())
        check(!config.hasUnknownMandatoryExtension())
    }

    @Test
    public fun testEchConfigMandatoryExts() {
        val mandatoryUnknownExt = EchConfigExtension.Unknown(UnknownExtension(typ = ExtensionType.Unknown((0x42 or 0x8000).toUShort()), payload = Payload.new(mutableListOf<UByte>(0x42u))))
        val config = configTemplate()
        config.extensions = config.extensions + (mandatoryUnknownExt)
        check(!config.hasDuplicateExtension())
        check(config.hasUnknownMandatoryExtension())
    }

    public fun configTemplate(): EchConfigContents = EchConfigContents(keyConfig = HpkeKeyConfig(configId = 0u, kemId = HpkeKem.DhkemP256HkdfSha256, publicKey = NonEmptyPayloadU16.new(listOf<UByte>(120u, 120u, 120u)), symmetricCipherSuites = mutableListOf(HpkeSymmetricCipherSuite(kdfId = HpkeKdf.HkdfSha256, aeadId = HpkeAead.Aes128Gcm))), maximumNameLength = 0u, publicName = DnsName.tryFrom("example.com").getOrThrow(), extensions = mutableListOf())
}
