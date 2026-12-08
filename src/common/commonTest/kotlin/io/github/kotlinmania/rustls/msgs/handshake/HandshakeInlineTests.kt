// port-lint: tests msgs/handshake.rs
package io.github.kotlinmania.rustls.msgs.handshake

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.msgs.base.Payload
import io.github.kotlinmania.rustls.msgs.base.PayloadU16
import io.github.kotlinmania.rustls.msgs.enums.ExtensionType
import io.github.kotlinmania.rustls.msgs.enums.HpkeAead
import io.github.kotlinmania.rustls.msgs.enums.HpkeKdf
import io.github.kotlinmania.rustls.msgs.enums.HpkeKem
import io.github.kotlinmania.rustls.msgs.handshake.HandshakePayload.*
import io.github.kotlinmania.rustls.msgs.handshake.KeyExchangeAlgorithm.*

public fun configTemplate(): EchConfigContents = EchConfigContents(keyConfig = HpkeKeyConfig(configId = 0u.toUByte(), kemId = HpkeKem.DhkemP256HkdfSha256, publicKey = PayloadU16.new("xxx".encodeToByteArray().into()), symmetricCipherSuites = mutableListOf(HpkeSymmetricCipherSuite(kdfId = HpkeKdf.HkdfSha256, aeadId = HpkeAead.Aes128Gcm))), maximumNameLength = 0u.toUByte(), publicName = DnsName.tryFrom("example.com").unwrap(), extensions = mutableListOf())

public class HandshakeInlineTests {
    @kotlin.test.Test
    public fun testEchConfigDupeExts() {
        val unknownExt = EchConfigExtension.Unknown(UnknownExtension(typ = ExtensionType.Unknown(0x42), payload = Payload.new(mutableListOf(0x42))))
        val config = configTemplate()
        config.extensions.push(unknownExt.clone())
        config.extensions.push(unknownExt)
        check(config.hasDuplicateExtension())
        check(!config.hasUnknownMandatoryExtension())
    }

    @kotlin.test.Test
    public fun testEchConfigMandatoryExts() {
        val mandatoryUnknownExt = EchConfigExtension.Unknown(UnknownExtension(typ = ExtensionType.Unknown(0x42 or 0x8000), payload = Payload.new(mutableListOf(0x42))))
        val config = configTemplate()
        config.extensions.push(mandatoryUnknownExt)
        check(!config.hasDuplicateExtension())
        check(config.hasUnknownMandatoryExtension())
    }
}
