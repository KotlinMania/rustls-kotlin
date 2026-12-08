package io.github.kotlinmania.rustls.tls12

import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.msgs.handshake.KeyExchangeAlgorithm
import io.github.kotlinmania.rustls.msgs.handshake.ServerEcdhParams
import io.github.kotlinmania.rustls.msgs.handshake.ServerKeyExchangeParams
import io.github.kotlinmania.rustls.provider.kxgroup.X25519

public class Tls12InlineTests {
    @kotlin.test.Test
    public fun serverEcdheRemainingBytes() {
        val key = X25519.start().unwrap()
        val serverParams = ServerEcdhParams.new(key)
        val serverBuf = mutableListOf()
        serverParams.encode(serverBuf)
        serverBuf.add(34)
        val common = CommonState.new(Side.Client)
        check(decodeKxParams<ServerKeyExchangeParams>(KeyExchangeAlgorithm.Ecdhe, common, serverBuf).isErr())
    }

    @kotlin.test.Test
    public fun clientEcdheInvalid() {
        val common = CommonState.new(Side.Server)
        check(decodeKxParams<ServerKeyExchangeParams>(KeyExchangeAlgorithm.Ecdhe, common, listOf(34u.toUByte())).isErr())
    }
}
