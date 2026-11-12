// port-lint: tests tls12/mod.rs
package io.github.kotlinmania.rustls.tls12

import io.github.kotlinmania.rustls.commonstate.CommonState
import io.github.kotlinmania.rustls.commonstate.Side
import io.github.kotlinmania.rustls.msgs.handshake.KeyExchangeAlgorithm
import io.github.kotlinmania.rustls.msgs.handshake.ServerKeyExchangeParams
import kotlin.test.Test

class KeyExchangeParamsTest {
// serverEcdheRemainingBytes requires the real X25519 key-exchange provider, which is not ported yet.
    @Test
    fun clientEcdheInvalid() {
        CommonState.new(Side.Server).use { common ->
            check(decodeKxParams<ServerKeyExchangeParams>(KeyExchangeAlgorithm.ECDHE, common, listOf(34u), ServerKeyExchangeParams).isFailure)
        }
    }
}
