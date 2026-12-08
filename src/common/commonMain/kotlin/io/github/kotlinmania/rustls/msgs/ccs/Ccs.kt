// port-lint: source msgs/ccs.rs
package io.github.kotlinmania.rustls.msgs.ccs

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.error.InvalidMessage
import io.github.kotlinmania.rustls.msgs.codec.Codec
import io.github.kotlinmania.rustls.msgs.codec.Reader

public open class ChangeCipherSpecPayload : Codec<ChangeCipherSpecPayload> {
    public override fun encode(bytes: MutableList<UByte>) {
        1u.toUByte().encode(bytes)
    }

    public companion object {
        public fun read(r: Reader): Result<ChangeCipherSpecPayload, InvalidMessage> {
            val typ = when (val tryResult = UByte.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ChangeCipherSpecPayload, InvalidMessage>(tryResult.errValue()) }
            if (typ != 1) {
                return Result.Err<ChangeCipherSpecPayload, InvalidMessage>(InvalidMessage.InvalidCcs)
            }
            return r.expectEmpty("ChangeCipherSpecPayload").map({ ChangeCipherSpecPayload() })
        }
    }
}
