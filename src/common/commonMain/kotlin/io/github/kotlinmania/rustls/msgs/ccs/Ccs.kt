// port-lint: source msgs/ccs.rs
package io.github.kotlinmania.rustls.msgs.ccs

import io.github.kotlinmania.rustls.InvalidMessage
import io.github.kotlinmania.rustls.msgs.codec.Codec
import io.github.kotlinmania.rustls.msgs.codec.CodecReader
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.codec.codecUByte
import io.github.kotlinmania.rustls.msgs.codec.encode

public class ChangeCipherSpecPayload : Codec {
    public override fun toString(): String = "ChangeCipherSpecPayload"

    public override fun encode(bytes: MutableList<UByte>) {
        1u.toUByte().encode(bytes)
    }

    public companion object : CodecReader<ChangeCipherSpecPayload> {
        public override fun read(r: Reader): Result<ChangeCipherSpecPayload> {
            val typ = codecUByte(r).getOrElse { return Result.failure(it) }
            if (typ != 1u.toUByte()) {
                return Result.failure(InvalidMessage.InvalidCcs)
            }
            return r.expectEmpty("ChangeCipherSpecPayload").map({ ChangeCipherSpecPayload() })
        }
    }
}
