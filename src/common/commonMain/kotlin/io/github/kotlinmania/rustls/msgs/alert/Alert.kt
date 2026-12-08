// port-lint: source msgs/alert.rs
package io.github.kotlinmania.rustls.msgs.alert

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.error.InvalidMessage
import io.github.kotlinmania.rustls.msgs.codec.Codec
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.enums.AlertLevel

public open class AlertMessagePayload(
    public var level: AlertLevel,
    public var description: AlertDescription,
) : Codec<AlertMessagePayload> {
    public override fun encode(bytes: MutableList<UByte>) {
        this.level.encode(bytes)
        this.description.encode(bytes)
    }

    public companion object {
        public fun read(r: Reader): Result<AlertMessagePayload, InvalidMessage> {
            val level = when (val tryResult = AlertLevel.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<AlertMessagePayload, InvalidMessage>(tryResult.errValue()) }
            val description = when (val tryResult = AlertDescription.read(r)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<AlertMessagePayload, InvalidMessage>(tryResult.errValue()) }
            return r.expectEmpty("AlertMessagePayload").map({ AlertMessagePayload(level = level, description = description) })
        }
    }
}
