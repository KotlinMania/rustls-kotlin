// port-lint: source msgs/alert.rs
package io.github.kotlinmania.rustls.msgs.alert

import io.github.kotlinmania.rustls.enums.AlertDescription
import io.github.kotlinmania.rustls.msgs.codec.Codec
import io.github.kotlinmania.rustls.msgs.codec.CodecReader
import io.github.kotlinmania.rustls.msgs.codec.Reader
import io.github.kotlinmania.rustls.msgs.enums.AlertLevel

public class AlertMessagePayload(
    public var level: AlertLevel,
    public var description: AlertDescription,
) : Codec {
    override fun toString(): String = StringBuilder().also { fmt(it) }.toString()

    public fun fmt(f: StringBuilder) {
        f
            .append("AlertMessagePayload { level: ")
            .append(level)
            .append(", description: ")
            .append(description)
            .append(" }")
    }

    public override fun encode(bytes: MutableList<UByte>) {
        this.level.encode(bytes)
        this.description.encode(bytes)
    }

    public companion object : CodecReader<AlertMessagePayload> {
        public override fun read(r: Reader): Result<AlertMessagePayload> {
            val level = AlertLevel.read(r).getOrElse { return Result.failure(it) }
            val description = AlertDescription.read(r).getOrElse { return Result.failure(it) }
            return r.expectEmpty("AlertMessagePayload").map({ AlertMessagePayload(level = level, description = description) })
        }
    }
}
