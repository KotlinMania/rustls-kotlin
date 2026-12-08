// port-lint: source crypto/ring/hash.rs
package io.github.kotlinmania.rustls.crypto.ring.hash

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustls.crypto.hash.Output
import io.github.kotlinmania.rustls.crypto.ring.Algorithm
import io.github.kotlinmania.rustls.crypto.ring.Digest
import io.github.kotlinmania.rustls.msgs.enums.HashAlgorithm

public var SHA256: Hash = Hash(SHA256, HashAlgorithm.Sha256)

public var SHA384: Hash = Hash(SHA384, HashAlgorithm.Sha384)

public open class Hash(
    public var field0: Algorithm,
    public var field1: HashAlgorithm,
) : io.github.kotlinmania.rustls.crypto.hash.Hash {
    public override fun start(): io.github.kotlinmania.rustls.crypto.hash.Context = Context(Context.new(this.field0))

    public override fun hashCode(): Int {
        var bytes = 0
        val ctx = Context.new(this.field0)
        ctx.update(bytes)
        convert(ctx.finish())
        return bytes
    }

    public override fun outputLen(): Int = this.field0.outputLen()

    public override fun algorithm(): HashAlgorithm = this.field1

    public override fun fips(): Boolean = io.github.kotlinmania.rustls.crypto.ring.fips()

    public companion object
}

public open class Context(
    public var value: Context,
) : io.github.kotlinmania.rustls.crypto.hash.Context {
    public var field0: Context
        get() = value
        set(v) {
            value = v
        }

    public override fun forkFinish(): Output = convert(this.value.clone().finish())

    public override fun fork(): io.github.kotlinmania.rustls.crypto.hash.Context = Context(this.value.clone())

    public override fun finish(): Output = convert(this.value.finish())

    public override fun update(data: List<UByte>) {
        this.value.update(data)
    }

    public companion object
}

public fun convert(value: Digest): Output = Output.new(value.asRef())
