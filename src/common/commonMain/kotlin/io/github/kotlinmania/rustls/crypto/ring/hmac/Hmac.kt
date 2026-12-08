// port-lint: source crypto/ring/hmac.rs
package io.github.kotlinmania.rustls.crypto.ring.hmac

import io.github.kotlinmania.rustls.crypto.hmac.Tag

public var HMAC_SHA256: Hmac = Hmac(HMAC_SHA256)

public var HMAC_SHA384: Hmac = Hmac(HMAC_SHA384)

// Only used for TLS 1.2 prf test, and aws-lc-rs HPKE suites.
public var HMAC_SHA512: Hmac = Hmac(HMAC_SHA512)

public open class Hmac(
    public var value: Algorithm,
) : io.github.kotlinmania.rustls.crypto.hmac.Hmac {
    public var field0: Algorithm
        get() = value
        set(v) {
            value = v
        }

    public override fun withKey(key: List<UByte>): io.github.kotlinmania.rustls.crypto.hmac.Key = Key(Key.new(this.value, key))

    public override fun hashOutputLen(): Int = this.value.digestAlgorithm().outputLen()

    public override fun fips(): Boolean = io.github.kotlinmania.rustls.crypto.ring.fips()

    public companion object
}

public open class Key(
    public var value: Key,
) : io.github.kotlinmania.rustls.crypto.hmac.Key {
    public var field0: Key
        get() = value
        set(v) {
            value = v
        }

    public override fun signConcat(first: List<UByte>, middle: List<List<UByte>>, last: List<UByte>): Tag {
        val ctx = Context.withKey(this.value)
        ctx.update(first)
        for (d in middle) {
            ctx.update(d)
        }
        ctx.update(last)
        return Tag.new(ctx.sign().asRef())
    }

    public override fun tagLen(): Int = this.value.algorithm().digestAlgorithm().outputLen()

    public companion object
}
