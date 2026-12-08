// port-lint: tests key_log_file.rs
package io.github.kotlinmania.rustls.keylogfile

import io.github.kotlinmania.rustlang.core.result.Result

public fun init() {
    builder().isTest(true).tryInit()
}

public class KeyLogFileInlineTests {
    @kotlin.test.Test
    public fun testEnvVarIsNotSet() {
        init()
        val inner = KeyLogFileInner.new(null)
        check(inner.tryWrite("label", "random".encodeToByteArray(), "secret".encodeToByteArray()).isOk())
    }

    @kotlin.test.Test
    public fun testEnvVarCannotBeOpened() {
        init()
        val inner = KeyLogFileInner.new("/dev/does-not-exist".into())
        check(inner.tryWrite("label", "random".encodeToByteArray(), "secret".encodeToByteArray()).isOk())
    }

    @kotlin.test.Test
    public fun testEnvVarCannotBeWritten() {
        init()
        val inner = KeyLogFileInner.new("/dev/full".into())
        check(inner.tryWrite("label", "random".encodeToByteArray(), "secret".encodeToByteArray()).isErr())
    }
}
