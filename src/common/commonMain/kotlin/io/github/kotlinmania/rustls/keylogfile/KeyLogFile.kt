// port-lint: source key_log_file.rs
package io.github.kotlinmania.rustls.keylogfile

import io.github.kotlinmania.rustlang.core.error.Error
import io.github.kotlinmania.rustlang.core.fmt.DebugStruct
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.std.sync.nonpoison.mutex.Mutex
import io.github.kotlinmania.rustls.keylog.KeyLog
import io.github.kotlinmania.rustls.warn

// Internal mutable state for KeyLogFile
public open class KeyLogFileInner(
    public var file: File?,
    public var buf: MutableList<UByte>,
) {
    public open fun tryWrite(label: String, clientRandom: List<UByte>, secret: List<UByte>): Result<Unit, Error> {
        val file = this.file ?: return Result.Ok<Unit, Error>(Unit)
        this.buf.truncate(0)
        this.buf.append("$label ")
        for (b in clientRandom) {
            this.buf.append("$b")
        }
        this.buf.append(" ")
        for (b1 in secret) {
            this.buf.append("$b")
        }
        this.buf.appendLine()
        return file.writeAll(this.buf)
    }

    public open fun fmt(f: Formatter) {
        DebugStruct(f, "KeyLogFileInner").field("file", this.file).finish()
    }

    public companion object {
        public fun new(variable: OsString?): KeyLogFileInner {
            val path = variable ?: return KeyLogFileInner(file = null, buf = mutableListOf())
            val file =
                run {
                    val matchVal = OpenOptions.new().append(true).create(true).open(path)
                    when (matchVal) { is Result.Ok<*, *> -> {
                        val f = matchVal.okValue()
                        f
                    }; is Result.Err<*, *> -> {
                        val e = matchVal.errValue()
                        warn("unable to create key log file {path:?}: {e}")
                        null
                    } }
                }
            return KeyLogFileInner(file = file, buf = mutableListOf())
        }
    }
}

/**
 * [KeyLog] implementation that opens a file whose name is
 * given by the `SSLKEYLOGFILE` environment variable, and writes
 * keys into it.
 *
 * If `SSLKEYLOGFILE` is not set, this does nothing.
 *
 * If such a file cannot be opened, or cannot be written then
 * this does nothing but logs errors at warning-level.
 */
public open class KeyLogFile internal constructor(
    valueCtorArg: Mutex<KeyLogFileInner>,
) : KeyLog {
    public var value: Mutex<KeyLogFileInner> = valueCtorArg
        internal set

    public var field0: Mutex<KeyLogFileInner>
        get() = value
        set(v) {
            value = v
        }

    public override fun log(label: String, clientRandom: List<UByte>, secret: List<UByte>) {
        run {
            val matchVal = this.value.lock().unwrap().tryWrite(label, clientRandom, secret)
            when (matchVal) { is Result.Ok<*, *> -> {}; is Result.Err<*, *> -> {
                val e = matchVal.errValue()
                warn("error writing to key log file: {e}")
            } }
        }
    }

    public open fun fmt(f: Formatter) {
        run {
            val matchVal = this.value.tryLock()
            when (matchVal) { is Result.Ok<*, *> -> {
                val keyLogFile = matchVal.okValue()
                f.append("$keyLogFile")
            }; is Result.Err<*, *> -> {
                f.append("KeyLogFile { <locked> }")
            } }
        }
    }

    public companion object {
        public operator fun invoke(
            value: Mutex<KeyLogFileInner>,
        ): KeyLogFile = KeyLogFile(
            valueCtorArg = value,
        )

        /**
         * Makes a new `KeyLogFile`.  The environment variable is
         * inspected and the named file is opened during this call.
         */
        public fun new(): KeyLogFile {
            val variable = varOs("SSLKEYLOGFILE")
            return KeyLogFile(Mutex.new(KeyLogFileInner.new(variable)))
        }
    }
}
