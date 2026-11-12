// port-lint: tests tls13/key_schedule.rs
package io.github.kotlinmania.rustls.tls13.keyschedule

import io.github.kotlinmania.rustls.crypto.ring.hash.SHA256
import io.github.kotlinmania.rustls.crypto.ring.hash.SHA384
import io.github.kotlinmania.rustls.msgs.enums.HashAlgorithm
import kotlin.test.Test

class KeyScheduleTest {
    @Test fun emptyHash() {
        val sha256 = SHA256
        val sha384 = SHA384
        check(sha256.start().finish().asRef() == HashAlgorithm.Sha256.hashForEmptyInput()!!.asRef())
        check(sha384.start().finish().asRef() == HashAlgorithm.Sha384.hashForEmptyInput()!!.asRef())
        // A theoretical example of unsupported hash.
        check(HashAlgorithm.Sha1.hashForEmptyInput() == null)
    }
    // The full test_vectors case requires key-schedule typestates and concrete AEAD suite registrations.
}
