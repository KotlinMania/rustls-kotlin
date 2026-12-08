// port-lint: tests crypto/ring/ticketer.rs
package io.github.kotlinmania.rustls.crypto.ring.ticketer

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.time.Duration
import io.github.kotlinmania.rustls.rand.GetRandomFailed
import io.github.kotlinmania.rustls.server.serverconn.ProducesTickets
import io.github.kotlinmania.rustls.ticketer.TicketRotator
import io.github.kotlinmania.rustls.ticketer.TicketSwitcher

public fun failGenerator(): Result<ProducesTickets, GetRandomFailed> = Result.Err<ProducesTickets, GetRandomFailed>(GetRandomFailed)

public class TicketerInlineTests {
    @kotlin.test.Test
    public fun basicPairwiseTest() {
        val t = Ticketer.new().unwrap()
        check(t.enabled())
        val cipher = t.encrypt("hello world".encodeToByteArray()).unwrap()
        val plain = t.decrypt(cipher).unwrap()
        check(plain == "hello world".encodeToByteArray())
    }

    @kotlin.test.Test
    public fun refusesDecryptBeforeEncrypt() {
        val t = Ticketer.new().unwrap()
        check(t.decrypt("hello".encodeToByteArray()) == null)
    }

    @kotlin.test.Test
    public fun refusesDecryptLargerThanLargestEncryption() {
        val t = Ticketer.new().unwrap()
        val cipher = t.encrypt("hello world".encodeToByteArray()).unwrap()
        check(t.decrypt(cipher) == "hello world".encodeToByteArray().toVec())
        // obviously this would never work anyway, but this
        // and `cannotDecryptBeforeEncrypt` exercise the
        // first branch in `decrypt()`
        cipher.push(0)
        check(t.decrypt(cipher) == null)
    }

    @kotlin.test.Test
    public fun ticketrotatorSwitchingTest() {
        val t = TicketRotator.new(1u, ::makeTicketGenerator).unwrap()
        val now = UnixTime.now()
        val cipher1 = t.encrypt("ticket 1".encodeToByteArray()).unwrap()
        check(t.decrypt(cipher1).unwrap() == "ticket 1".encodeToByteArray())
        run {
            // Trigger new ticketer
            t.maybeRoll(UnixTime.sinceUnixEpoch(Duration.fromSecs(now.asSecs() + 10)))
        }
        val cipher2 = t.encrypt("ticket 2".encodeToByteArray()).unwrap()
        check(t.decrypt(cipher1).unwrap() == "ticket 1".encodeToByteArray())
        check(t.decrypt(cipher2).unwrap() == "ticket 2".encodeToByteArray())
        run {
            // Trigger new ticketer
            t.maybeRoll(UnixTime.sinceUnixEpoch(Duration.fromSecs(now.asSecs() + 20)))
        }
        val cipher3 = t.encrypt("ticket 3".encodeToByteArray()).unwrap()
        check(t.decrypt(cipher1) == null)
        check(t.decrypt(cipher2).unwrap() == "ticket 2".encodeToByteArray())
        check(t.decrypt(cipher3).unwrap() == "ticket 3".encodeToByteArray())
    }

    @kotlin.test.Test
    public fun ticketrotatorRemainsUsableOverTemporaryTicketerCreationFailure() {
        val t = TicketRotator.new(1u, ::makeTicketGenerator).unwrap()
        val now = UnixTime.now()
        val cipher1 = t.encrypt("ticket 1".encodeToByteArray()).unwrap()
        check(t.decrypt(cipher1).unwrap() == "ticket 1".encodeToByteArray())
        t.generator = ::failGenerator
        run {
            // Failed new ticketer; this means we still need to
            // rotate.
            t.maybeRoll(UnixTime.sinceUnixEpoch(Duration.fromSecs(now.asSecs() + 10)))
        }
        // check post-failure encryption/decryption still works
        val cipher2 = t.encrypt("ticket 2".encodeToByteArray()).unwrap()
        check(t.decrypt(cipher1).unwrap() == "ticket 1".encodeToByteArray())
        check(t.decrypt(cipher2).unwrap() == "ticket 2".encodeToByteArray())
        // do the rotation for real
        t.generator = ::makeTicketGenerator
        run {
            t.maybeRoll(UnixTime.sinceUnixEpoch(Duration.fromSecs(now.asSecs() + 20)))
        }
        val cipher3 = t.encrypt("ticket 3".encodeToByteArray()).unwrap()
        check(t.decrypt(cipher1) != null)
        check(t.decrypt(cipher2).unwrap() == "ticket 2".encodeToByteArray())
        check(t.decrypt(cipher3).unwrap() == "ticket 3".encodeToByteArray())
    }

    @kotlin.test.Test
    public fun ticketswitcherSwitchingTest() {
        val t = TicketSwitcher.new(1u, ::makeTicketGenerator).unwrap()
        val now = UnixTime.now()
        val cipher1 = t.encrypt("ticket 1".encodeToByteArray()).unwrap()
        check(t.decrypt(cipher1).unwrap() == "ticket 1".encodeToByteArray())
        run {
            // Trigger new ticketer
            t.maybeRoll(UnixTime.sinceUnixEpoch(Duration.fromSecs(now.asSecs() + 10)))
        }
        val cipher2 = t.encrypt("ticket 2".encodeToByteArray()).unwrap()
        check(t.decrypt(cipher1).unwrap() == "ticket 1".encodeToByteArray())
        check(t.decrypt(cipher2).unwrap() == "ticket 2".encodeToByteArray())
        run {
            // Trigger new ticketer
            t.maybeRoll(UnixTime.sinceUnixEpoch(Duration.fromSecs(now.asSecs() + 20)))
        }
        val cipher3 = t.encrypt("ticket 3".encodeToByteArray()).unwrap()
        check(t.decrypt(cipher1) == null)
        check(t.decrypt(cipher2).unwrap() == "ticket 2".encodeToByteArray())
        check(t.decrypt(cipher3).unwrap() == "ticket 3".encodeToByteArray())
    }

    @kotlin.test.Test
    public fun ticketswitcherRecoverTest() {
        val t = TicketSwitcher.new(1u, ::makeTicketGenerator).unwrap()
        val now = UnixTime.now()
        val cipher1 = t.encrypt("ticket 1".encodeToByteArray()).unwrap()
        check(t.decrypt(cipher1).unwrap() == "ticket 1".encodeToByteArray())
        t.generator = ::failGenerator
        run {
            // Failed new ticketer
            t.maybeRoll(UnixTime.sinceUnixEpoch(Duration.fromSecs(now.asSecs() + 10)))
        }
        t.generator = ::makeTicketGenerator
        val cipher2 = t.encrypt("ticket 2".encodeToByteArray()).unwrap()
        check(t.decrypt(cipher1).unwrap() == "ticket 1".encodeToByteArray())
        check(t.decrypt(cipher2).unwrap() == "ticket 2".encodeToByteArray())
        run {
            // recover
            t.maybeRoll(UnixTime.sinceUnixEpoch(Duration.fromSecs(now.asSecs() + 20)))
        }
        val cipher3 = t.encrypt("ticket 3".encodeToByteArray()).unwrap()
        check(t.decrypt(cipher1) == null)
        check(t.decrypt(cipher2).unwrap() == "ticket 2".encodeToByteArray())
        check(t.decrypt(cipher3).unwrap() == "ticket 3".encodeToByteArray())
    }

    @kotlin.test.Test
    public fun aeadticketerIsDebugAndProducestickets() {
        val t = makeTicketGenerator().unwrap()
        val expect = "AeadTicketer { alg: $ticketerAead, lifetime: 43200 }"
        check("$t" == expect)
        check(t.enabled())
        check(t.lifetime() == 43200)
    }
}
