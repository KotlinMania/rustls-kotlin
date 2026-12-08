// port-lint: tests msgs/ffdhe_groups.rs
package io.github.kotlinmania.rustls.msgs.ffdhegroups

import io.github.kotlinmania.rustls.msgs.enums.NamedGroup.*

// This module contains parameters for FFDHE named groups as defined
// in [RFC 7919 Appendix A](https://datatracker.ietf.org/doc/html/rfc7919#appendix-A).

public class FfdheGroupsInlineTests {
    @kotlin.test.Test
    public fun namedGroupFfdheGroupRoundtrip() {
        val ffdheGroups = listOf(FFDHE2048, FFDHE3072, FFDHE4096, FFDHE6144, FFDHE8192)
        for (g in ffdheGroups) {
            val roundtrip = FfdheGroup.fromNamedGroup(g)!!.namedGroup()
            check(roundtrip == g)
        }
    }
}
