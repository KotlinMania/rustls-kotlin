package io.github.kotlinmania.rustls.crypto.awslcrs

import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len

public class AwsLcRsInlineTests {
    @kotlin.test.Test
    public fun defaultSuitesAreFips() {
        check(DEFAULT_CIPHER_SUITES.all({ scs -> scs.fips() }))
    }

    @kotlin.test.Test
    public fun defaultSuites() {
        check(DEFAULT_CIPHER_SUITES == ALL_CIPHER_SUITES)
    }

    @kotlin.test.Test
    public fun certificateSigAlgs() {
        // `all` should not contain duplicates (not incorrect, but a waste of time)
        check(SUPPORTED_SIG_ALGS.all.iter().map({ alg ->
            Pair(alg.publicKeyAlgId().asRef().toVec(), alg.signatureAlgId().asRef().toVec())
        }).collect<HashSet>().len() == SUPPORTED_SIG_ALGS.all.len())
    }
}
