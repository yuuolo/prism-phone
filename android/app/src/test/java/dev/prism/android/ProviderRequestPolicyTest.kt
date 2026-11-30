package dev.prism.android

import org.junit.Assert.*
import org.junit.Test
import java.net.URL

class ProviderRequestPolicyTest {
    @Test fun credentialsStayOnSameHttpsOriginIncludingExplicitDefaultPort(){
        val origin=URL("https://example.test/private?token=fixture")
        assertTrue(ProviderRequestPolicy.sameOrigin(origin,URL("https://EXAMPLE.test:443/next")))
        for(url in listOf("http://example.test/","https://other.test/","https://example.test:444/")){
            assertFalse(ProviderRequestPolicy.sameOrigin(origin,URL(url)))
        }
    }
}
