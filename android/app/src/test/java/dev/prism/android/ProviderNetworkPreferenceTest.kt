package dev.prism.android

import org.junit.Assert.assertEquals
import org.junit.Test

class ProviderNetworkPreferenceTest {
    private data class Candidate(val name:String,val valid:Boolean=false,val match:Boolean=false,val wifi:Boolean=false,val ethernet:Boolean=false) {
        fun score()=ProviderNetworkPreference.score(valid,match,wifi,ethernet)
    }
    @Test fun android8VpnWithoutTransportChoosesWifiRegardlessOfEnumerationOrder() {
        val a=Candidate("cellular");val b=Candidate("wifi",wifi=true)
        for(order in listOf(listOf(a,b),listOf(b,a))) assertEquals("wifi",order.maxBy{it.score()}.name)
    }
    @Test fun healthAndKnownVpnTransportRemainStrongerThanFallbackTransportPreference() {
        assertEquals("cellular",listOf(Candidate("cellular",valid=true),Candidate("wifi",wifi=true)).maxBy{it.score()}.name)
        assertEquals("cellular",listOf(Candidate("cellular",match=true),Candidate("ethernet",valid=true,ethernet=true)).maxBy{it.score()}.name)
        assertEquals("ethernet",listOf(Candidate("wifi",wifi=true),Candidate("ethernet",ethernet=true)).maxBy{it.score()}.name)
    }
}
