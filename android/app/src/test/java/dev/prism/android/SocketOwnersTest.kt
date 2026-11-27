package dev.prism.android

import java.net.InetSocketAddress
import org.junit.Assert.*
import org.junit.Test

class SocketOwnersTest {
    private val local=InetSocketAddress("172.19.0.1",1234)
    private val remote=InetSocketAddress("198.18.0.5",443)
    private fun row(local:String="010013AC:04D2",remote:String="050012C6:01BB",state:String="01",uid:Int=10045)=
        "0: $local $remote $state 00000000:00000000 00:00000000 00000000 $uid 0 1"
    @Test fun tcpMatchesBothEndpointsAndReadsUidRatherThanInode() {
        assertEquals(10045,ProcSocketOwners.find(sequenceOf(row()),local,remote,false))
        assertNull(ProcSocketOwners.find(sequenceOf(row(remote="060012C6:01BB")),local,remote,false))
        assertNull(ProcSocketOwners.find(sequenceOf(row(state="06",uid=0)),local,remote,false))
    }
    @Test fun ipv4MappedIpv6TableUsesLittleEndianWords() {
        assertEquals(10045,ProcSocketOwners.find(sequenceOf(row(local="0000000000000000FFFF0000010013AC:04D2",remote="0000000000000000FFFF0000050012C6:01BB")),local,remote,false))
    }
    @Test fun udpWildcardIsAllowedButAmbiguousOwnersAreUnknown() {
        val wildcard=row(local="00000000:04D2",remote="00000000:0000",state="07")
        assertEquals(10045,ProcSocketOwners.find(sequenceOf(wildcard),local,remote,true))
        assertNull(ProcSocketOwners.find(sequenceOf(wildcard,row(local="00000000:04D2",remote="00000000:0000",state="07",uid=10099)),local,remote,true))
        assertEquals(10099,ProcSocketOwners.find(sequenceOf(wildcard,row(uid=10099)),local,remote,true))
    }
    @Test fun malformedRowsAndWrongAddressFamilyCannotClaimConnection() {
        assertNull(ProcSocketOwners.find(sequenceOf("garbage",row(local="nothex",uid=10099)),local,remote,true))
        assertNull(ProcSocketOwners.find(sequenceOf(row(local="00000000:04D2",remote="00000000:0000",state="07")),InetSocketAddress("2001:db8::1",1234),InetSocketAddress("2001:db8::2",443),true))
    }
}
