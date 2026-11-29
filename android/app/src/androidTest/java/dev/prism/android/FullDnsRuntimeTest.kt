package dev.prism.android

import android.content.Intent
import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.DataInputStream
import java.io.FileInputStream
import java.net.InetAddress
import java.net.Socket
import javax.net.ssl.SSLSocket

/** Independent byte-transparent SOCKS fixture; public DoH and normal TLS validation. */
@RunWith(AndroidJUnit4::class)
class FullDnsRuntimeTest {
    private val instrumentation=InstrumentationRegistry.getInstrumentation()
    private val context get()=instrumentation.targetContext
    private fun shell(command:String)=instrumentation.uiAutomation.executeShellCommand(command).use{fd->FileInputStream(fd.fileDescriptor).use{it.readBytes()}}
    private fun await(stage:String) {
        val end=android.os.SystemClock.elapsedRealtime()+20000
        while(android.os.SystemClock.elapsedRealtime()<end){if(PrismVpnService.stage==stage)return;Thread.sleep(100)}
        fail("Expected $stage: ${PrismVpnService.stage} / ${PrismVpnService.detail}")
    }
    private fun lookup(name:String)=JSONObject(CoreBridge.diagnose(JSONObject().put("kind","dns").put("host",name).toString()))
    private fun fake(name:String):InetAddress {
        val bytes=java.io.ByteArrayOutputStream()
        java.io.DataOutputStream(bytes).apply{writeShort(0x7329);writeShort(0x0100);writeShort(1);repeat(3){writeShort(0)}
            name.split('.').forEach{val label=it.toByteArray(Charsets.US_ASCII);writeByte(label.size);write(label)};writeByte(0);writeShort(1);writeShort(1)}
        val query=bytes.toByteArray()
        return java.net.DatagramSocket().use{s->s.soTimeout=4000;s.connect(InetAddress.getByName("172.19.0.2"),53);s.send(java.net.DatagramPacket(query,query.size))
            val reply=java.net.DatagramPacket(ByteArray(2048),2048);s.receive(reply)
            assertEquals(query.size+16,reply.length);assertEquals(1,reply.data[7].toInt() and 255)
            InetAddress.getByAddress(reply.data.copyOfRange(query.size+12,query.size+16)).also{assertTrue(it.hostAddress!!.startsWith("198.18."))}}
    }
    private fun tls(ip:InetAddress) {
        Socket().use{raw->raw.connect(java.net.InetSocketAddress(ip,443),6000)
            (LiveTlsFixture.factory().createSocket(raw,"1.1.1.1",443,true) as SSLSocket).use{s->
                s.soTimeout=10000;s.sslParameters=s.sslParameters.apply{endpointIdentificationAlgorithm="HTTPS"};s.startHandshake()
                s.getOutputStream().write("GET /cdn-cgi/trace HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n".toByteArray())
                val header=ByteArray(12);DataInputStream(s.getInputStream()).readFully(header);assertEquals("HTTP/1.1 200",String(header,Charsets.US_ASCII).trim())}}
    }
    @Test fun singboxImportUsesActualProxyDohPoliciesFallbackHostsAndLiveReload() {
        check(Build.HARDWARE in listOf("ranchu","goldfish"))
        check(!JSONObject(CoreBridge.status()).optBoolean("running"))
        val prefs=context.getSharedPreferences("prism-mobile",0);val original=prefs.getString("profile",null)
        val file=android.util.AtomicFile(java.io.File(context.filesDir,"full-config-v1.bin"));val old=runCatching{file.openRead().use{it.readBytes()}}.getOrNull()
        shell("appops set ${context.packageName} ACTIVATE_VPN allow")
        if(Build.VERSION.SDK_INT>=37)shell("pm grant ${context.packageName} ${LocalNetworkAccess.permission}")
        try {
            file.delete();val legacy=ProfileStore(context);legacy.save(legacy.load().put("firstRunData",false).put("adblock",JSONObject().put("enabled",false)))
            val source=JSONObject().put("outbounds",JSONArray().put(JSONObject().put("type","socks").put("tag","edge").put("server","127.0.0.1").put("server_port",19091)))
                .put("route",JSONObject().put("final","edge"))
                .put("dns",JSONObject().put("servers",JSONArray().put(JSONObject().put("type","https").put("tag","main").put("server","1.1.1.1").put("detour","edge")))
                    .put("final","main").put("strategy","ipv4_only"))
            val doc=JSONObject().put("version",1).put("name","full-DNS-fixture").put("source",source.toString()).put("script","""
                function main(c){
                  c.dns.nameserver=['https://127.0.0.1:9/dns-query'];
                  c.dns['nameserver-policy']={'+.example.com':['https://1.1.1.1/dns-query']};
                  c.hosts={'allowed.full.test':'1.1.1.1','blocked.full.test':'1.1.1.1'};
                  c.rules.unshift('DOMAIN,blocked.full.test,REJECT');return c;
                }
            """.trimIndent())
            val store=FullConfigStore(context)
            fun apply(d:JSONObject){val p=store.prepare(d,true);store.activate(store.load().optString("revision","initial"),p)}
            apply(doc)
            context.startActivity(Intent(context,MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));instrumentation.waitForIdleSync()
            context.startForegroundService(Intent(context,PrismVpnService::class.java).setAction(PrismVpnService.CONNECT));await("已连接")
            val session=JSONObject(CoreBridge.status()).getString("sessionId")
            assertTrue("Policy must resolve through real public DoH",lookup("example.com").has("addresses"))
            assertTrue("Unmatched domain must fail with dead primary",lookup("example.net").has("error"))
            assertEquals("1.1.1.1",lookup("allowed.full.test").getJSONArray("addresses").getString(0))
            tls(fake("allowed.full.test"))
            assertTrue("Hosts cannot bypass domain rejection",runCatching{tls(fake("blocked.full.test"))}.isFailure)
            val next=JSONObject(doc.toString()).put("script",doc.getString("script").replace("return c;","c.dns.fallback=['https://1.1.1.1/dns-query'];c.dns['fallback-filter']={geoip:false};c.dns['nameserver-policy']['+.example.org']=['https://127.0.0.1:9/dns-query'];return c;"))
            apply(next)
            assertTrue("Dead primary must recover through explicit fallback",lookup("example.net").has("addresses"))
            assertTrue("Matched policy must not silently use fallback",lookup("example.org").has("error"))
            assertEquals(session,JSONObject(CoreBridge.status()).getString("sessionId"))
            tls(fake("allowed.full.test"))
        } finally {
            context.startService(Intent(context,PrismVpnService::class.java).setAction(PrismVpnService.DISCONNECT));await("已断开")
            file.delete();if(old!=null){val out=file.startWrite();try{out.write(old);file.finishWrite(out)}catch(e:Exception){file.failWrite(out);throw e}}
            val edit=prefs.edit();if(original==null)edit.remove("profile")else edit.putString("profile",original);check(edit.commit());FullConfigStore(context).load()
        }
    }
}
