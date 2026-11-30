package dev.prism.android

import android.content.Intent
import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.FileInputStream
import java.net.InetSocketAddress
import java.net.Socket

@RunWith(AndroidJUnit4::class)
class FullProviderNetworkTest {
    private val instrumentation=InstrumentationRegistry.getInstrumentation()
    private val context get()=instrumentation.targetContext
    private fun shell(s:String)=instrumentation.uiAutomation.executeShellCommand(s).use{fd->FileInputStream(fd.fileDescriptor).use{it.readBytes()}}
    private fun await(stage:String){val end=android.os.SystemClock.elapsedRealtime()+20000;while(android.os.SystemClock.elapsedRealtime()<end){if(PrismVpnService.stage==stage)return;Thread.sleep(100)};fail("${PrismVpnService.stage}: ${PrismVpnService.detail}")}
    @Test fun namedProviderUsesLiveProxyWithHeadersAndNeverFallsBackToDirect(){
        check(Build.HARDWARE in listOf("ranchu","goldfish"));check(!JSONObject(CoreBridge.status()).optBoolean("running"))
        val prefs=context.getSharedPreferences("prism-mobile",0);val original=prefs.getString("profile",null)
        val file=android.util.AtomicFile(java.io.File(context.filesDir,"full-config-v1.bin"));val old=runCatching{file.openRead().use{it.readBytes()}}.getOrNull()
        shell("appops set ${context.packageName} ACTIVATE_VPN allow")
        if(Build.VERSION.SDK_INT>=37)shell("pm grant ${context.packageName} ${LocalNetworkAccess.permission}")
        val base="""
            proxies: [{name: edge, type: socks5, server: 127.0.0.1, port: 19091}]
            proxy-groups: [{name: download, type: select, proxies: [edge, DIRECT]}]
            rules: ['UID,${android.os.Process.myUid()},REJECT', 'MATCH,edge']
        """.trimIndent()
        val source=base+"\n"+"""
            rule-providers:
              remote:
                type: http
                behavior: ipcidr
                url: https://raw.githubusercontent.com/yuuolo/prism-phone/89863174fc736e7c8ade565f2045203c5e496d3d/crates/prism-core/tests/data/ip.yaml
                proxy: download
                header: {User-Agent: [Prism-provider-acceptance], X-Prism-Test: [non-secret-fixture]}
        """.trimIndent()
        val doc=JSONObject().put("version",1).put("name","named-provider-fixture").put("source",source).put("script","")
        try{
            file.delete();val legacy=ProfileStore(context);legacy.save(legacy.load().put("firstRunData",false).put("adblock",JSONObject().put("enabled",false)))
            val store=FullConfigStore(context)
            assertTrue("Named path must fail while disconnected",runCatching{store.prepare(doc,false)}.isFailure)
            val first=store.prepare(JSONObject(doc.toString()).put("source",base),true)
            store.activate(store.load().optString("revision","initial"),first)
            context.startActivity(Intent(context,MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));instrumentation.waitForIdleSync()
            context.startForegroundService(Intent(context,PrismVpnService::class.java).setAction(PrismVpnService.CONNECT));await("已连接")
            val before=store.load().toString();val session=JSONObject(CoreBridge.status()).getString("sessionId")
            val prepared=store.prepare(doc,false);assertEquals(1,prepared.cache.length());assertEquals(before,store.load().toString())
            val cached=store.prepare(doc,false);assertEquals(prepared.result.getString("digest"),cached.result.getString("digest"))
            store.control("select",JSONObject().put("group","download").put("member","DIRECT"))
            val directBefore=store.load().toString()
            assertTrue("Selected DIRECT must be refused, never silently accepted",runCatching{store.prepare(doc,false)}.isFailure)
            assertEquals(directBefore,store.load().toString());assertEquals(session,JSONObject(CoreBridge.status()).getString("sessionId"))
        }finally{
            context.startService(Intent(context,PrismVpnService::class.java).setAction(PrismVpnService.DISCONNECT));await("已断开")
            file.delete();if(old!=null){val out=file.startWrite();try{out.write(old);file.finishWrite(out)}catch(e:Exception){file.failWrite(out);throw e}}
            val edit=prefs.edit();if(original==null)edit.remove("profile")else edit.putString("profile",original);check(edit.commit());FullConfigStore(context).load()
        }
    }
    @Test fun httpsProviderUsesPhysicalNetworkEvenWhenOwnUidIsRejectedAndFailureKeepsSnapshot() {
        check(Build.HARDWARE in listOf("ranchu","goldfish"));check(!JSONObject(CoreBridge.status()).optBoolean("running"))
        val prefs=context.getSharedPreferences("prism-mobile",0);val original=prefs.getString("profile",null)
        val file=android.util.AtomicFile(java.io.File(context.filesDir,"full-config-v1.bin"));val old=runCatching{file.openRead().use{it.readBytes()}}.getOrNull()
        shell("appops set ${context.packageName} ACTIVATE_VPN allow")
        if(Build.VERSION.SDK_INT>=37)shell("pm grant ${context.packageName} ${LocalNetworkAccess.permission}")
        VpnSmokeTest.Socks().use { socks -> try {
            file.delete();val legacy=ProfileStore(context);legacy.save(legacy.load().put("firstRunData",false).put("adblock",JSONObject().put("enabled",false)))
            val url="https://raw.githubusercontent.com/yuuolo/prism-phone/89863174fc736e7c8ade565f2045203c5e496d3d/crates/prism-core/tests/data/ip.yaml"
            val source="""
                proxies: [{name: edge, type: socks5, server: 127.0.0.1, port: ${socks.listener.localPort}}]
                rule-providers:
                  public-fixture: {type: http, behavior: ipcidr, interval: 0, url: '$url'}
                rules: ['UID,${android.os.Process.myUid()},REJECT', 'RULE-SET,public-fixture,REJECT', 'MATCH,edge']
            """.trimIndent()
            val doc=JSONObject().put("version",1).put("name","provider-network-fixture").put("source",source).put("script","")
            val store=FullConfigStore(context)
            val first=try{store.prepare(doc,false)}catch(e:Exception){
                // Fixed public URL only: diagnose fixture connectivity without logging user sources.
                val cm=context.getSystemService(android.net.ConnectivityManager::class.java)
                val details=cm.allNetworks.map{n->
                    val caps=cm.getNetworkCapabilities(n)
                    val response=runCatching{val c=n.openConnection(java.net.URL(url)) as javax.net.ssl.HttpsURLConnection;try{c.connectTimeout=8000;c.readTimeout=8000;c.responseCode.toString()}finally{c.disconnect()}}.fold({it},{it.javaClass.simpleName})
                    "${caps?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)}:$response"
                }
                throw AssertionError("Public provider fixture unavailable: $details",e)
            }
            store.activate(store.load().optString("revision","initial"),first)
            context.startActivity(Intent(context,MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));instrumentation.waitForIdleSync()
            context.startForegroundService(Intent(context,PrismVpnService::class.java).setAction(PrismVpnService.CONNECT));await("已连接")
            val session=JSONObject(CoreBridge.status()).getString("sessionId")
            assertFalse(runCatching{Socket().use{s->s.soTimeout=3000;s.connect(InetSocketAddress("203.0.113.7",80),3000);s.getOutputStream().write("GET / HTTP/1.1\r\nHost: fixture.invalid\r\n\r\n".toByteArray());s.getInputStream().readBytes().isNotEmpty()}}.getOrDefault(false))
            val before=store.load().toString()
            val refreshed=store.prepare(doc,false)
            assertEquals(first.result.getString("digest"),refreshed.result.getString("digest"))
            assertEquals(before,store.load().toString())
            val bad=JSONObject(doc.toString()).put("source",source.replace("/data/ip.yaml","/data/missing-provider.yaml"))
            assertTrue(runCatching{store.prepare(bad,false)}.isFailure)
            assertEquals(before,store.load().toString())
            store.refreshActive{false};assertEquals(before,store.load().toString())
            assertEquals(session,JSONObject(CoreBridge.status()).getString("sessionId"))
        } finally {
            context.startService(Intent(context,PrismVpnService::class.java).setAction(PrismVpnService.DISCONNECT));await("已断开")
            file.delete();if(old!=null){val out=file.startWrite();try{out.write(old);file.finishWrite(out)}catch(e:Exception){file.failWrite(out);throw e}}
            val edit=prefs.edit();if(original==null)edit.remove("profile")else edit.putString("profile",original);check(edit.commit());FullConfigStore(context).load()
        }}
    }
}
