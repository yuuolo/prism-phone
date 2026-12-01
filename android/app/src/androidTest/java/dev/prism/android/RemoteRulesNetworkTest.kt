package dev.prism.android

import android.content.Intent
import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.json.*
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.*
import java.net.*

/** Immutable public HTTPS sources; actual TUN rules and original-state restoration. */
@RunWith(AndroidJUnit4::class)
class RemoteRulesNetworkTest {
    private val instrumentation=InstrumentationRegistry.getInstrumentation()
    private val context get()=instrumentation.targetContext
    private fun shell(command:String)=instrumentation.uiAutomation.executeShellCommand(command).use{fd->FileInputStream(fd.fileDescriptor).use{it.readBytes()}}
    private fun await(stage:String){val end=android.os.SystemClock.elapsedRealtime()+20000;while(android.os.SystemClock.elapsedRealtime()<end){if(PrismVpnService.stage==stage)return;Thread.sleep(100)};fail("${PrismVpnService.stage}: ${PrismVpnService.detail}")}
    private fun fake(name:String):InetAddress{
        val b=ByteArrayOutputStream();DataOutputStream(b).apply{writeShort(0x7129);writeShort(0x0100);writeShort(1);repeat(3){writeShort(0)}
            name.split('.').forEach{writeByte(it.length);write(it.toByteArray(Charsets.US_ASCII))};writeByte(0);writeShort(1);writeShort(1)}
        val q=b.toByteArray();return DatagramSocket().use{s->s.soTimeout=4000;s.connect(InetAddress.getByName("172.19.0.2"),53);s.send(DatagramPacket(q,q.size))
            val r=DatagramPacket(ByteArray(2048),2048);s.receive(r);assertEquals(q.size+16,r.length)
            InetAddress.getByAddress(r.data.copyOfRange(q.size+12,q.size+16)).also{assertTrue(it.hostAddress!!.startsWith("198.18."))}}
    }
    private fun request(name:String):Boolean{val address=fake(name);return runCatching{Socket().use{s->s.soTimeout=4000;s.connect(InetSocketAddress(address,80),4000)
        s.getOutputStream().write("GET / HTTP/1.1\r\nHost: $name\r\nConnection: close\r\n\r\n".toByteArray());s.getInputStream().readBytes().toString(Charsets.US_ASCII).endsWith("OK")}}.getOrDefault(false)}
    @Test fun remoteSourceDownloadCacheAndHotReloadChangeRealRulesWhileFailuresKeepLiveSnapshot(){
        check(Build.HARDWARE in listOf("ranchu","goldfish"));check(!JSONObject(CoreBridge.status()).optBoolean("running"))
        val prefs=context.getSharedPreferences("prism-mobile",0);val original=prefs.getString("profile",null)
        val file=android.util.AtomicFile(File(context.filesDir,"full-config-v1.bin"));val old=runCatching{file.openRead().use{it.readBytes()}}.getOrNull()
        shell("appops set ${context.packageName} ACTIVATE_VPN allow")
        if(Build.VERSION.SDK_INT>=37)shell("pm grant ${context.packageName} ${LocalNetworkAccess.permission}")
        VpnSmokeTest.Socks().use{edge->try{
            file.delete();val legacy=ProfileStore(context);legacy.save(legacy.load().put("firstRunData",false).put("adblock",JSONObject().put("enabled",false)))
            val store=FullConfigStore(context)
            fun document(source:String,script:String="")=JSONObject().put("version",1).put("name","remote-source-network").put("source",source).put("script",script)
            val base="""
                proxies: [{name: edge, type: socks5, server: 127.0.0.1, port: ${edge.listener.localPort}}, {name: fetcher, type: socks5, server: 127.0.0.1, port: 19091}]
                rules: ['MATCH,edge']
            """.trimIndent()
            store.activate(store.load().optString("revision","initial"),store.prepare(document(base),true))
            context.startActivity(Intent(context,MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));instrumentation.waitForIdleSync()
            context.startForegroundService(Intent(context,PrismVpnService::class.java).setAction(PrismVpnService.CONNECT));await("已连接")
            val session=JSONObject(CoreBridge.status()).getString("sessionId");val pid=android.os.Process.myPid()
            val source=JSONObject().put("outbounds",JSONArray()
                .put(JSONObject().put("type","socks").put("tag","edge").put("server","127.0.0.1").put("server_port",edge.listener.localPort))
                .put(JSONObject().put("type","socks").put("tag","fetcher").put("server","127.0.0.1").put("server_port",19091))
                .put(JSONObject().put("type","block").put("tag","blocked")))
                .put("route",JSONObject().put("final","blocked").put("rule_set",JSONArray().put(JSONObject().put("type","remote").put("tag","remote").put("format","source")
                    .put("url","https://raw.githubusercontent.com/yuuolo/prism-phone/4df3a35292b96c8be297314c9b35e6de48e194ca/crates/prism-android/tests/data/remote-source-a.json")
                    .put("download_detour","fetcher").put("update_interval","1h30m")))
                    .put("rules",JSONArray().put(JSONObject().put("rule_set","remote").put("outbound","blocked"))
                        .put(JSONObject().put("package_name",context.packageName).put("outbound","edge"))))
            val script="""
                function main(c){
                  if(!c.rules.some(function(r){return r.indexOf('DST-PORT,80')>=0;}))throw Error('sources not expanded');
                  c.dns={nameserver:['https://1.1.1.1/dns-query#fetcher']};
                  c.hosts={'allowed.remote.test':'203.0.113.7','blocked.remote.test':'203.0.113.7','newblocked.remote.test':'203.0.113.7','script.remote.test':'203.0.113.7'};
                  c.rules.unshift('DOMAIN,script.remote.test,REJECT');return c;
                }
            """.trimIndent()
            val a=document(source.toString(),script)
            val preview=JSONObject(CoreBridge.previewDocument(a.toString()));assertEquals(1,preview.getInt("pendingResources"));assertFalse(preview.getBoolean("activated"))
            store.saveDraft(store.load().getString("revision"),a)
            val first=store.prepare(a,false);assertEquals(5400L,first.refreshSeconds);assertEquals(1,first.cache.length())
            store.activate(store.load().getString("revision"),first)
            assertTrue(request("allowed.remote.test"));val before=edge.count.get()
            assertFalse(request("blocked.remote.test"));assertFalse(request("script.remote.test"));assertEquals(before,edge.count.get())
            assertEquals(first.result.getString("digest"),store.prepare(a,true).result.getString("digest"))
            val b=JSONObject(a.toString()).put("source",source.toString().replace("remote-source-a.json","remote-source-b.json"))
            val next=store.prepare(b,false);assertNotEquals(first.result.getString("digest"),next.result.getString("digest"))
            store.activate(store.load().getString("revision"),next)
            assertTrue(request("blocked.remote.test"));val changed=edge.count.get();assertFalse(request("newblocked.remote.test"));assertEquals(changed,edge.count.get())
            val state=store.load().toString()
            val missing=JSONObject(b.toString()).put("source",b.getString("source").replace("remote-source-b.json","missing-remote.json"))
            assertTrue(runCatching{store.prepare(missing,false)}.isFailure);assertEquals(state,store.load().toString())
            val key=next.cache.keys().next();val valid=next.cache.getString(key)
            store.importProvider(store.load().getString("revision"),key,android.util.Base64.encodeToString("{\"version\":1,\"rules\":[{\"process_name\":\"unsupported\"}]}".toByteArray(),android.util.Base64.NO_WRAP))
            val importedState=store.load().toString();assertTrue(runCatching{store.prepare(b,true)}.isFailure);assertEquals(importedState,store.load().toString())
            assertFalse(request("newblocked.remote.test"));assertTrue(request("allowed.remote.test"))
            store.importProvider(store.load().getString("revision"),key,valid)
            assertEquals(next.result.getString("digest"),store.prepare(b,true).result.getString("digest"))
            store.refreshActive{true};assertEquals(next.result.getString("digest"),store.load().getJSONObject("active").getString("digest"))
            assertEquals(session,JSONObject(CoreBridge.status()).getString("sessionId"));assertEquals(pid,android.os.Process.myPid())
        }finally{
            context.startService(Intent(context,PrismVpnService::class.java).setAction(PrismVpnService.DISCONNECT));await("已断开")
            file.delete();if(old!=null){val out=file.startWrite();try{out.write(old);file.finishWrite(out)}catch(e:Exception){file.failWrite(out);throw e}}
            val edit=prefs.edit();if(original==null)edit.remove("profile")else edit.putString("profile",original);check(edit.commit());FullConfigStore(context).load()
        }}
    }
}
