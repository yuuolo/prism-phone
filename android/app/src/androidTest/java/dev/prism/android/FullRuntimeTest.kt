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
class FullRuntimeTest {
    private val instrumentation=InstrumentationRegistry.getInstrumentation()
    private val context get()=instrumentation.targetContext
    private fun shell(command:String)=instrumentation.uiAutomation.executeShellCommand(command).use{fd->FileInputStream(fd.fileDescriptor).use{it.readBytes()}}
    private fun status()=JSONObject(CoreBridge.status())
    private fun waitFor(description:String,condition:()->Boolean) {
        val end=android.os.SystemClock.elapsedRealtime()+20000
        while(android.os.SystemClock.elapsedRealtime()<end){if(condition())return;Thread.sleep(100)}
        fail("$description: ${CoreBridge.status()} / ${PrismVpnService.stage} / ${PrismVpnService.detail}")
    }
    private fun request():String=Socket().use{s->
        s.soTimeout=4000;s.connect(InetSocketAddress("203.0.113.7",80),4000)
        s.getOutputStream().write("GET / HTTP/1.1\r\nHost: fixture.invalid\r\nConnection: close\r\n\r\n".toByteArray())
        s.getInputStream().readBytes().toString(Charsets.US_ASCII)
    }
    private fun hostAddress(name:String,type:Int):java.net.InetAddress {
        val b=java.io.ByteArrayOutputStream();java.io.DataOutputStream(b).apply{
            writeShort(0x7128);writeShort(0x0100);writeShort(1);repeat(3){writeShort(0)}
            name.split('.').forEach{writeByte(it.length);write(it.toByteArray(Charsets.US_ASCII))};writeByte(0);writeShort(type);writeShort(1)}
        val q=b.toByteArray();return java.net.DatagramSocket().use{s->s.soTimeout=3000;s.connect(java.net.InetAddress.getByName("172.19.0.2"),53);s.send(java.net.DatagramPacket(q,q.size))
            val r=java.net.DatagramPacket(ByteArray(2048),2048);s.receive(r);val size=if(type==28)16 else 4
            assertEquals(q.size+12+size,r.length);java.net.InetAddress.getByAddress(r.data.copyOfRange(q.size+12,q.size+12+size))}
    }
    @Test fun actualTunUsesFullGroupsUidRulesHotReloadAndLatestPolicyAfterNetworkRebuild() {
        check(Build.HARDWARE in listOf("ranchu","goldfish"))
        check(!status().optBoolean("running"))
        val prefs=context.getSharedPreferences("prism-mobile",0)
        val original=prefs.getString("profile",null)
        val file=android.util.AtomicFile(java.io.File(context.filesDir,"full-config-v1.bin"))
        val old=runCatching{file.openRead().use{it.readBytes()}}.getOrNull()
        shell("appops set ${context.packageName} ACTIVATE_VPN allow")
        if(Build.VERSION.SDK_INT>=37)shell("pm grant ${context.packageName} ${LocalNetworkAccess.permission}")
        VpnSmokeTest.Socks().use { a -> VpnSmokeTest.Socks().use { b ->
            try {
                file.delete()
                val legacy=ProfileStore(context)
                legacy.save(legacy.load().put("firstRunData",false).put("adblock",JSONObject().put("enabled",false)))
                val store=FullConfigStore(context)
                val source="""
                    proxies:
                      - {name: first, type: socks5, server: 127.0.0.1, port: ${a.listener.localPort}}
                      - {name: second, type: socks5, server: 127.0.0.1, port: ${b.listener.localPort}}
                    proxy-groups:
                      - {name: choice, type: select, proxies: [first, second]}
                    dns: {ipv6: true, fake-ip-filter: [aaaa.full.test]}
                    hosts: {ipv6.full.test: '2001:db8::7', aaaa.full.test: '2001:db8::7'}
                    rules: ['MATCH,choice']
                """.trimIndent()
                val doc=JSONObject().put("version",1).put("name","runtime-fixture").put("source",source).put("script","")
                fun apply(d:JSONObject) {val prepared=store.prepare(d,true);store.activate(store.load().optString("revision","initial"),prepared)}
                apply(doc)
                context.startActivity(Intent(context,MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                instrumentation.waitForIdleSync()
                context.startForegroundService(Intent(context,PrismVpnService::class.java).setAction(PrismVpnService.CONNECT))
                waitFor("full VPN connected"){PrismVpnService.stage=="已连接"}
                val session=status().getString("sessionId");val pid=android.os.Process.myPid()
                assertTrue(status().getBoolean("fullConfig"))
                assertTrue(request().endsWith("OK"));assertTrue(a.count.get()>=1);assertEquals(0,b.count.get())
                val appCounts=JSONObject(CoreBridge.traffic()).getJSONArray("apps")
                val mine=(0 until appCounts.length()).map{appCounts.getJSONObject(it)}.single{!it.isNull("uid")&&it.getInt("uid")==android.os.Process.myUid()}
                assertTrue(mine.getLong("upload")>0);assertTrue(mine.getLong("download")>0)
                assertTrue((0 until mine.getJSONArray("packages").length()).any{mine.getJSONArray("packages").getString(it)==context.packageName})
                val checkpoint=java.util.concurrent.CountDownLatch(1)
                PrismVpnService.flushTraffic{checkpoint.countDown()};assertTrue(checkpoint.await(10,java.util.concurrent.TimeUnit.SECONDS))
                val device=androidx.test.uiautomator.UiDevice.getInstance(instrumentation)
                context.startActivity(Intent(context,TrafficHistoryActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                assertTrue(device.wait(androidx.test.uiautomator.Until.hasObject(androidx.test.uiautomator.By.textStartsWith("合计 ↑")),10000))
                val scroll=androidx.test.uiautomator.UiScrollable(androidx.test.uiautomator.UiSelector().className("android.widget.ScrollView"))
                val screenshots=java.io.File(context.getExternalFilesDir(null),"screenshots").also{it.mkdirs()}
                try{
                    assertTrue(scroll.scrollIntoView(androidx.test.uiautomator.UiSelector().text("应用流量排行")))
                    assertTrue(scroll.scrollIntoView(androidx.test.uiautomator.UiSelector().textContains(context.packageName)))
                }catch(e:Throwable){device.dumpWindowHierarchy(java.io.File(screenshots,"application-traffic-failure.xml"));device.takeScreenshot(java.io.File(screenshots,"application-traffic-failure.png"));throw e}
                assertTrue(device.takeScreenshot(java.io.File(screenshots,"application-traffic.png")))
                Socket().use{hold->
                    hold.soTimeout=4000;hold.connect(InetSocketAddress("203.0.113.7",80),4000)
                    hold.getOutputStream().write("GET /hold HTTP/1.1\r\nHost: fixture.invalid\r\n\r\n".toByteArray())
                    val header=ByteArray(12);java.io.DataInputStream(hold.getInputStream()).readFully(header)
                    context.startActivity(Intent(context,ConnectionsActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                    assertTrue(device.wait(androidx.test.uiautomator.Until.hasObject(androidx.test.uiautomator.By.textContains("连接路径图 · 当前页前")),10000))
                    assertTrue(device.takeScreenshot(java.io.File(screenshots,"connection-paths.png")))
                }
                assertArrayEquals(java.net.InetAddress.getByName("2001:db8::7").address,hostAddress("aaaa.full.test",28).address)
                val fake=hostAddress("ipv6.full.test",1);assertTrue(fake.hostAddress!!.startsWith("198.18."))
                val beforeV6=a.ipv6Count.get()
                Socket().use{s->s.soTimeout=4000;s.connect(InetSocketAddress(fake,80),4000);s.getOutputStream().write("GET / HTTP/1.1\r\nHost: ipv6.full.test\r\nConnection: close\r\n\r\n".toByteArray());assertTrue(s.getInputStream().readBytes().toString(Charsets.US_ASCII).endsWith("OK"))}
                assertTrue("IPv6-only hosts must be sent to SOCKS as an IPv6 address",a.ipv6Count.get()>beforeV6)
                store.control("select",JSONObject().put("group","choice").put("member","second"))
                assertTrue(request().endsWith("OK"));assertEquals(1,b.count.get())
                // UID matching is exercised by a real TUN socket, not fabricated metadata.
                val uidAllow=JSONObject(doc.toString()).put("script","function main(c){c.rules=['UID,${android.os.Process.myUid()},choice','MATCH,REJECT'];return c;}")
                apply(uidAllow)
                assertTrue("An actual UID lookup must permit this socket",request().endsWith("OK"))
                val uidDoc=JSONObject(doc.toString()).put("script","function main(c){c.rules.unshift('UID,${android.os.Process.myUid()},REJECT');return c;}")
                apply(uidDoc)
                val blockedBefore=b.count.get()
                assertFalse(runCatching{request().endsWith("OK")}.getOrDefault(false))
                assertEquals(blockedBefore,b.count.get())
                // A second real socket must become usable again after removing the UID rule.
                apply(doc);assertTrue(request().endsWith("OK"));assertTrue(b.count.get()>blockedBefore)
                val rejected=JSONObject(doc.toString()).put("script","function main(c){c.rules.unshift('IP-CIDR,203.0.113.7/32,REJECT');return c;}")
                apply(rejected)
                val revision=status().getString("configRevision")
                val bad=JSONObject(doc.toString()).put("script","function main(c){c.mode='invalid';return c;}")
                assertTrue(runCatching{apply(bad)}.isFailure)
                assertEquals(revision,status().getString("configRevision"))
                val rebuilds=status().getLong("networkRebuilds");CoreBridge.networkChanged()
                waitFor("latest full snapshot rebuilt"){status().getLong("networkRebuilds")>rebuilds}
                assertFalse(runCatching{request().endsWith("OK")}.getOrDefault(false))
                assertEquals(session,status().getString("sessionId"));assertEquals(pid,android.os.Process.myPid())
            } finally {
                context.startService(Intent(context,PrismVpnService::class.java).setAction(PrismVpnService.DISCONNECT))
                waitFor("VPN disconnected"){PrismVpnService.stage=="已断开"}
                file.delete();if(old!=null){val out=file.startWrite();try{out.write(old);file.finishWrite(out)}catch(e:Exception){file.failWrite(out);throw e}}
                val edit=prefs.edit();if(original==null)edit.remove("profile")else edit.putString("profile",original);check(edit.commit())
                FullConfigStore(context).load()
            }
        }}
    }
}
