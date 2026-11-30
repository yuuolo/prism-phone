package dev.prism.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.time.*

@RunWith(AndroidJUnit4::class)
class TrafficHistoryTest {
    private fun snapshot(session: String,up: Long,down: Long,direct: Boolean=false): String {
        val buckets=JSONArray().put(JSONObject().put("node","node-id").put("policy","Match").put("upload",up).put("download",down))
        if(direct) buckets.put(JSONObject().put("node","DIRECT").put("policy","IPCIDR").put("upload",5).put("download",6))
        return JSONObject().put("sessionId",session).put("buckets",buckets).toString()
    }
    private fun at(day: Int)=LocalDate.of(2026,11,day).atTime(12,0).atZone(ZoneId.systemDefault()).toInstant().toEpochMilli()
    @Test fun schemaUpgradePreservesHistoryAndUidCountersKeepSharedIdentityAndClearBaseline(){
        val context=InstrumentationRegistry.getInstrumentation().targetContext
        val name="traffic-history-migration-test.db";context.deleteDatabase(name)
        context.openOrCreateDatabase(name,0,null).use{db->
            db.execSQL("CREATE TABLE daily(day TEXT NOT NULL,node TEXT NOT NULL,policy TEXT NOT NULL,upload INTEGER NOT NULL,download INTEGER NOT NULL,PRIMARY KEY(day,node,policy))")
            db.execSQL("CREATE TABLE meta(name TEXT PRIMARY KEY,value INTEGER NOT NULL)")
            db.execSQL("INSERT INTO daily VALUES('2026-11-11','old','Match',7,9)");db.version=1
        }
        val store=TrafficHistory(context,name)
        fun raw(up:Long,pkg:String="shared.a")=JSONObject(snapshot("apps",up,up)).put("apps",JSONArray().put(JSONObject()
            .put("uid",12345).put("packages",JSONArray(listOf("shared.b",pkg))).put("upload",up).put("download",up))).toString()
        fun report()=store.report(LocalDate.of(2026,11,1),LocalDate.of(2026,12,1))
        try{
            assertEquals(7L,report().daily.single().upload)
            val recorder=TrafficRecorder(store);recorder.capture(raw(100),at(11));recorder.capture(raw(100),at(11));recorder.capture(raw(150),at(12))
            assertEquals(150L,report().apps.single().upload)
            recorder.capture(raw(10,"replacement.app"),at(12)) // Reused UID cannot rename old package history.
            assertEquals(2,report().apps.size);assertEquals(160L,report().apps.sumOf{it.upload})
            val invalid=JSONObject(raw(20)).put("apps",JSONArray().put(JSONObject().put("uid",-1).put("upload",20).put("download",20)))
            assertTrue(runCatching{recorder.capture(invalid.toString(),at(12))}.isFailure)
            assertEquals(160L,report().apps.sumOf{it.upload})
            recorder.clear(raw(10,"replacement.app"));assertTrue(report().apps.isEmpty())
            recorder.capture(raw(11,"replacement.app"),at(12));assertEquals(1L,report().apps.single().upload)
        }finally{store.close();context.deleteDatabase(name)}
    }
    @Test fun persistsDailyMonthlyAttributionAndResetsActiveBaseline() {
        val context=InstrumentationRegistry.getInstrumentation().targetContext
        val name="traffic-history-test.db"; context.deleteDatabase(name)
        var store=TrafficHistory(context,name)
        try {
            val recorder=TrafficRecorder(store)
            recorder.capture(snapshot("a",100,200),at(11))
            recorder.capture(snapshot("a",100,200),at(11)) // No double counting.
            recorder.capture(snapshot("a",150,250),at(12))
            recorder.capture(snapshot("b",10,20,true),at(12)) // New VPN session.
            store.close(); store=TrafficHistory(context,name)
            val month=store.report(LocalDate.of(2026,11,1),LocalDate.of(2026,12,1))
            assertEquals(165L,month.daily.sumOf {it.upload}); assertEquals(276L,month.daily.sumOf {it.download})
            assertEquals(2,month.nodes.size); assertEquals(2,month.policies.size)
            val day=store.report(LocalDate.of(2026,11,12),LocalDate.of(2026,11,13))
            assertEquals(65L,day.daily.single().upload)
            val active=TrafficRecorder(store)
            active.clear(snapshot("b",10,20,true))
            assertTrue(store.report(LocalDate.of(2026,11,1),LocalDate.of(2026,12,1)).daily.isEmpty())
            active.capture(snapshot("b",11,21,true),at(12))
            assertEquals(1L,store.report(LocalDate.of(2026,11,1),LocalDate.of(2026,12,1)).daily.single().upload)
            active.capture(snapshot("b",1,1,true),at(12)) // Counter rollback cannot create a negative/spike.
            assertEquals(2L,store.report(LocalDate.of(2026,11,1),LocalDate.of(2026,12,1)).daily.single().upload)
            active.capture(snapshot("c",1,1),LocalDate.of(2028,1,1).atStartOfDay(ZoneId.systemDefault()).toInstant().toEpochMilli())
            assertTrue(store.report(LocalDate.of(2026,11,1),LocalDate.of(2026,12,1)).daily.isEmpty())
        } finally {store.close(); context.deleteDatabase(name)}
    }
}
