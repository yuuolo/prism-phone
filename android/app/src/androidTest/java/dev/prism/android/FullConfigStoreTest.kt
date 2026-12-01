package dev.prism.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import android.util.Base64
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/** Exercises the real Keystore and JNI; never starts a VPN or changes legacy settings. */
@RunWith(AndroidJUnit4::class)
class FullConfigStoreTest {
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext
    private fun document(source:String) = JSONObject().put("version",1).put("name","snapshot-test")
        .put("source",source).put("script","")
    private fun isolated(block:(FullConfigStore)->Unit) {
        check(!JSONObject(CoreBridge.status()).optBoolean("running"))
        val file=android.util.AtomicFile(java.io.File(context.filesDir,"full-config-v1.bin"))
        val original=runCatching{file.openRead().use{it.readBytes()}}.getOrNull()
        val prefs=context.getSharedPreferences("prism-mobile",android.content.Context.MODE_PRIVATE)
        val legacy=prefs.all.toString()
        try { file.delete();block(FullConfigStore(context));assertEquals(legacy,prefs.all.toString()) }
        finally {
            file.delete()
            if(original!=null){val out=file.startWrite();try{out.write(original);file.finishWrite(out)}catch(e:Exception){file.failWrite(out);throw e}}
            FullConfigStore(context).load() // Restore the in-process metadata cache as well.
        }
    }
    @Test fun remoteDraftAndImportedSourcesResolveBeforeScriptGeneratedFileProviders() = isolated {store->
        val source="""{"outbounds":[{"type":"socks","tag":"edge","server":"127.0.0.1","server_port":9},{"type":"direct","tag":"local"}],"route":{"final":"edge","rule_set":[{"type":"remote","tag":"remote","format":"source","url":"https://example.test/rules.json","download_detour":"local"}],"rules":[{"rule_set":"remote","outbound":"local"}]}}"""
        val script="function main(c){if(!c.rules.some(function(r){return r.indexOf('DOMAIN,remote.test')>=0;}))throw Error('unresolved');c['rule-providers']={followup:{type:'file',path:'../../never-read',behavior:'domain'}};c.rules.unshift('RULE-SET,followup,REJECT');return c;}"
        val doc=document(source).put("script",script)
        val preview=JSONObject(CoreBridge.previewDocument(doc.toString()));assertFalse(preview.getBoolean("activated"));assertEquals(1,preview.getInt("pendingResources"));assertFalse(preview.has("document"))
        store.saveDraft(store.load().optString("revision","initial"),doc)
        assertTrue(runCatching{store.prepare(doc,true)}.isFailure)
        val first=store.providerImports(doc);assertEquals(1,first.length())
        store.importProvider(store.load().getString("revision"),first.getJSONObject(0).getString("key"),Base64.encodeToString("{\"version\":1,\"rules\":[{\"domain\":\"remote.test\"}]}".toByteArray(),Base64.NO_WRAP))
        val both=store.providerImports(doc);assertEquals(2,both.length());assertEquals("file",both.getJSONObject(1).getString("kind"))
        store.importProvider(store.load().getString("revision"),both.getJSONObject(1).getString("key"),Base64.encodeToString("payload: ['+.ads.test']".toByteArray(),Base64.NO_WRAP))
        val prepared=store.prepare(doc,true);assertEquals(2,prepared.cache.length());assertEquals(86400L,prepared.refreshSeconds)
        assertFalse(prepared.result.getJSONObject("snapshot").toString().contains("prism-pending-singbox"))
        assertFalse(JSONObject(CoreBridge.status()).optBoolean("running"))
    }
    @Test fun encryptedDraftRejectsStaleWritesAndDoesNotTouchLegacyCiphertext() = isolated { store ->
        val doc=document("label: private-full-document-marker\nrules: ['MATCH,DIRECT']")
        store.saveDraft(store.load().optString("revision","initial"),doc)
        val bytes=java.io.File(context.filesDir,"full-config-v1.bin").readBytes()
        assertFalse(String(bytes,Charsets.ISO_8859_1).contains("private-full-document-marker"))
        assertEquals(doc.toString(),store.document(store.load()).toString())
        assertTrue(runCatching{store.saveDraft("stale",doc)}.isFailure)
        assertArrayEquals(bytes,java.io.File(context.filesDir,"full-config-v1.bin").readBytes())
    }
    @Test fun fileProviderNeedsExplicitImportAndActivationKeepsOriginalDraftSource() = isolated { store ->
        val source="""
            proxy-providers:
              imported: {type: file, path: ../../private}
            proxy-groups:
              - {name: choice, type: select, use: [imported]}
            rules: ['MATCH,choice']
        """.trimIndent()
        val doc=document(source)
        store.saveDraft(store.load().optString("revision","initial"),doc)
        assertTrue(runCatching{store.prepare(doc,true)}.isFailure)
        val plan=JSONObject(CoreBridge.documentControl(JSONObject().put("action","plan").put("document",doc).toString()))
        val key=plan.getJSONArray("requests").getJSONObject(0).getString("key")
        store.importProvider(store.load().getString("revision"),key,Base64.encodeToString(
            "proxies: [{name: imported-node, type: socks5, server: 203.0.113.1, port: 443}]".toByteArray(),Base64.NO_WRAP))
        val prepared=store.prepare(doc,true)
        store.activate(store.load().getString("revision"),prepared)
        val state=store.load()
        assertTrue(state.getBoolean("enabled"))
        assertEquals(source,state.getJSONObject("active").getJSONObject("document").getString("source"))
        val provider=state.getJSONObject("active").getJSONObject("snapshot").getJSONObject("proxy-providers").getJSONObject("imported")
        assertEquals("inline",provider.getString("type"))
        assertFalse(provider.has("path"))
        assertFalse(JSONObject(CoreBridge.status()).optBoolean("running"))
        store.disable()
        assertFalse(store.meta().enabled)
    }
    @Test fun authenticatedFileTamperingIsRejected() = isolated { store ->
        store.saveDraft(store.load().optString("revision","initial"),document("rules: ['MATCH,DIRECT']"))
        val file=java.io.File(context.filesDir,"full-config-v1.bin")
        val bytes=file.readBytes();bytes[bytes.lastIndex]=(bytes.last().toInt() xor 1).toByte();file.writeBytes(bytes)
        assertTrue(runCatching{store.load()}.isFailure)
        assertFalse(JSONObject(CoreBridge.status()).optBoolean("running"))
    }
}
