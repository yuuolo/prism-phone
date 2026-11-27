package dev.prism.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Credentials and subscription URLs never enter plaintext preferences or backups. */
class ProfileStore(context: Context) {
    private val appContext=context.applicationContext
    private val ownPackage=appContext.packageName
    private val home=context.applicationContext.filesDir.absolutePath
    private val prefs = context.applicationContext.getSharedPreferences("prism-mobile", Context.MODE_PRIVATE)
    companion object {
        private val lock = Any(); private val keyLock=Any(); private const val ALIAS = "prism-mobile-profile-v1"
        fun sessionServers(session:JSONObject):List<String> {
            session.optJSONObject("fullConfig")?.let {root ->
                val servers=mutableListOf<String>();val proxies=root.optJSONArray("proxies") ?: JSONArray()
                fun add(nodes:JSONArray){for(i in 0 until nodes.length())nodes.optJSONObject(i)?.optString("server")?.takeIf{it.isNotBlank()}?.let{servers.add(it)}}
                add(proxies)
                root.optJSONObject("proxy-providers")?.let {providers->for(key in providers.keys())providers.optJSONObject(key)?.optJSONArray("payload")?.let{add(it)}}
                val dns=root.optJSONObject("dns")
                fun upstream(v:Any?){when(v){is String->runCatching{java.net.URI(if(v.contains("://"))v else "udp://$v").host}.getOrNull()?.let{servers.add(it)};is JSONArray->for(i in 0 until v.length())upstream(v.opt(i))}}
                for(key in listOf("nameserver","default-nameserver","proxy-server-nameserver","fallback"))upstream(dns?.opt(key))
                dns?.optJSONObject("nameserver-policy")?.let {m->for(key in m.keys())upstream(m.opt(key))}
                root.optJSONObject("hosts")?.let {hosts->servers.toList().forEach {name->val value=hosts.opt(name);if(value is String)servers.add(value)else if(value is JSONArray)for(i in 0 until value.length())servers.add(value.optString(i))}}
                return servers.distinct()
            }
            val upstreams=sessionServerEndpoints(session)
            val dns=session.optJSONObject("dns")
            if(dns?.optBoolean("enabled")!=true)return upstreams
            val hosts=dns.optJSONArray("hosts") ?: return upstreams
            val aliases=(0 until hosts.length()).associate {val h=hosts.getJSONObject(it);h.getString("domain").lowercase() to h.getString("address")}
            return upstreams.flatMap {host->listOfNotNull(host,aliases[host.trimEnd('.').lowercase()])}.distinct()
        }
        private fun sessionServerEndpoints(session:JSONObject):List<String> {
            // Later hops are reached through preceding proxies, not by a phone LAN socket.
            session.optJSONObject("chain")?.getJSONArray("hops")?.let {hops ->return listOf(hops.getJSONObject(0).getJSONObject("node").getString("server"))}
            val candidates=session.optJSONObject("automatic")?.optJSONArray("candidates")
            return if(candidates==null) listOf(session.getJSONObject("node").getString("server"))
                else (0 until candidates.length()).map {candidates.getJSONObject(it).getJSONObject("node").getString("server")}
        }
        fun chainNodes(state:JSONObject):List<JSONObject> {
            val nodes=state.getJSONArray("nodes");val sources=state.getJSONArray("subscriptions")
            val names=(0 until sources.length()).associate {sources.getJSONObject(it).getString("id") to sources.getJSONObject(it).optString("name")}
            val all=(0 until nodes.length()).map {nodes.getJSONObject(it)};val duplicates=all.groupingBy {it.optString("name")}.eachCount();val used=mutableSetOf<String>()
            return all.mapIndexed {index,node ->
                val source=if(node.optBoolean("_local")) "单独节点" else names[node.optString("_sourceId")] ?: "原有节点"
                var label=node.optString("name");if((duplicates[label] ?: 0)>1)label+=" · $source · ${index+1}"
                while(!used.add(label))label+=" · ${index+1}"
                JSONObject(node.toString()).put("_displayName",label)
            }
        }
    }
    private fun key(): SecretKey = synchronized(keyLock) {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(ALIAS, null) as? SecretKey)?.let { return@synchronized it }
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
        }.generateKey()
    }
    internal fun sealDocument(bytes:ByteArray):ByteArray {
        val c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.ENCRYPT_MODE,key());return c.iv+c.doFinal(bytes)
    }
    internal fun openDocument(bytes:ByteArray):ByteArray {
        require(bytes.size>=29){"加密配置文件无效"}
        val c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.DECRYPT_MODE,key(),GCMParameterSpec(128,bytes.copyOfRange(0,12)))
        return c.doFinal(bytes.copyOfRange(12,bytes.size))
    }
    fun load(): JSONObject = synchronized(lock) {
        val value = prefs.getString("profile", null) ?: return@synchronized normalize(JSONObject().put("nodes", JSONArray()).put("direct", JSONArray()).put("selected", 0))
        val bytes = Base64.decode(value, Base64.NO_WRAP)
        require(bytes.size >= 29)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, bytes.copyOfRange(0, 12)))
        val decoded=String(cipher.doFinal(bytes.copyOfRange(12, bytes.size)),Charsets.UTF_8)
        normalize(JSONObject(decoded)).also {if(it.toString()!=decoded) save(it)}
    }
    fun initializeFreshInstall()=synchronized(lock) {
        if(prefs.contains("profile")) {
            val existing=load()
            // Older releases have no startup marker. Fetch missing data once,
            // while retaining every saved policy and explicit on/off choice.
            if(!existing.has("geodata") && !existing.has("firstRunData")) save(existing.put("firstRunData",true))
            return@synchronized
        }
        val state=load().put("mode","rule").put("firstRunData",true)
            .put("automatic",MobileDefaults.automatic())
            .put("adblock",JSONObject().put("enabled",true).put("exceptions",JSONArray()))
            .put("routing",MobileDefaults.routing())
        save(state)
    }
    fun updateMode(mode:String)=synchronized(lock) {
        require(mode in MobileDefaults.modes)
        if(FullConfigStore(appContext).meta().enabled){FullConfigStore(appContext).control("mode",JSONObject().put("mode",mode));return@synchronized}
        if(PrismVpnService.stage=="已连接") {
            val before=load().optString("mode","rule");val status=JSONObject(CoreBridge.status())
            val result=JSONObject(CoreBridge.runtimeControl(JSONObject().put("action","mode").put("mode",mode).put("sessionId",status.getString("sessionId")).put("revision",status.getString("configRevision")).toString()))
            check(!result.has("error")){result.optString("error")}
            try{save(load().put("mode",mode))}catch(e:Exception){CoreBridge.runtimeControl(JSONObject().put("action","mode").put("mode",before).put("sessionId",status.getString("sessionId")).put("revision",result.getString("revision")).toString());throw e}
            return@synchronized
        }
        requireIdle()
        save(load().put("mode",mode))
    }
    fun updateAppRouting(expected:String,next:JSONObject)=synchronized(lock) {
        requireIdle();val state=load()
        check((state.optJSONObject("appRouting")?.toString() ?: "{}")==expected) {"应用分流已变化，请重新打开后修改"}
        AppRouting.parse(next,ownPackage).checkInstalled(appContext)
        state.put("appRouting",next);save(state)
    }
    fun updateDns(expected:String,next:JSONObject)=synchronized(lock) {
        requireIdle();val state=load()
        check((state.optJSONObject("dns")?.toString() ?: "{}")==expected) {"DNS 配置已变化，请重新打开后修改"}
        val validation=JSONObject(CoreBridge.validateDns(next.toString()))
        require(!validation.has("error")){validation.optString("error")}
        state.put("dns",next)
        if(state.getJSONArray("nodes").length()>0) {
            val result=JSONObject(CoreBridge.validateSession(buildSession(state).toString()))
            require(!result.has("error")){"DNS、节点或现有策略不受支持，请先检查配置"}
        }
        save(state)
    }
    /** A draft is independent of the running session and shares existing encryption. */
    fun saveDocument(expected: String, next: JSONObject)=synchronized(lock) {
        val state=load()
        check((state.optJSONObject("fullDocument")?.toString() ?: "{}")==expected) {"配置草稿已变化，请重新打开"}
        val result=JSONObject(CoreBridge.previewDocument(next.toString()))
        require(!result.has("error")){result.optString("error")}
        state.put("fullDocument",JSONObject(next.toString()))
        save(state)
    }
    private fun normalize(state: JSONObject): JSONObject {
        val nodes=state.getJSONArray("nodes")
        if(!state.has("subscriptions")) {
            val url=state.optString("sourceUrl")
            val sources=JSONArray()
            if((0 until nodes.length()).any {!nodes.getJSONObject(it).optBoolean("_local")})
                sources.put(JSONObject().put("id","legacy").put("name",if(url.isEmpty()) "原有节点" else "原有订阅").put("url",url).put("updatedAt",0))
            state.put("subscriptions",sources)
        }
        for(i in 0 until nodes.length()) {
            val node=nodes.getJSONObject(i)
            if(!node.has("_id")) node.put("_id",java.util.UUID.randomUUID().toString())
            if(!node.optBoolean("_local") && !node.has("_sourceId")) node.put("_sourceId","legacy")
        }
        if(!state.has("routing")) {
            val rules=JSONArray(); val old=state.optJSONArray("direct") ?: JSONArray()
            for(i in 0 until old.length()) {
                val r=old.getJSONObject(i)
                rules.put(JSONObject().put("kind",if(r.getString("kind")=="domain") "DOMAIN-SUFFIX" else "IP-CIDR")
                    .put("value",r.getString("value")).put("target","DIRECT").put("enabled",true).put("noResolve",false))
            }
            state.put("routing",JSONObject().put("version",1).put("defaultTarget","SELECTED").put("groups",JSONArray()
                .put(JSONObject().put("name","原有直连规则").put("enabled",true).put("rules",rules))))
        }
        return state
    }
    private fun requireIdle()=check(PrismVpnService.stage !in listOf("已连接","正在连接","正在断开")) {"请先断开再修改配置"}
    private fun identity(n: JSONObject)=listOf(n.optString("name"),n.optString("kind"),n.optString("server"),n.optInt("port").toString()).joinToString("\u0000")
    fun save(value: JSONObject) = synchronized(lock) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key())
        val bytes = cipher.iv + cipher.doFinal(value.toString().toByteArray(Charsets.UTF_8))
        check(prefs.edit().putString("profile", Base64.encodeToString(bytes, Base64.NO_WRAP)).commit())
    }
    fun session(): String = buildSession(load()).toString()
    private fun buildSession(profile:JSONObject):JSONObject {
        if(FullConfigStore(appContext).meta().enabled)return FullConfigStore(appContext).session(profile)
        val nodes = profile.getJSONArray("nodes")
        require(nodes.length() > 0)
        val selected = profile.optInt("selected", 0).coerceIn(0, nodes.length()-1)
        val chain=profile.optJSONObject("chain");val chainEnabled=chain?.optBoolean("enabled")==true
        val pool=if(chainEnabled)null else MergedNodes.pool(profile)
        if(pool!=null)require(pool.missingSources.isEmpty()) {"合并来源已移除，请重新配置订阅合并"}
        val selectedNode=nodes.getJSONObject(selected);val merged=pool?.aliases?.get(selectedNode.getString("_id"))
        require(chainEnabled || merged!=null) {"所选节点不在合并池中，请重新选择节点"}
        val sessionNode=JSONObject(selectedNode.toString()).put("name",if(merged==null) selectedNode.getString("name") else MergedNodes.display(merged))
        val session=JSONObject().put("node",sessionNode).put("routing",MobileDefaults.effectiveRouting(profile))
        profile.optJSONObject("dns")?.let {session.put("dns",it)}
        profile.optJSONObject("geodata")?.let {session.put("geodata",it)}
        profile.optJSONObject("adblock")?.let {session.put("adblock",it)}
        val automatic=profile.optJSONObject("automatic")
        require(!chainEnabled || automatic?.optBoolean("enabled")!=true) {"请先关闭自动优选再启用链式代理"}
        if(chainEnabled) {
            val ids=chain!!.getJSONArray("hopIds");require(ids.length() in 2..4) {"链式代理须有 2–4 个节点"};val entries=chainNodes(profile)
            val hops=JSONArray()
            for(i in 0 until ids.length()) {
                val id=ids.getString(i);val node=entries.firstOrNull {it.getString("_id")==id}
                require(node!=null) {"链式节点已移除，请重新配置链路"}
                hops.put(JSONObject().put("id",id).put("node",JSONObject(node.toString()).put("name",MergedNodes.display(node))))
            }
            session.put("chain",JSONObject().put("hops",hops).put("udpEnabled",chain.getBoolean("udpEnabled")))
        }
        if(automatic?.optBoolean("enabled")==true && !(automatic.optBoolean("useDefaultCandidates") && MobileDefaults.candidates(profile,automatic).length()<2)) {
            val ids=MobileDefaults.candidates(profile,automatic);require(ids.length() in 2..16) {"自动优选须有 2–16 个候选节点"}
            val candidates=JSONArray()
            val represented=mutableSetOf<String>()
            for(i in 0 until ids.length()) {
                val id=ids.getString(i)
                val node=(0 until nodes.length()).map {nodes.getJSONObject(it)}.firstOrNull {it.optString("_id")==id}
                require(node!=null) {"自动优选候选已移除，请重新配置候选节点"}
                val entry=pool!!.aliases[id];require(entry!=null) {"自动优选候选不在合并池中，请重新配置"}
                require(represented.add(entry.getString("_id"))) {"自动优选候选经合并后重复，请重新配置"}
                candidates.put(JSONObject().put("id",id).put("node",JSONObject(node.toString()).put("name",MergedNodes.display(entry))))
            }
            session.put("automatic",JSONObject().put("candidates",candidates).put("intervalSeconds",automatic.getLong("intervalSeconds")).put("toleranceMs",automatic.getLong("toleranceMs"))
                .put("policy",automatic.optString("policy","url-test")).put("testUrl",automatic.optString("testUrl",MobileDefaults.testUrl)))
        }
        return session
    }
    fun updateAutomatic(expected:String,next:JSONObject)=synchronized(lock) {
        requireIdle();val state=load()
        check((state.optJSONObject("automatic")?.toString() ?: "{}")==expected) {"自动优选配置已变化，请重新打开后修改"}
        require(next.getJSONArray("candidateIds").length()<=16) {"最多 16 个候选节点"}
        require(next.getLong("intervalSeconds") in 300..3600 && next.getLong("toleranceMs") in 0..2000) {"间隔须为 300–3600 秒，容差为 0–2000 毫秒"}
        require(next.optString("policy","url-test") in listOf("url-test","fallback","load-balance")) {"候选组策略无效"}
        val testUrl=next.optString("testUrl",MobileDefaults.testUrl)
        val uri=java.net.URI(testUrl)
        require(testUrl.toByteArray(Charsets.UTF_8).size<=2048 && testUrl.none {it.isWhitespace() || it.isISOControl()} && uri.scheme=="https" && !uri.host.isNullOrEmpty() && !uri.host.contains(':') && uri.rawUserInfo==null && uri.rawQuery==null && uri.rawFragment==null && (uri.port==-1 || uri.port in 1..65535)) {"检测地址须为不含账号、查询参数或片段的 HTTPS URL（当前不支持 IPv6 目标）"}
        state.put("automatic",next)
        if(!next.getBoolean("enabled")) {save(state);return@synchronized}
        if(next.optBoolean("useDefaultCandidates") && state.getJSONArray("nodes").length()==0) {save(state);return@synchronized}
        val result=JSONObject(CoreBridge.validateSession(buildSession(state).toString()))
        require(!result.has("error")) {"自动优选候选、规则或节点配置无效"};save(state)
    }
    fun updateChain(expected:String,next:JSONObject)=synchronized(lock) {
        requireIdle();val state=load()
        check((state.optJSONObject("chain")?.toString() ?: "{}")==expected) {"链式配置已变化，请重新打开后修改"}
        require(next.getJSONArray("hopIds").length()<=4) {"链式最多 4 个节点"}
        state.put("chain",next)
        if(!next.getBoolean("enabled")) {save(state);return@synchronized}
        val session=buildSession(state)
        if(next.getBoolean("enabled")) {
            val validation=JSONObject(CoreBridge.validateChain(session.getJSONObject("chain").toString()))
            require(!validation.has("error")) {validation.optString("error")}
        }
        val validation=JSONObject(CoreBridge.validateSession(session.toString()))
        require(!validation.has("error")) {"链式节点、规则或协议参数无效"};save(state)
    }
    fun updateMerge(expected:String,next:JSONObject)=synchronized(lock) {
        requireIdle();val state=load()
        check((state.optJSONObject("merge")?.toString() ?: "{}")==expected) {"订阅合并配置已变化，请重新打开后修改"}
        state.put("merge",next);val pool=MergedNodes.pool(state)
        require(pool.missingSources.isEmpty()) {"合并来源已移除，请重新选择来源"}
        require(pool.nodes.isNotEmpty()) {"合并池为空，请选择有节点的来源"}
        val nodes=state.getJSONArray("nodes");val current=nodes.optJSONObject(state.optInt("selected"))?.optString("_id")
        if(current !in pool.aliases) {
            val first=pool.nodes.first().getString("_id")
            for(i in 0 until nodes.length()) if(nodes.getJSONObject(i).getString("_id")==first) state.put("selected",i)
        }
        val result=JSONObject(CoreBridge.validateSession(buildSession(state).toString()))
        require(!result.has("error")) {"合并池、优选或规则配置无效，请先调整候选"};save(state)
    }
    fun updateRouting(expected: String, next: JSONObject)=synchronized(lock) {
        requireIdle()
        val state=load()
        check(state.getJSONObject("routing").toString()==expected) {"规则已被其他页面修改，请重新打开后编辑"}
        val result=JSONObject(CoreBridge.routing(JSONObject().put("action","validate").put("routing",next).put("home",home).put("geodata",state.optJSONObject("geodata")).put("adblock",state.optJSONObject("adblock")).toString()))
        require(!result.has("error")) {result.optString("error")}
        state.put("routing",next); save(state)
    }
    fun updateGeodata(expected:String,next:JSONObject)=synchronized(lock) {
        requireIdle();val state=load()
        check((state.optJSONObject("geodata")?.toString() ?: "{}")==expected) {"地区数据已变化，请重新打开后更新"}
        val inspect=JSONObject(CoreBridge.geodata(JSONObject().put("home",home).put("snapshot",next).toString()))
        require(!inspect.has("error")) {inspect.optString("error")}
        val validated=JSONObject(CoreBridge.routing(JSONObject().put("action","validate").put("routing",state.getJSONObject("routing")).put("home",home).put("geodata",next).put("adblock",state.optJSONObject("adblock")).toString()))
        require(!validated.has("error")) {validated.optString("error")}
        state.put("geodata",next);save(state)
    }
    fun updateAdblock(expected:String,next:JSONObject)=synchronized(lock) {
        requireIdle();val state=load()
        check((state.optJSONObject("adblock")?.toString() ?: "{}")==expected) {"广告设置已变化，请重新打开后修改"}
        val validated=JSONObject(CoreBridge.routing(JSONObject().put("action","validate").put("routing",state.getJSONObject("routing")).put("home",home).put("geodata",state.optJSONObject("geodata")).put("adblock",next).toString()))
        require(!validated.has("error")) {validated.optString("error")};state.put("adblock",next);save(state)
    }
    fun import(raw: String, append: Boolean, sourceUrl: String? = null, sourceId: String? = null, sourceName: String? = null): String = synchronized(lock) {
        require(raw.length <= 4 * 1024 * 1024) { "导入内容超过 4 MiB" }
        requireIdle()
        val imported = JSONObject(CoreBridge.importProfile(raw))
        require(!imported.has("error")) { imported.optString("error") }
        val incoming = imported.getJSONArray("nodes")
        if (append) require(incoming.length() == 1) { "添加单个节点时只能输入一个节点" }
        val state = load()
        val oldNodes = state.getJSONArray("nodes")
        val selectedId = oldNodes.optJSONObject(state.optInt("selected"))?.optString("_id")
        val sources=state.getJSONArray("subscriptions")
        var id=sourceId
        if(!append && id==null) {
            for(i in 0 until sources.length()) if(sources.getJSONObject(i).optString("url")==sourceUrl.orEmpty() && sourceUrl!=null) id=sources.getJSONObject(i).getString("id")
            if(id==null) id=if(sourceUrl==null) "pasted" else java.util.UUID.randomUUID().toString()
        }
        val next=JSONArray(); val previous=mutableListOf<JSONObject>()
        for(i in 0 until oldNodes.length()) {
            val node=oldNodes.getJSONObject(i)
            if(!append && node.optString("_sourceId")==id) previous.add(node) else next.put(node)
        }
        for(i in 0 until incoming.length()) {
            val node=incoming.getJSONObject(i)
            val old=previous.indexOfFirst {identity(it)==identity(node)}.takeIf {it>=0}?.let {previous.removeAt(it)}
            node.put("_id",old?.optString("_id") ?: java.util.UUID.randomUUID().toString())
                .put("_favorite",old?.optBoolean("_favorite") ?: false)
            if(append) node.put("_local",true) else node.put("_sourceId",id)
            next.put(node)
        }
        require(next.length() <= 2000) { "最多保存 2000 个节点" }
        var selection = 0
        for (i in 0 until next.length()) if (next.getJSONObject(i).optString("_id") == selectedId) { selection = i; break }
        state.put("nodes", next).put("selected", selection)
        if(!append) {
            var source: JSONObject?=null
            for(i in 0 until sources.length()) if(sources.getJSONObject(i).optString("id")==id) source=sources.getJSONObject(i)
            if(source==null) {require(sources.length()<30) {"最多保存 30 个订阅"}; source=JSONObject().put("id",id); sources.put(source)}
            source.put("name",sourceName?.trim()?.take(80)?.takeIf {it.isNotEmpty()} ?: source.optString("name").ifEmpty {if(sourceUrl==null) "粘贴导入" else "订阅 ${sources.length()}"})
                .put("url",sourceUrl ?: source.optString("url")).put("updatedAt",System.currentTimeMillis())
        }
        save(state)
        "已保存 ${incoming.length()} 个节点；跳过 ${imported.optInt("skipped")} 项，其他订阅和单独节点已保留。"
    }
    fun removeNode(id: String)=synchronized(lock) {
        requireIdle(); val state=load(); val nodes=state.getJSONArray("nodes")
        val selected=nodes.optJSONObject(state.optInt("selected"))?.optString("_id")
        val next=JSONArray(); for(i in 0 until nodes.length()) if(nodes.getJSONObject(i).optString("_id")!=id) next.put(nodes.getJSONObject(i))
        var index=0; for(i in 0 until next.length()) if(next.getJSONObject(i).optString("_id")==selected) index=i
        state.put("nodes",next).put("selected",index); save(state)
    }
    fun removeSource(id: String)=synchronized(lock) {
        requireIdle(); val state=load(); val nodes=state.getJSONArray("nodes"); val sources=state.getJSONArray("subscriptions")
        val selected=nodes.optJSONObject(state.optInt("selected"))?.optString("_id")
        val next=JSONArray(); for(i in 0 until nodes.length()) if(nodes.getJSONObject(i).optString("_sourceId")!=id) next.put(nodes.getJSONObject(i))
        val retained=JSONArray(); for(i in 0 until sources.length()) if(sources.getJSONObject(i).optString("id")!=id) retained.put(sources.getJSONObject(i))
        var index=0; for(i in 0 until next.length()) if(next.getJSONObject(i).optString("_id")==selected) index=i
        state.put("nodes",next).put("subscriptions",retained).put("selected",index); save(state)
    }
    fun favorite(id: String)=synchronized(lock) {
        val state=load(); val nodes=state.getJSONArray("nodes")
        val entry=MergedNodes.pool(state).aliases[id] ?: return@synchronized
        val aliases=entry.optJSONArray("_mergeAliases")?.let {a->(0 until a.length()).map {a.getString(it)}.toSet()} ?: setOf(id)
        val favorite=!entry.optBoolean("_favorite")
        for(i in 0 until nodes.length()) nodes.getJSONObject(i).let {if(it.optString("_id") in aliases) it.put("_favorite",favorite)}
        save(state)
    }
    fun select(id: String)=synchronized(lock) {
        requireIdle(); val state=load(); val nodes=state.getJSONArray("nodes")
        require(id in MergedNodes.pool(state).aliases) {"节点不在当前选择池中"}
        for(i in 0 until nodes.length()) if(nodes.getJSONObject(i).optString("_id")==id) state.put("selected",i)
        save(state)
    }
}
