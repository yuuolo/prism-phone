package dev.prism.android

import android.content.Context
import android.util.AtomicFile
import android.util.Base64
import org.json.*
import java.io.*
import java.net.URL
import java.security.MessageDigest
import java.util.UUID
import javax.net.ssl.HttpsURLConnection

/** Separate encrypted file: large provider snapshots never inflate legacy preferences. */
class FullConfigStore(context:Context) {
    private val app=context.applicationContext
    private val file=AtomicFile(File(app.filesDir,"full-config-v1.bin"))
    private val cipher=ProfileStore(app)
    data class Meta(val enabled:Boolean,val name:String,val revision:String,val mode:String,val nextRefreshAt:Long,val notice:String)
    data class Prepared(val document:JSONObject,val result:JSONObject,val cache:JSONObject,val refreshSeconds:Long=0)
    companion object {
        private val lock=Any()
        @Volatile private var remembered:Meta?=null
        @Volatile private var refreshFailure=""
        internal fun reportRefreshFailure(){refreshFailure="provider 刷新暂不可用，当前运行配置保留"}
        private const val MAX_FILE=32*1024*1024
    }
    private fun metadata(s:JSONObject)=Meta(s.optBoolean("enabled"),s.optJSONObject("active")?.optJSONObject("document")?.optString("name") ?: "完整配置",s.optString("revision","initial"),s.optJSONObject("active")?.optString("mode","rule") ?: "rule",s.optLong("nextRefreshAt"),s.optString("providerNotice"))
    private fun fallback():JSONObject {
        val old=if(!file.baseFile.exists())cipher.load().optJSONObject("fullDocument") else null
        return JSONObject().put("version",1).put("revision","initial").put("enabled",false).also {if(old!=null)it.put("draft",old)}
    }
    private fun read(fallback:JSONObject):JSONObject {
        if(!file.baseFile.exists() && !File(file.baseFile.path+".bak").exists())return fallback
        val encrypted=file.openRead().use {input ->
            val out=ByteArrayOutputStream();val buf=ByteArray(65536)
            while(true){val n=input.read(buf);if(n<0)break;require(out.size()+n<=MAX_FILE+64){"完整配置文件过大"};out.write(buf,0,n)}
            out.toByteArray()
        }
        val state=JSONObject(String(cipher.openDocument(encrypted),Charsets.UTF_8))
        require(state.getInt("version")==1){"完整配置文件版本不受支持"}
        return state
    }
    fun load():JSONObject {val fallback=fallback();return synchronized(lock){read(fallback).also{remembered=metadata(it)}}}
    fun meta():Meta=(remembered ?: metadata(load())).let{if(refreshFailure.isEmpty())it else it.copy(notice=refreshFailure)}
    fun document(s:JSONObject):JSONObject?=s.optJSONObject("draft") ?: s.optJSONObject("active")?.optJSONObject("document")
    private fun commit(state:JSONObject,apply:(()->Unit)?=null) {
        val bytes=state.toString().toByteArray(Charsets.UTF_8);require(bytes.size<=MAX_FILE){"完整配置与缓存超过 32 MiB"}
        val encrypted=cipher.sealDocument(bytes)
        val old=if(file.baseFile.exists())file.openRead().use{it.readBytes()}else null
        val out=file.startWrite();var applied=false
        try {
            out.write(encrypted);out.flush();out.fd.sync()
            apply?.invoke();applied=apply!=null
            file.finishWrite(out)
            val expected=MessageDigest.getInstance("SHA-256").digest(encrypted)
            val actual=MessageDigest.getInstance("SHA-256");file.openRead().use{input->val b=ByteArray(65536);while(true){val n=input.read(b);if(n<0)break;actual.update(b,0,n)}}
            check(MessageDigest.isEqual(expected,actual.digest())){"完整配置写入校验失败"}
            remembered=metadata(state)
            refreshFailure=""
        } catch(e:Exception) {
            file.failWrite(out)
            if(applied)CoreBridge.stop() // A persistence failure cannot leave an unsaved live policy running.
            if(old!=null){val restore=file.startWrite();try{restore.write(old);file.finishWrite(restore)}catch(f:Exception){file.failWrite(restore);throw f}} else file.delete()
            throw e
        }
    }
    fun saveDraft(expected:String,next:JSONObject) {
        val validation=JSONObject(CoreBridge.previewDocument(next.toString()));require(!validation.has("error")){validation.optString("error")}
        val fallback=fallback()
        synchronized(lock){val state=read(fallback);check(state.optString("revision","initial")==expected){"配置已变化，请重新打开"}
            state.put("draft",JSONObject(next.toString())).put("revision",UUID.randomUUID().toString());commit(state)}
    }
    private fun download(request:JSONObject,deadline:Long,continueWork:()->Boolean):ByteArray {
        val address=request.getString("url")
        val proxy=request.optString("proxy","DIRECT")
        val headers=request.optJSONObject("headers") ?: JSONObject()
        val live=if(proxy!="DIRECT")JSONObject(CoreBridge.runtimeControl("{\"action\":\"groups\"}")).also{require(!it.has("error")){"指定代理下载须先连接已有配置"}}else null
        var url=URL(address)
        val origin=url
        repeat(5){
            check(continueWork()&&!Thread.currentThread().isInterrupted){"provider 更新已取消"}
            require(url.protocol=="https"&&url.userInfo==null&&url.ref==null){"provider 地址或重定向不受支持"}
            if(LocalNetworkAccess.needsPermission(app,url.host))require(LocalNetworkAccess.granted(app)){"请先允许局域网访问，再更新此 provider"}
            val remaining=(deadline-android.os.SystemClock.elapsedRealtime()).coerceAtMost(15000).toInt();check(remaining>0){"provider 更新超时"}
            require(headers.length()==0 || ProviderRequestPolicy.sameOrigin(origin,url)){"带自定义请求头的 provider 不允许跨来源重定向"}
            if(live!=null){
                val response=JSONObject(CoreBridge.providerDownload(JSONObject().put("url",url.toString()).put("proxy",proxy).put("header",headers)
                    .put("sessionId",live.getString("sessionId")).put("revision",live.getString("revision")).put("timeoutMs",remaining).toString()))
                require(!response.has("error")){response.optString("error")}
                val code=response.getInt("status")
                if(code in listOf(301,302,303,307,308)){
                    require(!response.isNull("location")){"provider 重定向缺少地址"};url=URL(url,response.getString("location"))
                }else{
                    require(code==200){"provider 请求未成功，原配置保留"}
                    val bytes=Base64.decode(response.getString("body"),Base64.NO_WRAP)
                    require(bytes.isNotEmpty()&&bytes.size<=4*1024*1024){"provider 内容为空或过大"};return bytes
                }
                return@repeat
            }
            val manager=app.getSystemService(android.net.ConnectivityManager::class.java)
            val active=manager.activeNetwork;val activeCaps=active?.let{manager.getNetworkCapabilities(it)}
            val physical=if(active!=null&&activeCaps?.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)==false)active else manager.allNetworks
                .mapNotNull{network->manager.getNetworkCapabilities(network)?.takeIf{it.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)&&!it.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN)}?.let{network to it}}
                .maxByOrNull{(_,caps)->ProviderNetworkPreference.score(
                    caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                    activeCaps!=null&&listOf(android.net.NetworkCapabilities.TRANSPORT_WIFI,android.net.NetworkCapabilities.TRANSPORT_CELLULAR,android.net.NetworkCapabilities.TRANSPORT_ETHERNET).any{caps.hasTransport(it)&&activeCaps.hasTransport(it)},
                    caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI),caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET))}?.first
                ?: error("没有可用的系统物理网络")
            val c=physical.openConnection(url) as HttpsURLConnection
            c.connectTimeout=remaining;c.readTimeout=remaining;c.instanceFollowRedirects=false;c.useCaches=false
            c.setRequestProperty("User-Agent","Prism-Android/${BuildConfig.VERSION_NAME}");c.setRequestProperty("Accept-Encoding","identity")
            headers.keys().forEach{key->val values=headers.getJSONArray(key);for(i in 0 until values.length()){
                if(i==0)c.setRequestProperty(key,values.getString(i))else c.addRequestProperty(key,values.getString(i))
            }}
            try {
                val code=c.responseCode
                if(code in listOf(301,302,303,307,308)){url=URL(url,c.getHeaderField("Location") ?: error("provider 重定向缺少地址"))}
                else {
                    require(code==200){"provider 请求未成功，原配置保留"}
                    val out=ByteArrayOutputStream();c.inputStream.use {input->val b=ByteArray(16384);while(true){
                        check(continueWork()&&!Thread.currentThread().isInterrupted){"provider 更新已取消"}
                        check(android.os.SystemClock.elapsedRealtime()<deadline){"provider 更新超时"}
                        c.readTimeout=(deadline-android.os.SystemClock.elapsedRealtime()).coerceIn(1,15000).toInt()
                        val n=input.read(b);if(n<0)break;require(out.size()+n<=4*1024*1024){"provider 超过 4 MiB"};out.write(b,0,n)
                    }}
                    require(out.size()>0){"provider 返回空内容"};return out.toByteArray()
                }
            } finally {c.disconnect()}
        }
        error("provider 重定向次数过多")
    }
    fun prepare(document:JSONObject,useCache:Boolean,continueWork:()->Boolean={true}):Prepared {
        fun continuing(){check(continueWork()&&!Thread.currentThread().isInterrupted){"provider 更新已取消"}}
        continuing()
        var plan=JSONObject(CoreBridge.documentControl(JSONObject().put("action","plan").put("document",document).toString()))
        require(!plan.has("error")){plan.optString("error")}
        val stored=load();val previous=stored.optJSONObject("cache") ?: JSONObject();val imports=stored.optJSONObject("imports") ?: JSONObject();val cache=JSONObject()
        val allRequests=mutableListOf<JSONObject>();val seen=mutableSetOf<String>()
        val deadline=android.os.SystemClock.elapsedRealtime()+90000;var total=0L
        val acquire:(JSONArray)->JSONObject={requests->
            val phaseCache=JSONObject()
            for(i in 0 until requests.length()) {
                continuing()
                val r=requests.getJSONObject(i);val key=r.getString("key")
                require(seen.add(key)&&seen.size<=32){"两阶段外部资源重复或超过 32 项"};allRequests.add(r)
                val bytes=if(useCache||r.optString("kind")=="file"){
                    val content=imports.optString(key).ifEmpty{previous.optString(key)}
                    require(content.isNotEmpty()&&content.length<=4*1024*1024*4/3+8){"缺少匹配的 provider 缓存或内容超限，请先更新或导入"}
                    Base64.decode(content,Base64.NO_WRAP)
                }else{
                    require(r.optString("kind")=="http"){"文件 provider 请先导入内容，不能自动读取配置内路径"}
                    try{download(r,deadline,continueWork)}catch(_:Exception){throw IllegalStateException("provider 更新失败，原配置保留；请检查下载代理、请求头、重定向、证书和文件大小。指定代理须先连接已有配置，不会回退直连")}
                }
                total+=bytes.size;require(bytes.isNotEmpty()&&bytes.size<=4*1024*1024&&total<=16*1024*1024){"外部资源单项超过 4 MiB 或合计超过 16 MiB"}
                val encoded=Base64.encodeToString(bytes,Base64.NO_WRAP);cache.put(key,encoded);phaseCache.put(key,encoded)
            }
            phaseCache
        }
        var providerCache=acquire(plan.getJSONArray("requests"))
        if(plan.optString("phase")=="singbox-source"){
            continuing()
            plan=JSONObject(CoreBridge.documentControl(JSONObject().put("action","resolveSources").put("document",plan.getJSONObject("document")).put("contents",providerCache).toString()))
            require(!plan.has("error")){plan.optString("error")}
            require(plan.getString("phase")=="clash"){"远程规则集未解析完成"}
            providerCache=acquire(plan.getJSONArray("requests"))
        }
        continuing()
        val profile=cipher.load()
        val response=JSONObject(CoreBridge.documentControl(JSONObject().put("action","prepare").put("document",plan.getJSONObject("document"))
            .put("contents",providerCache).put("home",app.filesDir.absolutePath).put("geodata",profile.optJSONObject("geodata"))
            .put("adblock",profile.optJSONObject("adblock")).toString()))
        require(!response.has("error")){response.optString("error")}
        checkApps(response.optBoolean("needsApps"),response.optJSONArray("packages") ?: JSONArray())
        val interval=allRequests.filter{it.optString("kind")=="http"&&it.optLong("interval")>0}.minOfOrNull{it.getLong("interval").coerceAtLeast(60)} ?: 0
        return Prepared(document,response,cache,interval)
    }
    fun providerImports(document:JSONObject):JSONArray{
        val plan=JSONObject(CoreBridge.documentControl(JSONObject().put("action","plan").put("document",document).toString()))
        require(!plan.has("error")){plan.optString("error")}
        val requests=plan.getJSONArray("requests")
        if(plan.optString("phase")!="singbox-source")return requests
        val state=load();val contents=JSONObject()
        for(i in 0 until requests.length()){
            val key=requests.getJSONObject(i).getString("key")
            val value=state.optJSONObject("imports")?.optString(key).orEmpty().ifEmpty{state.optJSONObject("cache")?.optString(key).orEmpty()}
            if(value.isEmpty())return requests
            contents.put(key,value)
        }
        val resolved=JSONObject(CoreBridge.documentControl(JSONObject().put("action","resolveSources").put("document",plan.getJSONObject("document")).put("contents",contents).toString()))
        if(!resolved.has("error")){
            val extra=resolved.getJSONArray("requests");for(i in 0 until extra.length())requests.put(extra.getJSONObject(i))
        }
        return requests
    }
    private fun checkApps(needed:Boolean,packages:JSONArray) {
        if(!needed)return
        check(SocketOwners.available()){"此系统不能查询应用连接归属，请使用 VPN 应用包含/排除"}
        for(i in 0 until packages.length()) {
            require(runCatching{app.packageManager.getApplicationInfo(packages.getString(i),0)}.isSuccess){"包名规则包含未安装或不可见应用；请先安装或修改规则"}
        }
    }
    private fun session(state:JSONObject,profile:JSONObject):JSONObject {
        val active=state.getJSONObject("active");val snapshot=JSONObject(active.getJSONObject("snapshot").toString())
        checkApps(active.optBoolean("needsApps"),active.optJSONArray("packages") ?: JSONArray())
        snapshot.put("mode",active.optString("mode",snapshot.optString("mode","rule")))
        return JSONObject().put("fullConfig",snapshot).put("fullName",active.getJSONObject("document").getString("name"))
            .put("home",app.filesDir.absolutePath).put("geodata",profile.optJSONObject("geodata"))
            .put("adblock",profile.optJSONObject("adblock")).put("selections",active.optJSONObject("selections") ?: JSONObject())
    }
    fun session(profile:JSONObject):JSONObject=session(load(),profile)
    fun activate(expected:String,prepared:Prepared,preserveDraft:Boolean=false) {
        val profile=cipher.load();val fallback=fallback()
        synchronized(lock) {
            check(PrismVpnService.stage !in listOf("正在连接","正在断开")){"请等待连接状态稳定"}
            val state=read(fallback);check(state.optString("revision","initial")==expected){"配置已变化，请重新打开"}
            val old=state.optJSONObject("active");val snapshot=prepared.result.getJSONObject("snapshot")
            val sourceMode=snapshot.optString("mode","rule")
            val mode=if(old?.optJSONObject("snapshot")?.optString("mode","rule")==sourceMode)(old?.optString("mode",sourceMode) ?: sourceMode) else sourceMode
            state.put("active",JSONObject().put("document",prepared.document).put("snapshot",snapshot).put("mode",mode).put("digest",prepared.result.getString("digest"))
                .put("needsApps",prepared.result.optBoolean("needsApps")).put("packages",prepared.result.optJSONArray("packages") ?: JSONArray())
                .put("selections",old?.optJSONObject("selections") ?: JSONObject()))
            if(!preserveDraft){state.remove("draft");state.remove("imports")}
            state.put("enabled",true).put("cache",prepared.cache).put("revision",UUID.randomUUID().toString())
                .put("refreshSeconds",prepared.refreshSeconds).put("nextRefreshAt",if(prepared.refreshSeconds>0)System.currentTimeMillis()+prepared.refreshSeconds*1000 else 0).put("providerNotice","")
            val request=session(state,profile)
            require(ProfileStore.sessionServers(request).none{LocalNetworkAccess.needsPermission(app,it)&&!LocalNetworkAccess.granted(app)}){"新配置需要局域网权限，请先授权"}
            if(PrismVpnService.stage=="已连接") {
                val status=JSONObject(CoreBridge.status());check(status.optBoolean("running")){"内核状态已变化"}
                commit(state){val r=JSONObject(CoreBridge.runtimeControl(JSONObject().put("action","applyFull").put("session",request)
                    .put("sessionId",status.getString("sessionId")).put("revision",status.getString("configRevision")).toString()));check(!r.has("error")){r.optString("error")}}
            } else commit(state)
        }
    }
    fun refreshActive(alive:()->Boolean) {
        val before=load();if(!before.optBoolean("enabled")||!alive())return
        val revision=before.optString("revision");val active=before.getJSONObject("active")
        try {
            val prepared=prepare(active.getJSONObject("document"),false,alive);if(!alive())return
            if(prepared.result.getString("digest")==active.optString("digest")) {
                synchronized(lock){val current=read(JSONObject());if(current.optString("revision")!=revision||!current.optBoolean("enabled")||!alive())return
                    current.put("cache",prepared.cache).put("providerNotice","").put("nextRefreshAt",if(prepared.refreshSeconds>0)System.currentTimeMillis()+prepared.refreshSeconds*1000 else 0);commit(current)}
            } else activate(revision,prepared,true)
        } catch(_:Exception) {
            if(!alive())return
            synchronized(lock){val current=read(JSONObject());if(current.optString("revision")!=revision||!current.optBoolean("enabled"))return
                current.put("providerNotice","provider 更新失败，继续使用原配置").put("nextRefreshAt",System.currentTimeMillis()+current.optLong("refreshSeconds",300).coerceAtLeast(60)*1000);commit(current)}
        }
    }
    fun disable() {val fallback=fallback();synchronized(lock){check(PrismVpnService.stage !in listOf("已连接","正在连接","正在断开")){"请先断开再切回节点模式"};val s=read(fallback);s.put("enabled",false).put("revision",UUID.randomUUID().toString());commit(s)}}
    fun importProvider(expected:String,key:String,content:String) {
        require(key.matches(Regex("[0-9a-f]{64}"))&&content.length<=4*1024*1024*4/3+8){"provider 文件或标识无效"}
        val fallback=fallback();synchronized(lock){val s=read(fallback);check(s.optString("revision","initial")==expected){"配置已变化，请重新打开"}
            val imports=s.optJSONObject("imports") ?: JSONObject();imports.put(key,content);require(imports.length()<=32){"导入文件过多"}
            s.put("imports",imports).put("revision",UUID.randomUUID().toString());commit(s)}
    }
    fun control(action:String,fields:JSONObject) {
        val fallback=fallback();synchronized(lock){val s=read(fallback);check(s.optBoolean("enabled")){"当前不是完整配置模式"}
            val active=s.getJSONObject("active");val status=JSONObject(CoreBridge.status());val running=status.optBoolean("running")
            if(action=="mode")active.put("mode",fields.getString("mode"))
            else if(action=="select")active.getJSONObject("selections").put(fields.getString("group"),fields.getString("member"))
            else error("运行操作无效")
            s.put("revision",UUID.randomUUID().toString())
            if(running)commit(s){val request=JSONObject(fields.toString()).put("action",action).put("sessionId",status.getString("sessionId")).put("revision",status.getString("configRevision"));val r=JSONObject(CoreBridge.runtimeControl(request.toString()));check(!r.has("error")){r.optString("error")}}
            else {check(action=="mode"){"请先连接再选择代理组"};commit(s)}
        }
    }
}
