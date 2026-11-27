package dev.prism.android

import android.app.*
import android.content.Intent
import android.content.Context
import android.content.pm.ServiceInfo
import android.net.*
import android.os.*
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

class PrismVpnService : VpnService() {
    private var providerRefresh:ProviderRefresh?=null
    @Suppress("unused")
    fun lookupAppOwner(protocol:Int,local:String,localPort:Int,remote:String,remotePort:Int):String=
        SocketOwners.lookup(this,protocol,local,localPort,remote,remotePort)
    companion object {
        const val CONNECT = "dev.prism.android.CONNECT"
        const val DISCONNECT = "dev.prism.android.DISCONNECT"
        @Volatile var stage = "已断开"
        @Volatile var detail = ""
        private val events = ArrayDeque<String>()
        // Serialize across Service instances: old onDestroy cleanup must
        // finish before a newly created Service can start another core.
        private val engineSerial = Executors.newSingleThreadExecutor()
        // Access owner/pendingVpn only on engineSerial.
        private var nativeOwner: PrismVpnService? = null
        private var pendingVpn: Network? = null
        @Volatile private var visibleService: PrismVpnService? = null
        @Synchronized fun logs() = events.toList()
        fun flushTraffic(done: ()->Unit) {
            engineSerial.execute {
                nativeOwner?.checkpointTraffic()
                Handler(Looper.getMainLooper()).post {done()}
            }
        }
        fun clearTraffic(context: Context,done: (Boolean)->Unit) {
            engineSerial.execute {
                val ok=runCatching {
                    val owner=nativeOwner
                    if(owner?.trafficRecorder!=null) owner.trafficRecorder!!.clear(CoreBridge.traffic())
                    else TrafficHistory.get(context).clear()
                }.isSuccess
                Handler(Looper.getMainLooper()).post {done(ok)}
            }
        }
        @Synchronized private fun log(value: String) { events.addFirst(value); while (events.size > 30) events.removeLast() }
    }
    private val serial get() = engineSerial
    private val main = Handler(Looper.getMainLooper())
    private val generation = AtomicInteger()
    private var descriptor: ParcelFileDescriptor? = null
    private var callback: ConnectivityManager.NetworkCallback? = null
    private var defaultCallback: ConnectivityManager.NetworkCallback? = null
    private var destroyed = false
    private var vpnNetwork: Network? = null
    @Volatile private var activeCoreTicket = -1
    private var latestStartId = 0
    private var trafficRecorder: TrafficRecorder?=null
    private var proxySummary=""
    private val trafficTick=object : Runnable {
        override fun run() {
            if(destroyed) return
            serial.execute {if(nativeOwner===this@PrismVpnService) {
                checkpointTraffic()
                runCatching {CoreBridge.proxyControl("{\"action\":\"status\"}")}
            }}
            main.postDelayed(this,15000)
        }
    }
    private fun checkpointTraffic() {
        runCatching {trafficRecorder?.capture(CoreBridge.traffic())}
            .onFailure {log("流量统计暂时无法保存，将在下次检查点重试")}
    }
    private fun publish(value: String, message: String = "") {
        if(visibleService!==this) return
        stage = value; detail = message; log(if (message.isEmpty()) value else "$value：$message")
    }
    override fun onCreate() {
        super.onCreate()
        visibleService=this; stage="已断开"; detail=""
        getSystemService(NotificationManager::class.java).createNotificationChannel(NotificationChannel("vpn", "VPN 连接", NotificationManager.IMPORTANCE_LOW))
    }
    private fun notification(): Notification {
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this, 1, Intent(this, PrismVpnService::class.java).setAction(DISCONNECT), PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(this, "vpn").setSmallIcon(dev.prism.android.R.drawable.ic_prism).setContentTitle("Prism Android")
            .setContentText(if(proxySummary.isEmpty()) "VPN 正在连接或运行" else "VPN 运行 · $proxySummary").setContentIntent(open).setOngoing(true).addAction(Notification.Action.Builder(null, "断开", stop).build()).build()
    }
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        latestStartId=startId
        if (intent?.action != CONNECT) { disconnect(); return START_NOT_STICKY }
        try {
            if (Build.VERSION.SDK_INT >= 34) startForeground(1, notification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            else startForeground(1, notification())
        } catch (_: Exception) { stopSelfResult(startId); publish("连接失败", "系统未允许 VPN 前台服务"); return START_NOT_STICKY }
        // Every foreground start must satisfy the OS obligation, including a
        // duplicate CONNECT delivered while this service is already starting.
        if (stage == "已连接" || stage == "正在连接") return START_NOT_STICKY
        val ticket = generation.incrementAndGet()
        publish("正在连接")
        serial.execute {
            try {
                if (ticket != generation.get()) return@execute
                nativeOwner?.takeIf {it!==this}?.cleanup()
                awaitDetached(true)
                check(prepare(this) == null) { "请重新授权 VPN" }
                val profileStore=ProfileStore(this)
                val appRouting=AppRouting.parse(profileStore.load().optJSONObject("appRouting"),packageName)
                appRouting.checkInstalled(this)
                val config = profileStore.session()
                if(ProfileStore.sessionServers(JSONObject(config)).any {LocalNetworkAccess.needsPermission(this,it)}) throw LocalNetworkPermissionRequired()
                val validation = JSONObject(CoreBridge.validateSession(config))
                check(!validation.has("error"))
                val builder = Builder().setSession("Prism Android").setMtu(1500).setBlocking(false)
                    .addAddress("172.19.0.1", 30).addDnsServer("172.19.0.2").addRoute("0.0.0.0", 0)
                    .addAddress("fdfe:dcba:9876::1", 126).addRoute("::", 0)
                    .setConfigureIntent(PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE))
                appRouting.apply(builder,this)
                val fd=builder.establish() ?: error("VPN permission revoked")
                descriptor = fd
                nativeOwner=this; activeCoreTicket=ticket
                val result = JSONObject(CoreBridge.start(fd.fd, config, filesDir.absolutePath, this))
                check(!result.has("error"))
                trafficRecorder=TrafficRecorder(TrafficHistory.get(this))
                waitForVpnRouting(ticket)
                if (ticket != generation.get()) { cleanup(); return@execute }
                main.post {
                    if (ticket == generation.get() && !destroyed) {
                        publish("已连接"); observeNetworks(); main.removeCallbacks(trafficTick); main.post(trafficTick)
                        providerRefresh?.close();providerRefresh=ProviderRefresh(this){!destroyed&&visibleService===this&&activeCoreTicket==ticket&&generation.get()==ticket&&stage=="已连接"}
                    }
                }
            } catch (error: Throwable) {
                cleanup()
                main.post { if (ticket == generation.get() && !destroyed) {
                    // Retire only delivered starts before exposing the retry
                    // state. An unqualified stopSelf can kill a newer queued
                    // startForegroundService request before it is delivered.
                    stopForeground(STOP_FOREGROUND_REMOVE); stopSelfResult(latestStartId)
                    publish("连接失败",when(error){is AppRoutingUnavailable->error.message ?: "应用分流配置不可用";is LocalNetworkPermissionRequired->"局域网节点需要局域网访问权限，请在设置授权";else->"请检查 VPN 授权、节点参数和系统限制"})
                } }
            }
        }
        return START_NOT_STICKY
    }
    private fun waitForVpnRouting(ticket: Int) {
        // establish() finishes before UID routes are applied. During reconnect
        // activeNetwork may still describe the old VPN, so also prove a packet
        // can travel through this running core and back before reporting ready.
        val manager=getSystemService(ConnectivityManager::class.java)
        val deadline=SystemClock.elapsedRealtime()+10000
        while(SystemClock.elapsedRealtime()<deadline) {
            check(ticket==generation.get())
            val network=manager.activeNetwork
            val capabilities=network?.let {manager.getNetworkCapabilities(it)}
            val link=network?.let {manager.getLinkProperties(it)}
            if(capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)==true &&
                link?.dnsServers?.any {it.hostAddress=="172.19.0.2"}==true) {
                vpnNetwork=network
                val bytes=java.io.ByteArrayOutputStream()
                java.io.DataOutputStream(bytes).apply {
                    writeShort(ticket and 65535); writeShort(0x0100); writeShort(1); repeat(3) {writeShort(0)}
                    "ready-${SystemClock.elapsedRealtime()}.prism.invalid".split('.').forEach {part -> writeByte(part.length); write(part.toByteArray(Charsets.US_ASCII))}
                    writeByte(0); writeShort(1); writeShort(1)
                }
                val query=bytes.toByteArray()
                val ready=runCatching {java.net.DatagramSocket().use {socket ->
                    socket.soTimeout=500
                    socket.connect(java.net.InetAddress.getByName("172.19.0.2"),53)
                    if(socket.localAddress.hostAddress!="172.19.0.1") return@use false
                    fun counts():VpnRouteProof.Counts {
                        val state=JSONObject(CoreBridge.status())
                        return VpnRouteProof.Counts(state.getString("sessionId"),state.getLong("tunReceived"),state.getLong("tunSent"))
                    }
                    val before=counts()
                    socket.send(java.net.DatagramPacket(query,query.size,java.net.InetAddress.getByName("172.19.0.2"),53))
                    val answer=java.net.DatagramPacket(ByteArray(4096),4096); socket.receive(answer)
                    VpnRouteProof.accepts(socket.localAddress.hostAddress ?: "",before,counts(),query,answer.data.copyOf(answer.length))
                }}.getOrDefault(false)
                if(ready) return
            }
            SystemClock.sleep(100)
        }
        error("VPN routes are not ready")
    }
    private fun observeNetworks() {
        if (callback != null) return
        val manager = getSystemService(ConnectivityManager::class.java)
        val ticket=activeCoreTicket
        fun transports(c:NetworkCapabilities)=(0..3).fold(0){bits,t->if(c.hasTransport(t))bits or (1 shl t) else bits}
        fun capabilities(c:NetworkCapabilities)=NetworkChangeState.Capabilities(transports(c),c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
            Build.VERSION.SDK_INT>=28 && !c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED))
        fun links(p:LinkProperties)=NetworkChangeState.Links(p.interfaceName,p.linkAddresses.map{it.toString()}.sorted(),p.routes.map{it.toString()}.sorted(),p.dnsServers.map{it.hostAddress ?: ""}.sorted(),if(Build.VERSION.SDK_INT>=29)p.mtu else 0)
        val state=NetworkChangeState<Network>(manager.activeNetwork?.let{manager.getNetworkCapabilities(it)}?.let{transports(it)})
        manager.allNetworks.forEach {network ->manager.getNetworkCapabilities(network)?.takeIf{it.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) && !it.hasTransport(NetworkCapabilities.TRANSPORT_VPN)}?.let {c->
            state.seed(network,capabilities(c),manager.getLinkProperties(network)?.let{links(it)})
        }}
        fun changed(reason:String) {if(!destroyed && visibleService===this && activeCoreTicket==ticket && generation.get()==ticket && stage=="已连接") {
            if(BuildConfig.DEBUG) android.util.Log.d("PrismNetwork",reason)
            runCatching{CoreBridge.networkChanged()}
        }}
        val next = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {if(state.available(network))changed("available")}
            override fun onLost(network: Network) {if(state.lost(network))changed("lost")}
            override fun onCapabilitiesChanged(network:Network,c:NetworkCapabilities) {if(state.capabilities(network,capabilities(c)))changed("capabilities")}
            override fun onLinkPropertiesChanged(network:Network,p:LinkProperties) {if(state.links(network,links(p)))changed("links")}
        }
        callback = next
        manager.registerNetworkCallback(NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), next,main)
        val defaults=object:ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network:Network,c:NetworkCapabilities) {
                // A VPN keeps its Network identity while its OS-chosen physical
                // default changes. Ignore VPN validation feedback to avoid loops.
                if(c.hasTransport(NetworkCapabilities.TRANSPORT_VPN) && state.defaultTransport(transports(c)))changed("vpn-transports")
            }
        }
        defaultCallback=defaults;manager.registerDefaultNetworkCallback(defaults,main)
    }
    private fun stopObservingNetworks() {
        val manager=getSystemService(ConnectivityManager::class.java)
        callback?.let{runCatching{manager.unregisterNetworkCallback(it)}};callback=null
        defaultCallback?.let{runCatching{manager.unregisterNetworkCallback(it)}};defaultCallback=null
    }
    /** Called only by the embedded core; never perform blocking JNI stop on this native thread. */
    fun onCoreStopped() {
        val ticket=activeCoreTicket
        if(ticket<0) return
        main.post {if(!destroyed && activeCoreTicket==ticket && generation.get()==ticket && stage in listOf("正在连接","已连接")) disconnect("内核已停止")}
    }
    fun protectSocket(fd: Int): Boolean = protect(fd)
    fun hasLocalNetworkAccess(): Boolean = LocalNetworkAccess.granted(this)
    fun onProxyStateChanged(running: Boolean,lan: Boolean,port: Int) {
        val ticket=activeCoreTicket
        if(ticket<0) return
        main.post {
            if(!destroyed && visibleService===this && activeCoreTicket==ticket && generation.get()==ticket) {
                val next=if(running) (if(lan) "局域网代理共享" else "本机代理")+" :$port" else ""
                if(next!=proxySummary) {
                    proxySummary=next; log(if(next.isEmpty()) "代理服务已停止" else next)
                    if(stage=="已连接") getSystemService(NotificationManager::class.java).notify(1,notification())
                }
            }
        }
    }
    private fun cleanup() {
        providerRefresh?.close();providerRefresh=null
        activeCoreTicket=-1
        if(nativeOwner===this) {
            runCatching {val final=CoreBridge.stopAndTraffic(); trafficRecorder?.capture(final)}
                .onFailure {runCatching {CoreBridge.stop()}; log("最后一段流量统计无法保存")}
            nativeOwner=null
        }
        trafficRecorder=null
        vpnNetwork?.let {pendingVpn=it}; vpnNetwork=null
        runCatching { descriptor?.close() }; descriptor = null
        awaitDetached(false)
    }
    private fun awaitDetached(required: Boolean) {
        val old=pendingVpn ?: return
        val manager=getSystemService(ConnectivityManager::class.java)
        val until=SystemClock.elapsedRealtime()+5000
        while(SystemClock.elapsedRealtime()<until) {
            if(manager.getNetworkCapabilities(old)==null) {pendingVpn=null; return}
            SystemClock.sleep(100)
        }
        // A newly created tun0 can otherwise inherit an old agent whose routes
        // still reference the deleted interface index. Do not race that teardown.
        if(required) error("Previous VPN routes have not been removed")
    }
    private fun disconnect(reason: String = "") {
        if (destroyed) return
        val ticket = generation.incrementAndGet()
        main.removeCallbacks(trafficTick)
        proxySummary=""
        val stopId=latestStartId
        stopObservingNetworks()
        publish("正在断开")
        serial.execute {
            cleanup()
            main.post { if (ticket == generation.get() && !destroyed) { stopForeground(STOP_FOREGROUND_REMOVE); stopSelfResult(stopId); publish("已断开", reason) } }
        }
    }
    override fun onRevoke() { main.post { disconnect("VPN 授权已撤销") } }
    override fun onDestroy() {
        destroyed = true; generation.incrementAndGet()
        main.removeCallbacks(trafficTick)
        stopObservingNetworks()
        serial.execute { cleanup() }
        if (stage != "连接失败") publish("已断开", detail)
        if(visibleService===this) visibleService=null
        super.onDestroy()
    }
}
