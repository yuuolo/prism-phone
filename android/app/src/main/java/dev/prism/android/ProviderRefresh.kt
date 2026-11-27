package dev.prism.android

import android.content.Context
import android.os.Handler
import android.os.Looper
import java.util.concurrent.Executors

/** No alarms, wake locks, extra service, or connection restart. */
internal class ProviderRefresh(context:Context,private val alive:()->Boolean):AutoCloseable {
    private val store=FullConfigStore(context)
    private val main=Handler(Looper.getMainLooper());private val io=Executors.newSingleThreadExecutor()
    @Volatile private var closed=false
    private var busy=false
    private val tick=object:Runnable{override fun run(){
        if(closed||!alive())return
        val meta=runCatching{store.meta()}.getOrNull()
        if(!busy&&meta?.enabled==true&&meta.nextRefreshAt>0&&System.currentTimeMillis()>=meta.nextRefreshAt){
            busy=true;io.execute{try{store.refreshActive{!closed&&alive()}}catch(_:Exception){FullConfigStore.reportRefreshFailure()}finally{main.post{busy=false}}}
        }
        main.postDelayed(this,30000)
    }}
    init{main.postDelayed(tick,30000)}
    override fun close(){closed=true;main.removeCallbacksAndMessages(null);io.shutdownNow()}
}
