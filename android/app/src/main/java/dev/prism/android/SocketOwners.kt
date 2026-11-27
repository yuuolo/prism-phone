package dev.prism.android

import android.content.Context
import android.net.ConnectivityManager
import android.os.Build
import org.json.*
import java.io.File
import java.net.*

internal object ProcSocketOwners {
    private fun endpoint(text:String):InetSocketAddress?=runCatching {
        val parts=text.split(':');val hex=parts[0];require(parts.size==2 && hex.length in listOf(8,32))
        val bytes=hex.chunked(8).flatMap{word->word.chunked(2).reversed().map{it.toInt(16).toByte()}}.toByteArray()
        InetSocketAddress(InetAddress.getByAddress(bytes),parts[1].toInt(16))
    }.getOrNull()
    fun find(lines:Sequence<String>,local:InetSocketAddress,remote:InetSocketAddress,udp:Boolean):Int? {
        var best=-1;val owners=mutableSetOf<Int>()
        for(line in lines.take(8192)) {
            val row=line.trim().split(Regex("\\s+"));if(row.size<8)continue
            if(!udp&&row[3]=="06")continue // TIME_WAIT no longer identifies the sending app.
            val l=endpoint(row[1]) ?: continue;val r=endpoint(row[2]) ?: continue;val uid=row[7].toIntOrNull()?.takeIf{it>=0} ?: continue
            if(l.address.address.size==4&&local.address.address.size==16)continue
            if(l.port!=local.port || !(l.address==local.address||l.address.isAnyLocalAddress))continue
            val exact=r==remote
            if(!exact && !(udp&&r.port==0&&r.address.isAnyLocalAddress))continue
            val score=(if(exact)4 else 0)+(if(l.address==local.address)2 else 0)
            if(score>best){best=score;owners.clear()};if(score==best)owners.add(uid)
        }
        return owners.singleOrNull()
    }
}

internal object SocketOwners {
    fun available()=Build.VERSION.SDK_INT>=29||runCatching{File("/proc/net/tcp").bufferedReader().use{it.readLine()?.contains("local_address")==true}}.getOrDefault(false)
    fun lookup(context:Context,protocol:Int,local:String,localPort:Int,remote:String,remotePort:Int):String=runCatching {
        require(protocol==6||protocol==17)
        val l=InetSocketAddress(InetAddress.getByName(local),localPort);val r=InetSocketAddress(InetAddress.getByName(remote),remotePort)
        val uid=if(Build.VERSION.SDK_INT>=29)context.getSystemService(ConnectivityManager::class.java).getConnectionOwnerUid(protocol,l,r)
        else {
            val kind=if(protocol==6)"tcp" else "udp"
            val owners=listOf(kind,kind+"6").mapNotNull{table->runCatching {
                val path=File("/proc/net/$table");require(path.length()<=1024*1024)
                path.bufferedReader().use{reader->ProcSocketOwners.find(reader.lineSequence(),l,r,protocol==17)}
            }.getOrNull()}.distinct()
            owners.singleOrNull() ?: -1
        }
        if(uid<0)return@runCatching ""
        val packages=context.packageManager.getPackagesForUid(uid)?.toList() ?: emptyList()
        if(uid==0&&packages.isEmpty())return@runCatching ""
        if(packages.size>64)return@runCatching ""
        JSONObject().put("uid",uid).put("packages",JSONArray(packages)).toString()
    }.getOrDefault("")
}
