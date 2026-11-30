package dev.prism.android

import android.content.Context
import org.json.JSONObject

internal object AppIdentity {
    fun label(context:Context,value:JSONObject):String {
        if(value.isNull("uid")||!value.has("uid"))return "归属未知 / 本机代理服务"
        val uid=value.getLong("uid")
        val packages=value.optJSONArray("packages")
        val names=if(packages==null)emptyList()else (0 until packages.length()).map{packages.getString(it)}
        val labels=names.take(3).map{pkg->runCatching{
            val info=context.packageManager.getApplicationInfo(pkg,0)
            if(info.uid.toLong()==uid)"${context.packageManager.getApplicationLabel(info)} ($pkg)"else pkg
        }.getOrDefault(pkg)}
        return "${labels.joinToString(" / ").ifEmpty{"系统或不可见应用"}} · UID $uid${if(names.size>1)"（共享 UID，合并统计）"else ""}"
    }
}
