package dev.prism.android

import android.app.Activity
import android.content.Intent
import android.os.*
import android.view.WindowInsets
import android.widget.*
import org.json.JSONObject
import java.util.concurrent.Executors

class GroupsActivity:Activity() {
    private val main=Handler(Looper.getMainLooper());private val io=Executors.newSingleThreadExecutor()
    private lateinit var root:LinearLayout;private var busy=false
    private fun dp(n:Int)=(n*resources.displayMetrics.density).toInt()
    private fun text(value:String)=TextView(this).apply{text=value;textSize=15f;setTextColor(PrismStyle.ink);setPadding(0,dp(10),0,dp(8));root.addView(this)}
    private fun button(value:String,action:()->Unit)=Button(this).apply{text=value;isAllCaps=false;setOnClickListener{if(!busy)action()};root.addView(this)}
    override fun onCreate(saved:Bundle?) {
        super.onCreate(saved)
        root=LinearLayout(this).apply{orientation=LinearLayout.VERTICAL;isFocusableInTouchMode=true;setBackgroundColor(PrismStyle.background);setPadding(dp(18),dp(16),dp(18),dp(16))
            setOnApplyWindowInsetsListener{v,i->if(Build.VERSION.SDK_INT>=30){val b=i.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout());v.setPadding(b.left+dp(18),b.top+dp(16),b.right+dp(18),b.bottom+dp(16))}else v.setPadding(dp(18),i.systemWindowInsetTop+dp(16),dp(18),i.systemWindowInsetBottom+dp(16));i}}
        setContentView(ScrollView(this).apply{addView(root)});refresh()
    }
    private fun run(action:()->Unit) {
        if(busy)return;busy=true
        io.execute {val error=runCatching{action()}.exceptionOrNull()?.message
            main.post{if(!isDestroyed&&!isFinishing){busy=false;if(error!=null)Toast.makeText(this,error,Toast.LENGTH_LONG).show();refresh()}}}
    }
    private fun refresh() {
        if(busy)return;busy=true
        io.execute {
            val response=runCatching{JSONObject(CoreBridge.runtimeControl("{\"action\":\"groups\"}"))}.getOrElse{JSONObject().put("error","无法读取运行代理组")}
            main.post {if(!isDestroyed&&!isFinishing){busy=false;draw(response)}}
        }
    }
    private fun draw(state:JSONObject) {
        root.removeAllViews();button("返回"){finish()};text("代理组、检测与质量")
        button("编辑完整配置 / DNS"){startActivity(Intent(this,ConfigDocumentActivity::class.java))}
        button("刷新状态"){refresh()}
        if(state.has("error")){text(state.optString("error"));return}
        text("模式：${state.getString("mode")} · 配置版本 ${state.getString("revision")}。选择对新连接生效；曲线只显示真实探测样本。")
        val groups=state.getJSONArray("groups")
        for(i in 0 until groups.length()) {
            val g=groups.getJSONObject(i);val name=g.getString("name");val members=g.getJSONArray("members")
            text("$name · ${g.getString("type")}\n当前：${g.getString("selected")}\n检测：${g.getString("url")} · ${g.getLong("interval")} 秒 · 容差 ${g.getLong("tolerance")} ms")
            if(g.getString("type")=="select") {
                val spinner=Spinner(this);val names=Array(members.length()){members.getString(it)}
                spinner.adapter=ArrayAdapter(this,android.R.layout.simple_spinner_dropdown_item,names)
                spinner.setSelection(names.indexOf(g.getString("selected")).coerceAtLeast(0));root.addView(spinner)
                button("选择 $name 的出口") {val member=spinner.selectedItem?.toString() ?: return@button
                    run {
                        if(FullConfigStore(this).meta().enabled)FullConfigStore(this).control("select",JSONObject().put("group",name).put("member",member))
                        else {val r=JSONObject(CoreBridge.runtimeControl(JSONObject().put("action","select").put("group",name).put("member",member).put("sessionId",state.getString("sessionId")).put("revision",state.getString("revision")).toString()));check(!r.has("error")){r.optString("error")}}
                    }
                }
            }
            button("立即检测 $name 的成员") {run{val r=JSONObject(CoreBridge.testGroup(JSONObject().put("group",name).put("sessionId",state.getString("sessionId")).put("revision",state.getString("revision")).toString()));check(!r.has("error")){r.optString("error")}}}
            val quality=g.optJSONObject("quality") ?: continue
            for(j in 0 until members.length().coerceAtMost(64)) {
                val member=members.getString(j);val q=quality.optJSONObject(member) ?: continue;val history=q.getJSONArray("history")
                val points=(0 until history.length()).map {k->val h=history.getJSONObject(k);val delay=h.getDouble("delay");QualityPoint(java.time.Instant.parse(h.getString("time")).toEpochMilli(),if(delay>0)delay else null)}
                text("$member · ${QualityHistory.summary(points)}")
                if(points.isNotEmpty())root.addView(QualityChart(this,points,"$member 最近真实质量曲线"),LinearLayout.LayoutParams(-1,dp(110)))
            }
            if(members.length()>64)text("此组前 64 个成员展示曲线；全部成员仍参与检测与选择。")
        }
    }
    override fun onDestroy(){main.removeCallbacksAndMessages(null);io.shutdownNow();super.onDestroy()}
}
