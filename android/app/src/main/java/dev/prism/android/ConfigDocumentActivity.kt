package dev.prism.android

import android.app.Activity
import android.content.Intent
import android.app.AlertDialog
import android.util.Base64
import android.os.*
import android.text.InputFilter
import android.text.InputType
import android.view.*
import android.widget.*
import org.json.JSONObject
import java.util.concurrent.Executors

/** Draft editing is separate from validated, atomically installed running snapshots. */
class ConfigDocumentActivity : Activity() {
    private val main=Handler(Looper.getMainLooper())
    private val io=Executors.newSingleThreadExecutor()
    private var busy=false
    private var expected="initial"
    private var importKey:String?=null
    private val actions=mutableListOf<Button>()
    private lateinit var name: EditText
    private lateinit var source: EditText
    private lateinit var script: EditText
    private lateinit var result: TextView
    private lateinit var preview: Button
    private lateinit var save: Button
    private fun dp(n:Int)=(n*resources.displayMetrics.density).toInt()
    override fun onCreate(saved:Bundle?) {
        super.onCreate(saved)
        importKey=saved?.getString("providerImportKey")
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN or WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
        val root=LinearLayout(this).apply {
            orientation=LinearLayout.VERTICAL; isFocusableInTouchMode=true; setPadding(dp(18),dp(16),dp(18),dp(16))
            setBackgroundColor(PrismStyle.background)
            setOnApplyWindowInsetsListener {v,insets ->
                if(Build.VERSION.SDK_INT>=30) {
                    val b=insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                    v.setPadding(b.left+dp(18),b.top+dp(16),b.right+dp(18),b.bottom+dp(16))
                } else v.setPadding(dp(18),insets.systemWindowInsetTop+dp(16),dp(18),insets.systemWindowInsetBottom+dp(16))
                insets
            }
        }
        fun label(value:String)=TextView(this).apply {text=value;setTextColor(PrismStyle.ink);textSize=15f;setPadding(0,dp(10),0,dp(8));root.addView(this)}
        fun button(value:String,action:()->Unit)=Button(this).apply {text=value;isAllCaps=false;setOnClickListener{action()};root.addView(this);actions.add(this)}
        fun editor(lines:Int,limit:Int)=EditText(this).apply {
            minLines=lines;maxLines=12;gravity=Gravity.TOP;isSaveEnabled=false
            inputType=InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            filters=arrayOf(InputFilter.LengthFilter(limit));setTextColor(PrismStyle.ink)
            if(lines>1)typeface=android.graphics.Typeface.MONOSPACE
            root.addView(this,LinearLayout.LayoutParams(-1,-2))
        }
        button("返回设置"){finish()}
        label("完整配置与 JavaScript 覆写")
        label("编辑源配置和 JavaScript，校验后可作为连接配置；已连接时原子应用，新连接按新规则运行，旧连接保留原路径。provider 更新失败保留旧配置。")
        label("配置名称"); name=editor(1,256)
        label("原始 Clash / sing-box 配置");source=editor(8,4*1024*1024)
        label("sing-box 会先转换为 Clash，再执行下方覆写；暂不支持的字段会拒绝导入。")
        label("JavaScript · main(config, profileName) 返回配置对象");script=editor(6,128*1024)
        preview=button("执行脚本并校验"){run(false)}
        save=button("校验并保存加密草稿"){run(true)}
        button("从已有节点生成完整配置"){generate()}
        button("更新 providers、校验并应用"){applyFull(false)}
        label("provider 可使用 header 请求头和 proxy 下载代理。指定代理须存在于当前已连接配置；首次可先连接已有节点，或导入 provider 文件后使用缓存。带请求头的跨来源重定向会被拒绝。")
        button("使用缓存/导入文件、校验并应用"){applyFull(true)}
        button("导入 provider 文件"){chooseProvider()}
        button("查看代理组与检测结果"){startActivity(Intent(this,GroupsActivity::class.java))}
        button("切回节点模式（须先断开）"){work {FullConfigStore(this).disable();"已切回节点模式，原节点与设置保留"}}
        label("DNS 在 dns 中设置 nameserver、nameserver-policy、fallback、fake-ip-filter 和 ipv6；hosts 位于根对象。默认代理加密 DNS。明文上游须设置 prism-allow-plain-dns: true。TUN 地址、端口和控制监听由 Android 管理。")
        result=label("尚未校验；保存草稿不会改变当前连接")
        setContentView(ScrollView(this).apply {addView(root)})
        try {
            val store=FullConfigStore(this);val state=store.load();val doc=store.document(state)
            expected=state.optString("revision","initial")
            name.setText(doc?.optString("name") ?: "我的配置")
            source.setText(doc?.optString("source") ?: "proxy-groups:\n  - {name: 选择, type: select, proxies: [DIRECT, REJECT]}\nrules: ['MATCH,选择']\n")
            script.setText(doc?.optString("script") ?: "function main(config, profileName) {\n  return config;\n}\n")
        } catch(_:Exception) {result.text="无法读取加密配置，请返回后重试";preview.isEnabled=false;save.isEnabled=false}
    }
    private fun document()=JSONObject().put("version",1).put("name",name.text.toString()).put("source",source.text.toString()).put("script",script.text.toString())
    private fun showResult(message:String) {
        result.text=message
        result.post {if(!isDestroyed&&!isFinishing)result.requestRectangleOnScreen(android.graphics.Rect(0,0,result.width,result.height),false)}
    }
    private fun work(action:()->String) {
        if(busy)return
        busy=true;actions.forEach{it.isEnabled=false};name.isEnabled=false;source.isEnabled=false;script.isEnabled=false
        showResult("正在处理…")
        io.execute {
            val message=try{action()}catch(e:Exception){e.message ?: "处理失败，原配置保留"}
            main.post {if(!isDestroyed&&!isFinishing){showResult(message);busy=false;actions.forEach{it.isEnabled=true};name.isEnabled=true;source.isEnabled=true;script.isEnabled=true}}
        }
    }
    private fun run(persist:Boolean) {
        val doc=document()
        work {
            val response=JSONObject(CoreBridge.previewDocument(doc.toString()));require(!response.has("error")){response.optString("error")}
            if(persist){FullConfigStore(this).saveDraft(expected,doc);expected=FullConfigStore(this).load().getString("revision")}
            if(response.optInt("pendingResources")>0)return@work "${if(persist)"已保存加密草稿"else "远程资源声明检查通过"}：${response.getInt("pendingResources")} 个远程 sing-box 规则集待下载。下载后才会转换规则、执行脚本并完整校验；尚未应用到 VPN。"
            val prefix=if(persist) "已保存加密草稿" else "预览校验通过"
            "$prefix：${response.getInt("nodes")} 个静态节点、${response.getInt("groups")} 个组、${response.getInt("rules")} 条规则。尚未应用到 VPN。"
        }
    }
    private fun applyFull(cache:Boolean) {
        val doc=document()
        work {
            val store=FullConfigStore(this);val prepared=store.prepare(doc,cache);store.activate(expected,prepared)
            expected=store.load().getString("revision")
            if(PrismVpnService.stage=="已连接") "完整配置已热重载；VPN 与既有连接保持，新连接使用新规则" else "已启用完整配置；返回主页连接即可使用"
        }
    }
    private fun generate() {
        work {
            val state=ProfileStore(this).load()
            val r=JSONObject(CoreBridge.documentControl(JSONObject().put("action","fromNodes").put("nodes",state.getJSONArray("nodes")).toString()))
            require(!r.has("error")){r.optString("error")}
            main.post{if(!isDestroyed&&!isFinishing)source.setText(r.getString("source"))}
            "已从现有节点生成配置；原节点保留，校验并应用后才切换"
        }
    }
    private fun chooseProvider() {
        val doc=document()
        work {
            val requests=FullConfigStore(this).providerImports(doc)
            require(requests.length()>0){"此配置没有外部 provider"}
            // Persist edits through the encrypted store before leaving for the system picker.
            val store=FullConfigStore(this)
            store.saveDraft(expected,doc)
            expected=store.load().getString("revision")
            main.post{if(!isDestroyed&&!isFinishing)AlertDialog.Builder(this).setTitle("选择要导入的 provider")
                .setItems(Array(requests.length()){requests.getJSONObject(it).getString("name")}){_,index->
                    importKey=requests.getJSONObject(index).getString("key")
                    startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"),301)
                }.show()}
            "选择文件后将加密保存；应用前仍会完整校验"
        }
    }
    @Deprecated("Android activity result compatibility")
    override fun onActivityResult(requestCode:Int,resultCode:Int,data:Intent?) {
        super.onActivityResult(requestCode,resultCode,data)
        if(requestCode!=301||resultCode!=RESULT_OK)return
        val key=importKey ?: return;val uri=data?.data ?: return
        work {
            val out=java.io.ByteArrayOutputStream()
            contentResolver.openInputStream(uri).use{input->require(input!=null){"无法读取文件"};val b=ByteArray(16384);while(true){val n=input.read(b);if(n<0)break;require(out.size()+n<=4*1024*1024){"provider 文件超过 4 MiB"};out.write(b,0,n)}}
            FullConfigStore(this).importProvider(expected,key,Base64.encodeToString(out.toByteArray(),Base64.NO_WRAP))
            expected=FullConfigStore(this).load().getString("revision");"provider 文件已导入，尚未应用；可使用缓存/导入文件校验并应用"
        }
    }
    override fun onSaveInstanceState(outState:Bundle) {
        importKey?.let{outState.putString("providerImportKey",it)}
        super.onSaveInstanceState(outState)
    }
    override fun onDestroy() {main.removeCallbacksAndMessages(null);io.shutdown();super.onDestroy()}
}
