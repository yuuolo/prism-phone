package dev.prism.android

import android.content.Context
import android.graphics.*
import android.view.View

/** Current page only; a route diagram, never invented geographic coordinates. */
internal class ConnectionMapView(context:Context,private val paths:List<Triple<String,String,String>>):View(context) {
    private val scale=resources.displayMetrics.density
    private val paint=Paint(Paint.ANTI_ALIAS_FLAG)
    init {contentDescription="连接路径图："+paths.joinToString("；"){"${it.first} → ${it.second} → ${it.third}"}}
    override fun onMeasure(width:Int,height:Int){setMeasuredDimension(MeasureSpec.getSize(width),((44+paths.size*64)*scale).toInt())}
    override fun onDraw(canvas:Canvas){
        super.onDraw(canvas)
        val xs=listOf(width*.16f,width*.5f,width*.84f)
        paint.textAlign=Paint.Align.CENTER;paint.textSize=12*resources.displayMetrics.scaledDensity;paint.color=PrismStyle.ink
        listOf("应用 / UID","实际出站链","目的地").forEachIndexed{i,s->canvas.drawText(s,xs[i],22*scale,paint)}
        paths.forEachIndexed{i,row->
            val y=(48+i*64)*scale
            paint.color=PrismStyle.purple;paint.strokeWidth=2*scale
            for(j in 0..1){val a=xs[j]+7*scale;val b=xs[j+1]-7*scale
                canvas.drawLine(a,y,b,y,paint);canvas.drawLine(b,y,b-5*scale,y-4*scale,paint);canvas.drawLine(b,y,b-5*scale,y+4*scale,paint)}
            xs.forEach{canvas.drawCircle(it,y,5*scale,paint)}
            paint.color=PrismStyle.ink
            listOf(row.first,row.second,row.third).forEachIndexed{j,s->
                val text=android.text.TextUtils.ellipsize(s,android.text.TextPaint(paint),width*.29f,android.text.TextUtils.TruncateAt.END).toString()
                canvas.drawText(text,xs[j],y+22*scale,paint)
            }
        }
    }
}
