package com.benscan.app

import android.app.Activity
import android.os.Bundle
import android.util.Log
import android.view.Gravity
import android.widget.TextView
import android.webkit.WebView
import android.webkit.WebViewClient
import com.chaquo.python.Python
import com.chaquo.python.android.AndroidPlatform

class MainActivity : Activity() {

    private lateinit var web: WebView
    private val port = 5000

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        web = WebView(this).apply {
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            webViewClient = WebViewClient()
        }
        setContentView(web)

        // شغّل Python والسيرفر خارج خيط الواجهة، واعرض الخطأ بدل إغلاق التطبيق.
        Thread {
            try {
                if (!Python.isStarted()) {
                    Python.start(AndroidPlatform(this))
                }
                val py = Python.getInstance()
                val p = py.getModule("server")
                    .callAttr("start", filesDir.absolutePath, port)
                    .toInt()

                runOnUiThread {
                    if (!isFinishing) web.loadUrl("http://127.0.0.1:$p/")
                }
            } catch (error: Throwable) {
                Log.e("BenScan", "Application startup failed", error)
                runOnUiThread {
                    if (!isFinishing) showStartupError(error)
                }
            }
        }.start()
    }

    private fun showStartupError(error: Throwable) {
        val message = TextView(this).apply {
            text = "تعذّر تشغيل BenScan.\n\nالخطأ:\n$error\n\nأرسل هذه الرسالة للمطوّر لتحديد السبب."
            textSize = 16f
            gravity = Gravity.CENTER_VERTICAL
            setPadding(40, 40, 40, 40)
        }
        setContentView(message)
    }

    @Deprecated("Use onBackPressedDispatcher")
    override fun onBackPressed() {
        if (::web.isInitialized && web.canGoBack()) web.goBack()
        else super.onBackPressed()
    }
}
