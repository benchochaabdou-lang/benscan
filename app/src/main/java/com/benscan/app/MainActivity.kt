package com.benscan.app

import android.app.Activity
import android.os.Bundle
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

        // تشغيل Python والسيرفر في خيط منفصل حتى ما تتجمدش الواجهة
        Thread {
            if (!Python.isStarted()) {
                Python.start(AndroidPlatform(this))
            }
            val py = Python.getInstance()
            val p = py.getModule("server")
                .callAttr("start", filesDir.absolutePath, port)
                .toInt()
            runOnUiThread { web.loadUrl("http://127.0.0.1:$p/") }
        }.start()
    }

    @Deprecated("Use onBackPressedDispatcher")
    override fun onBackPressed() {
        if (::web.isInitialized && web.canGoBack()) web.goBack()
        else super.onBackPressed()
    }
}
