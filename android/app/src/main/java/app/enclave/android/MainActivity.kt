package app.enclave.android

import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.WindowInsets
import android.view.WindowManager
import android.webkit.CookieManager
import android.webkit.RenderProcessGoneDetail
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.addCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature

/**
 * Shows the Enclave web app in a WebView. What the app adds over the browser:
 *   • FLAG_SECURE: no screenshots or screen recordings, blank app switcher preview.
 *   • Fingerprint unlock via the Android Keystore (Vault), downloads (Downloads).
 * Everything else is the unchanged web app, loaded from the user's server.
 */
class MainActivity : ComponentActivity() {
    private lateinit var origin: String
    private lateinit var root: FrameLayout
    private lateinit var webView: WebView
    private lateinit var errorView: LinearLayout
    private lateinit var errorText: TextView
    private var bridge: Bridge? = null

    private var fileCallback: ValueCallback<Array<Uri>>? = null
    private val fileChooser = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        fileCallback?.onReceiveValue(WebChromeClient.FileChooserParams.parseResult(result.resultCode, result.data))
        fileCallback = null
    }

    private var fullscreenView: View? = null
    private var fullscreenCallback: WebChromeClient.CustomViewCallback? = null

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // The point of the app: Android blanks this window in screenshots, screen
        // recordings, casting and the app switcher.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= 33) setRecentsScreenshotEnabled(false)

        origin = ServerConfig.get(this) ?: run {
            startActivity(Intent(this, SetupActivity::class.java))
            finish()
            return
        }

        // Debug builds only: lets Chrome DevTools (chrome://inspect) attach to the WebView.
        WebView.setWebContentsDebuggingEnabled((applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0)

        root = FrameLayout(this).apply { setBackgroundColor(Color.rgb(0x12, 0x13, 0x16)) }
        root.addView(buildErrorView())
        root.setOnApplyWindowInsetsListener { view, insets ->
            val bars = insets.getInsets(
                WindowInsets.Type.systemBars() or WindowInsets.Type.ime() or WindowInsets.Type.displayCutout())
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            WindowInsets.CONSUMED
        }
        setContentView(root)

        createWebView()

        onBackPressedDispatcher.addCallback(this) {
            when {
                fullscreenView != null -> fullscreenCallback?.onCustomViewHidden()
                webView.canGoBack() -> webView.goBack()
                else -> moveTaskToBack(true)
            }
        }

        if (savedInstanceState == null || webView.restoreState(savedInstanceState) == null) {
            webView.loadUrl("$origin/")
        }
    }

    /** Creates the WebView (again after its renderer was killed) behind the error view. */
    @SuppressLint("SetJavaScriptEnabled")
    private fun createWebView() {
        webView = WebView(this)
        root.addView(webView, 0, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
        webView.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true
            allowFileAccess = false
            allowContentAccess = false
            mediaPlaybackRequiresUserGesture = true
            setSupportMultipleWindows(false) // target=_blank opens in the same view (and goes through the checks below)
            mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            // Pinch-zoom like in the browser (the lightbox relies on it); no +/- buttons.
            setSupportZoom(true)
            builtInZoomControls = true
            displayZoomControls = false
        }
        CookieManager.getInstance().apply {
            setAcceptCookie(true)
            setAcceptThirdPartyCookies(webView, false)
        }

        if (WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
            bridge = Bridge(this, origin).also {
                WebViewCompat.addWebMessageListener(webView, "EnclaveApp", setOf(origin), it)
            }
        }

        webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                val url = request.url
                if (ServerConfig.originOf(url) == origin) return false
                // Anything else (other sites, mailto: …) goes to the system, never into this WebView.
                if (url.scheme in setOf("http", "https", "mailto")) {
                    try {
                        startActivity(Intent(Intent.ACTION_VIEW, url))
                    } catch (_: ActivityNotFoundException) {
                    }
                }
                return true
            }

            override fun onPageStarted(view: WebView, url: String, favicon: android.graphics.Bitmap?) {
                errorView.visibility = View.GONE
            }

            // A page that loaded while the app is in the background must know it's hidden.
            override fun onPageFinished(view: WebView, url: String) {
                if (stopped) reportVisibility()
                checkServerSupport()
            }

            override fun onReceivedError(view: WebView, request: WebResourceRequest, error: WebResourceError) {
                if (request.isForMainFrame) showError("Can't reach $origin\n(${error.description})")
            }

            // Android kills the WebView's renderer under memory pressure, typically
            // while the app is in the background. Unhandled, that kills the whole app.
            // Start over with a fresh WebView instead: nothing decrypted survived,
            // so the page asks to unlock again.
            override fun onRenderProcessGone(view: WebView, detail: RenderProcessGoneDetail): Boolean {
                if (view !== webView) return true
                root.removeView(view)
                view.destroy()
                bridge?.close()
                bridge = null
                createWebView()
                webView.loadUrl("$origin/")
                if (stopped) webView.onPause()
                return true
            }
        }

        webView.webChromeClient = object : WebChromeClient() {
            override fun onShowFileChooser(
                view: WebView, callback: ValueCallback<Array<Uri>>, params: FileChooserParams,
            ): Boolean {
                fileCallback?.onReceiveValue(null)
                fileCallback = callback
                return try {
                    fileChooser.launch(params.createIntent())
                    true
                } catch (_: ActivityNotFoundException) {
                    fileCallback = null
                    Toast.makeText(this@MainActivity, "No app to pick files with", Toast.LENGTH_SHORT).show()
                    false
                }
            }

            // WebView's default poster for videos without one is a grey play button;
            // the page sets the real thumbnail where it has one, otherwise show nothing.
            override fun getDefaultVideoPoster(): android.graphics.Bitmap =
                android.graphics.Bitmap.createBitmap(1, 1, android.graphics.Bitmap.Config.ARGB_8888)

            // Fullscreen video
            override fun onShowCustomView(view: View, callback: CustomViewCallback) {
                if (fullscreenView != null) { callback.onCustomViewHidden(); return }
                fullscreenView = view
                fullscreenCallback = callback
                (window.decorView as FrameLayout).addView(view, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
                window.insetsController?.hide(WindowInsets.Type.systemBars())
            }

            override fun onHideCustomView() {
                fullscreenView?.let { (window.decorView as FrameLayout).removeView(it) }
                fullscreenView = null
                fullscreenCallback = null
                window.insetsController?.show(WindowInsets.Type.systemBars())
            }
        }

        // Downloads go through the page (decrypted there) → Downloads. Plain URL
        // downloads would fetch encrypted data or a page that needs the session.
        webView.setDownloadListener { _, _, _, _, _ ->
            Toast.makeText(this, "Use the ⬇ button to download files.", Toast.LENGTH_SHORT).show()
        }
    }

    private fun buildErrorView(): LinearLayout {
        val pad = dp(28)
        errorText = TextView(this).apply {
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            gravity = Gravity.CENTER
        }
        errorView = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(pad, pad, pad, pad)
            setBackgroundColor(Color.rgb(0x12, 0x13, 0x16))
            visibility = View.GONE
            isClickable = true
            addView(TextView(context).apply {
                text = "🔒"
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 48f)
                gravity = Gravity.CENTER
            })
            addView(errorText)
            addView(Button(context).apply { text = "Try again"; setOnClickListener { webView.reload() } },
                LinearLayout.LayoutParams(WRAP_CONTENT, WRAP_CONTENT).apply { topMargin = dp(20) })
            addView(Button(context).apply { text = "Change server"; setOnClickListener { changeServer() } })
            layoutParams = FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT)
        }
        return errorView
    }

    /**
     * An Enclave page that doesn't use the app bridge comes from a server
     * version without app support: fingerprint unlock and downloads won't work.
     * (Pages without the encryption script, e.g. the offline page, are skipped.)
     */
    private var warnedOldServer = false

    private fun checkServerSupport() {
        if (warnedOldServer) return
        webView.evaluateJavascript(
            "!!document.querySelector('script[src*=\"e2e-encryption\"]') && typeof enclaveApp === 'undefined'",
        ) { result ->
            if (result == "true" && !warnedOldServer) {
                warnedOldServer = true
                Toast.makeText(this, "This Enclave server is too old for the app: update it for fingerprint unlock and downloads.",
                    Toast.LENGTH_LONG).show()
            }
        }
    }

    private fun showError(message: String) {
        errorText.text = message
        errorView.visibility = View.VISIBLE
    }

    fun changeServer() {
        runOnUiThread { startActivity(Intent(this, SetupActivity::class.java)) }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        if (::webView.isInitialized) webView.saveState(outState)
    }

    override fun onPause() {
        super.onPause()
        CookieManager.getInstance().flush()
    }

    // Tell the page's auto-lock (enclaveLock in base.html) when the app goes to the
    // background and comes back. The WebView's own document.hidden missed it after
    // the PIN screen (tested on API 36). WebView.onPause/onResume don't pause
    // JavaScript or network, so uploads keep going.
    private var stopped = false

    private fun reportVisibility() {
        webView.evaluateJavascript("window.enclaveLock && enclaveLock.appVisibility($stopped)", null)
    }

    override fun onStart() {
        super.onStart()
        if (!::webView.isInitialized) return
        stopped = false
        webView.onResume()
        reportVisibility()
        while (foregroundQueue.isNotEmpty()) root.post(foregroundQueue.removeFirst())
    }

    /**
     * Runs [block] now, or when the app is next in the foreground. The fingerprint
     * prompt must not open while the app is in the background (a page that was
     * locked and reloaded there asks for it right away).
     */
    private val foregroundQueue = ArrayDeque<() -> Unit>()

    fun runWhenForeground(block: () -> Unit) {
        runOnUiThread {
            if (stopped) foregroundQueue.addLast(block) else block()
        }
    }

    override fun onStop() {
        if (::webView.isInitialized) {
            stopped = true
            reportVisibility()
            webView.onPause()
        }
        super.onStop()
    }

    override fun onDestroy() {
        bridge?.close()
        if (::webView.isInitialized) webView.destroy()
        super.onDestroy()
    }

    private fun dp(value: Int) = (value * resources.displayMetrics.density).toInt()
}
