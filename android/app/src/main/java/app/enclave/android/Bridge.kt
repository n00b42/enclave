package app.enclave.android

import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.webkit.WebView
import android.widget.Toast
import androidx.webkit.JavaScriptReplyProxy
import androidx.webkit.WebMessageCompat
import androidx.webkit.WebViewCompat
import org.json.JSONException
import org.json.JSONObject
import java.util.concurrent.Executors

/** Answer to one request from the page: {id, result} or {id, error, errorName}. */
class Reply(private val id: Int, private val proxy: JavaScriptReplyProxy) {
    fun ok(result: Any?) = send(JSONObject().put("id", id).put("result", wrap(result)))

    fun error(message: String, name: String = "Error") =
        send(JSONObject().put("id", id).put("error", message).put("errorName", name))

    private fun wrap(value: Any?): Any = when (value) {
        null -> JSONObject.NULL
        is Map<*, *> -> JSONObject(value)
        else -> value
    }

    private fun send(message: JSONObject) {
        main.post { proxy.postMessage(message.toString()) } // must be called on the UI thread
    }

    private companion object {
        val main = Handler(Looper.getMainLooper())
    }
}

/**
 * The page talks to the app through `window.EnclaveApp` (see enclaveApp in
 * e2e-encryption.js): it posts {id, method, params} as JSON and gets a Reply.
 * WebView injects that object only into main-frame pages of the configured
 * server's origin, so other sites can never reach these functions.
 */
class Bridge(private val activity: MainActivity, origin: String) : WebViewCompat.WebMessageListener {
    private val vault = Vault(activity, origin)
    private val downloads = Downloads(activity)
    private val io = Executors.newSingleThreadExecutor()

    override fun onPostMessage(
        view: WebView, message: WebMessageCompat, sourceOrigin: Uri, isMainFrame: Boolean, replyProxy: JavaScriptReplyProxy,
    ) {
        if (!isMainFrame) return
        val request = try {
            JSONObject(message.data ?: return)
        } catch (_: JSONException) {
            return
        }
        val reply = Reply(request.optInt("id"), replyProxy)
        val params = request.optJSONObject("params") ?: JSONObject()
        try {
            handle(request.optString("method"), params, reply)
        } catch (e: Exception) {
            reply.error(e.message ?: e.javaClass.simpleName)
        }
    }

    private fun handle(method: String, params: JSONObject, reply: Reply) {
        when (method) {
            "vault.status" -> reply.ok(vault.unavailableReason())
            "vault.seal" -> vault.seal(params.getString("alias"), params.getString("data"), reply)
            "vault.open" -> vault.open(params.getString("alias"), params.getString("iv"), params.getString("data"), reply)
            "vault.delete" -> { vault.delete(params.getString("alias")); reply.ok(null) }

            "download.begin" -> background(reply) {
                mapOf("id" to downloads.begin(params.getString("filename"), params.optString("mime")))
            }
            "download.write" -> background(reply) { downloads.write(params.getString("id"), params.getString("data")) }
            "download.finish" -> background(reply) {
                val name = downloads.finish(params.getString("id"))
                activity.runOnUiThread { Toast.makeText(activity, "Saved to Downloads: $name", Toast.LENGTH_LONG).show() }
                null
            }
            "download.abort" -> background(reply) { downloads.abort(params.getString("id")) }

            "server.change" -> { activity.changeServer(); reply.ok(null) }
            else -> reply.error("Unknown method: $method")
        }
    }

    /** File work runs off the UI thread, one request at a time (keeps chunks in order). */
    private fun background(reply: Reply, work: () -> Any?) {
        io.execute {
            try {
                reply.ok(work().takeUnless { it is Unit })
            } catch (e: Exception) {
                reply.error(e.message ?: e.javaClass.simpleName)
            }
        }
    }

    fun close() {
        io.execute { downloads.abortAll() }
        io.shutdown()
    }
}
