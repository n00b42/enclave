package app.enclave.android

import android.content.Context
import android.net.Uri

/** The Enclave server this app talks to, stored as an origin ("https://host[:port]"). */
object ServerConfig {
    private const val PREFS = "enclave"
    private const val KEY_ORIGIN = "server_origin"

    fun get(context: Context): String? =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_ORIGIN, null)

    fun set(context: Context, origin: String) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(KEY_ORIGIN, origin).apply()
    }

    /**
     * Normalises user input to an origin. HTTPS only: the encryption needs a
     * secure context. Plain HTTP is accepted for localhost (testing with `adb reverse`).
     */
    fun parse(input: String): Result<String> {
        var text = input.trim().trimEnd('/')
        if (text.isEmpty()) return Result.failure(IllegalArgumentException("Enter the address of your Enclave server."))
        if (!text.contains("://")) text = "https://$text"
        val uri = Uri.parse(text)
        val scheme = uri.scheme?.lowercase()
        val host = uri.host?.lowercase()
        if (host.isNullOrEmpty() || (scheme != "https" && scheme != "http")) {
            return Result.failure(IllegalArgumentException("That doesn't look like a web address."))
        }
        if (scheme == "http" && host != "localhost" && host != "127.0.0.1") {
            return Result.failure(IllegalArgumentException("The server must use HTTPS (https://…)."))
        }
        return Result.success(originOf(scheme, host, uri.port))
    }

    fun originOf(uri: Uri): String? {
        val scheme = uri.scheme?.lowercase() ?: return null
        val host = uri.host?.lowercase() ?: return null
        return originOf(scheme, host, uri.port)
    }

    private fun originOf(scheme: String, host: String, port: Int): String {
        val defaultPort = if (scheme == "https") 443 else 80
        return if (port == -1 || port == defaultPort) "$scheme://$host" else "$scheme://$host:$port"
    }
}
