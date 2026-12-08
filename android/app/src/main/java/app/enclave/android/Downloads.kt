package app.enclave.android

import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Environment
import android.provider.MediaStore
import android.util.Base64
import java.io.IOException
import java.io.OutputStream
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * Saves files the page decrypted into the public Downloads folder. A WebView
 * can't hand blob: URLs to the system download manager, so the page streams
 * the decrypted bytes here, chunk by chunk (MediaStore needs no permission).
 */
class Downloads(private val context: Context) {
    private class Open(val uri: Uri, val out: OutputStream, val name: String)

    private val files = ConcurrentHashMap<String, Open>()

    fun begin(filename: String, mime: String): String {
        val name = filename.replace(Regex("[/\\\\\\u0000-\\u001f]"), "_").ifBlank { "download" }
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, name)
            put(MediaStore.Downloads.MIME_TYPE, mime.ifBlank { "application/octet-stream" })
            put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
            put(MediaStore.Downloads.IS_PENDING, 1) // hidden from other apps until complete
        }
        val resolver = context.contentResolver
        val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            ?: throw IOException("Could not create the file in Downloads")
        val out = resolver.openOutputStream(uri) ?: run {
            resolver.delete(uri, null, null)
            throw IOException("Could not open the file in Downloads")
        }
        val id = UUID.randomUUID().toString()
        files[id] = Open(uri, out, name)
        return id
    }

    fun write(id: String, dataB64: String) {
        val file = files[id] ?: throw IOException("Unknown download")
        file.out.write(Base64.decode(dataB64, Base64.DEFAULT))
    }

    /** Returns the saved file name. */
    fun finish(id: String): String {
        val file = files.remove(id) ?: throw IOException("Unknown download")
        file.out.close()
        context.contentResolver.update(file.uri, ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) }, null, null)
        return file.name
    }

    fun abort(id: String) {
        val file = files.remove(id) ?: return
        runCatching { file.out.close() }
        runCatching { context.contentResolver.delete(file.uri, null, null) }
    }

    fun abortAll() = files.keys.toList().forEach(::abort)
}
