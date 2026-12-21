package com.firaxite.passman

import android.content.Context
import android.util.AtomicFile
import java.io.File
import java.security.MessageDigest
import java.util.UUID
import org.json.JSONArray
import org.json.JSONObject

/** Independent encrypted files survive clearing WebView storage on a server change. */
internal object OfflineVaults {
    @Synchronized
    fun access(context: Context, params: JSONObject): JSONArray {
        val dir = File(context.noBackupFilesDir, "offline-vaults")
        check(dir.isDirectory || dir.mkdir())
        fun read(file: AtomicFile) = JSONObject(file.readFully().toString(Charsets.UTF_8)).also {
            check(it.opt("format") == 1) { "Update Passman to use this device copy." }
        }
        if (!params.has("name")) {
            val result = JSONArray()
            for (path in checkNotNull(dir.listFiles())) {
                if (path.extension == "vault") {
                    val copy = try {
                        read(AtomicFile(path)).also {
                            it.getString("name")
                            it.getString("version")
                            it.getString("data")
                        }
                    } catch (_: java.io.IOException) {
                        continue
                    } catch (_: org.json.JSONException) {
                        continue
                    }
                    copy.remove("data")
                    result.put(copy)
                }
            }
            return result
        }
        val name = params.getString("name")
        require(name.isNotBlank())
        val id = MessageDigest.getInstance("SHA-256").digest(name.toByteArray()).toBase64Url()
        val file = AtomicFile(File(dir, "$id.vault"))
        val existing = if (file.baseFile.exists()) read(file) else null
        check(existing?.optString("version") == (if (params.has("previous")) params.getString("previous") else null)) {
            "Device copy changed or name already exists. Reopen it or choose another name."
        }
        if (params.optBoolean("open")) return JSONArray().put(checkNotNull(existing))
        if (!params.has("data")) {
            file.delete()
            check(!file.baseFile.exists())
            return JSONArray()
        }
        val data = params.getString("data")
        require(data.length <= 20 * 1024 * 1024)
        val record = (existing ?: JSONObject()).put("format", 1).put("name", name).put("version", UUID.randomUUID().toString()).put("data", data)
        val stream = file.startWrite()
        try {
            stream.write(record.toString().toByteArray())
            file.finishWrite(stream)
        } catch (e: Exception) {
            file.failWrite(stream)
            throw e
        }
        check(read(file).getString("version") == record.getString("version"))
        record.remove("data")
        return JSONArray().put(record)
    }
}
