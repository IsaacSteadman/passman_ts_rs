package com.firaxite.passman

import org.json.JSONArray
import org.json.JSONObject
import java.io.OutputStream
import java.net.URL
import java.net.URLEncoder
import javax.net.ssl.HttpsURLConnection

/** Only the reader credential from the unlocked personal copy reaches this client. */
class OneDriveReader(private val config: JSONObject) {
    private val endpoints = when (config.getString("cloud")) {
        "commercial" -> "login.microsoftonline.com" to "graph.microsoft.com"
        "gcc-high" -> "login.microsoftonline.us" to "graph.microsoft.us"
        "dod" -> "login.microsoftonline.us" to "dod-graph.microsoft.us"
        "china" -> "login.chinacloudapi.cn" to "microsoftgraph.chinacloudapi.cn"
        else -> error("Unknown Microsoft cloud")
    }

    private fun id(field: String): String = config.getString(field).also {
        require(it != "." && it != ".." && it.matches(Regex("[A-Za-z0-9!_.~-]+")))
    }

    private val graph = "https://${endpoints.second}"
    private val base = "$graph/v1.0/drives/${id("drive")}/items/"
    private val token by lazy {
        val form = mapOf(
            "grant_type" to "client_credentials", "client_id" to config.getString("readerId"),
            "client_secret" to config.getString("readerSecret"), "scope" to "$graph/.default",
        ).entries.joinToString("&") { (k, v) -> "$k=" + URLEncoder.encode(v, "UTF-8") }
        val url = "https://${endpoints.first}/${id("tenant")}/oauth2/v2.0/token"
        connect(url) { c ->
            c.doOutput = true
            c.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
            c.outputStream.use { it.write(form.toByteArray()) }
            json(c).getString("access_token")
        }
    }

    private fun <T> connect(address: String, block: (HttpsURLConnection) -> T): T {
        val url = URL(address)
        require(url.protocol == "https" && url.userInfo == null && url.port in listOf(-1, 443))
        val c = url.openConnection() as HttpsURLConnection
        try {
            c.instanceFollowRedirects = false
            c.useCaches = false
            c.connectTimeout = 15000
            c.readTimeout = 60000
            return block(c)
        } finally {
            c.disconnect()
        }
    }

    private fun json(c: HttpsURLConnection): JSONObject {
        require(c.responseCode == 200)
        return JSONObject(c.inputStream.use { ServerTransport.readLimited(it, 2 * 1024 * 1024) }.decodeToString())
    }

    fun list(): JSONArray {
        val result = JSONArray()
        var url = base + id("folder") + "/children?%24select=id,name,size,createdDateTime"
        repeat(100) {
            require(url.startsWith("$graph/v1.0/"))
            val page = connect(url) { c ->
                c.setRequestProperty("Authorization", "Bearer $token")
                json(c)
            }
            val items = page.getJSONArray("value")
            for (i in 0 until items.length()) {
                val item = items.getJSONObject(i)
                if (item.getString("name").matches(Regex("[a-zA-Z0-9_-]{43}[.]pmbackup"))) result.put(item)
            }
            if (!page.has("@odata.nextLink")) return result
            url = page.getString("@odata.nextLink")
        }
        error("Too many pages")
    }

    fun download(out: OutputStream) {
        val redirect = connect(base + id("item") + "/content") { c ->
            c.setRequestProperty("Authorization", "Bearer $token")
            require(c.responseCode == 302)
            c.getHeaderField("Location") ?: error("No download URL")
        }
        connect(redirect) { c ->
            require(c.responseCode == 200)
            c.inputStream.use { require(it.copyTo(out) == config.getLong("size")) }
        }
    }
}
