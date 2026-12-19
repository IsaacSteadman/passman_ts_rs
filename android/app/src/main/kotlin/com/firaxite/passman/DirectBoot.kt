package com.firaxite.passman

import android.content.Context
import android.net.ConnectivityManager
import android.net.InetAddresses
import android.os.Handler
import android.os.Looper
import org.json.JSONArray
import org.json.JSONObject
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.Inet6Address
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap

/** Narrow local transport. The bundled WASM verifies and signs the messages. */
class DirectBoot(context: Context) {
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)
    private val sessions = ConcurrentHashMap<String, Socket>()

    private val cancelled = ConcurrentHashMap.newKeySet<String>()
    private val main = Handler(Looper.getMainLooper())

    fun interfaces(): JSONArray = JSONArray(NetworkInterface.getNetworkInterfaces().toList()
        .filter { iface -> iface.isUp && !iface.isLoopback && iface.inetAddresses.toList().any {
            it.isLinkLocalAddress || it.isSiteLocalAddress ||
                (it is Inet6Address && (it.address[0].toInt() and 254) == 252)
        } }.map { it.name }.sortedBy { !it.startsWith("eth") })

    fun close(id: String) {
        if (cancelled.add(id)) main.postDelayed({ cancelled.remove(id) }, 125000)
        sessions.remove(id)?.close()
    }

    @Suppress("DEPRECATION")
    fun begin(params: JSONObject): String {
        val id = params.getString("nonce")
        val nonce = id.fromBase64Url()
        require(nonce.size == 32 && sessions.size < 4)
        val name = params.getString("iface")
        val iface = NetworkInterface.getByName(name) ?: error("Network interface unavailable")
        val ip = InetAddresses.parseNumericAddress(params.getString("address"))
        require(ip.isLinkLocalAddress || ip.isSiteLocalAddress || ip.isLoopbackAddress ||
            (ip is Inet6Address && (ip.address[0].toInt() and 254) == 252)) { "Enter a local address" }
        val target = if (ip is Inet6Address && ip.isLinkLocalAddress)
            Inet6Address.getByAddress(null, ip.address, iface.index) else ip
        val socket = Socket()
        require(sessions.putIfAbsent(id, socket) == null)
        main.postDelayed({ close(id) }, 120000)
        try {
            require(id !in cancelled) { "Attempt cancelled" }
            val network = connectivity.allNetworks.firstOrNull {
                connectivity.getLinkProperties(it)?.interfaceName == name
            }
            if (network != null) network.bindSocket(socket)
            else {
                // Unmanaged USB Ethernet can have link-local addresses only.
                val local = iface.inetAddresses.toList().firstOrNull {
                    it.address.size == ip.address.size && it.isLinkLocalAddress == ip.isLinkLocalAddress
                } ?: error("No compatible local address")
                socket.bind(InetSocketAddress(local, 0))
            }
            socket.soTimeout = 15000
            socket.connect(InetSocketAddress(target, 49372), 10000)
            socket.getOutputStream().write("PMB1".toByteArray() + nonce)
            val input = DataInputStream(socket.getInputStream())
            val size = input.readInt()
            require(size in 1..65536)
            val request = ByteArray(size)
            input.readFully(request)
            require(id !in cancelled) { "Attempt cancelled" }
            return request.decodeToString(throwOnInvalidSequence = true)
        } catch (e: Exception) {
            close(id)
            throw e
        }
    }

    fun answer(params: JSONObject) {
        val id = params.getString("nonce")
        val socket = sessions[id] ?: error("Attempt expired")
        try {
            val bytes = params.getString("response").toByteArray()
            require(bytes.size in 1..65536)
            val out = DataOutputStream(socket.getOutputStream())
            out.writeInt(bytes.size)
            out.write(bytes)
            require(DataInputStream(socket.getInputStream()).readUnsignedShort() == 0x4f4b)
        } finally {
            close(id)
        }
    }
}
