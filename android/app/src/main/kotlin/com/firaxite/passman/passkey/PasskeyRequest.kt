package com.firaxite.passman.passkey

import android.content.Context
import android.net.Uri
import androidx.credentials.provider.CallingAppInfo
import com.firaxite.passman.BuildConfig
import com.firaxite.passman.autofill.AppIdentity
import com.firaxite.passman.autofill.AssetLinks
import com.firaxite.passman.autofill.Target
import com.firaxite.passman.fromBase64Url
import com.firaxite.passman.sha256
import com.firaxite.passman.toBase64Url
import com.firaxite.passman.toColonHex
import org.json.JSONArray
import org.json.JSONObject

/**
 * Who asks for a passkey, which decides the origin in the client data the
 * passkey signs. A browser Passman trusts (res/raw/browsers.json, the list
 * Google keeps of browsers privileged for passkeys) says which page asks, and
 * gives the hash of the client data it made itself. Any other app is itself
 * the origin ("android:apk-key-hash:<its signing certificate>"), may only use
 * the passkeys of sites that list it as their app (Digital Asset Links), and
 * never chooses what's signed: Passman makes the client data, or an app could
 * sign in to a site as if it were the site's page.
 */
sealed class PasskeyCaller {
    abstract val origin: String

    class Browser(val packageName: String, override val origin: String) : PasskeyCaller()

    class App(val app: Target.App) : PasskeyCaller() {
        override val origin = "android:apk-key-hash:" + app.certSha256.toBase64Url()
    }

    /** As the autofill page describes who's asking. */
    val target: Target
        get() = when (this) {
            is Browser -> Target.Web(origin)
            is App -> app
        }

    companion object {
        /** The caller, or null if it can't be told who it is (or it's
         *  Passman itself). */
        fun of(context: Context, info: CallingAppInfo): PasskeyCaller? {
            val packageName = info.packageName
            if (packageName == context.packageName) return null
            val signing = info.signingInfo
            if (signing.hasMultipleSigners()) return null
            val signers = signing.apkContentsSigners
            if (signers == null || signers.size != 1) return null
            val cert = signers[0].toByteArray().sha256()
            if (isTrustedBrowser(context, packageName, cert)) {
                val origin = try {
                    info.getOrigin(allowlist(packageName, cert))
                } catch (_: Exception) {
                    null
                }
                // without a page, a browser asks for its own passkeys, as an
                // app
                if (origin != null) return Browser(packageName, origin.trimEnd('/'))
            }
            return App(Target.App(packageName, cert, AppIdentity.label(context, packageName)))
        }

        private fun isTrustedBrowser(context: Context, packageName: String, cert: ByteArray): Boolean {
            if (AppIdentity.isTrustedBrowser(context, packageName, cert)) return true
            // debug builds: apps signed with the same (debug) key, like the
            // demo app, may act as browsers, for testing
            return BuildConfig.DEBUG &&
                AppIdentity.certSha256(context, context.packageName)?.contentEquals(cert) == true
        }

        /** The caller alone, as a list of privileged apps in the format of
         *  Google's (the one CallingAppInfo reads). */
        private fun allowlist(packageName: String, cert: ByteArray): String {
            val signature = JSONObject().put("build", "release").put("cert_fingerprint_sha256", cert.toColonHex())
            val info = JSONObject().put("package_name", packageName).put("signatures", JSONArray().put(signature))
            val app = JSONObject().put("type", "android").put("info", info)
            return JSONObject().put("apps", JSONArray().put(app)).toString()
        }
    }
}

class PasskeyRefused(message: String) : Exception(message)

/**
 * A site's request to register a passkey or sign in with one, from the
 * WebAuthn options (as JSON) the caller passed to Credential Manager.
 */
class PasskeyRequest private constructor(
    val create: Boolean,
    val caller: PasskeyCaller,
    val rpId: String,
    val challenge: String,
    /** Registering: the account, and the key types the site accepts. */
    val user: JSONObject?,
    val algorithms: List<Int>,
    /** Registering: the account's passkeys the site already knows; signing
     *  in: those it accepts (none: any). */
    val credentialIds: List<String>,
    private val callerClientDataHash: ByteArray?,
) {
    /** The client data, when Passman makes it (null when a browser did). */
    val clientDataJson: String? =
        if (caller is PasskeyCaller.Browser && callerClientDataHash != null) null else clientData()

    val clientDataHash: ByteArray = callerClientDataHash
        ?.takeIf { caller is PasskeyCaller.Browser }
        ?: clientDataJson!!.toByteArray().sha256()

    private fun clientData(): String {
        val fields = mutableListOf(
            "type" to if (create) "webauthn.create" else "webauthn.get",
            "challenge" to challenge,
            "origin" to caller.origin,
        )
        if (caller is PasskeyCaller.App) fields += "androidPackageName" to caller.app.packageName
        // written out by hand: Android's JSONObject would escape the slashes
        // in the origin
        return fields.joinToString(",", "{", ",\"crossOrigin\":false}") { (k, v) -> "${quote(k)}:${quote(v)}" }
    }

    /**
     * Checks that the caller may use passkeys for `rpId`: a browser's page is
     * on that domain (or a subdomain), and an app is listed as the site's own
     * by https://<rpId>/.well-known/assetlinks.json. Throws PasskeyRefused
     * if not. Uses the network for apps.
     */
    fun verifyCaller() {
        when (caller) {
            is PasskeyCaller.Browser -> if (!originMatches(caller.origin, rpId))
                throw PasskeyRefused("This page (${caller.origin}) can't use passkeys for $rpId.")

            is PasskeyCaller.App -> if (AssetLinks.verifiedOrigins(listOf("https://$rpId"), caller.app).isEmpty())
                throw PasskeyRefused(
                    "$rpId doesn't list ${caller.app.label} (${caller.app.packageName}) as its app, " +
                        "so ${caller.app.label} can't use its passkeys.",
                )
        }
    }

    /** For the page (android/web/autofill.ts: PasskeyRequest). */
    fun toJson(): JSONObject = JSONObject()
        .put("rpId", rpId)
        .put("user", user ?: JSONObject.NULL)
        .put("algorithms", JSONArray(algorithms))
        .put(if (create) "excludeCredentials" else "allowCredentials", JSONArray(credentialIds))
        .put("clientDataHash", clientDataHash.toBase64Url())

    /** The WebAuthn RegistrationResponseJSON for the passkey the page made. */
    fun registrationResponse(registration: JSONObject): String {
        val id = registration.getString("credentialId")
        val response = JSONObject()
            .put("clientDataJSON", clientDataForResponse())
            .put("attestationObject", registration.getString("attestationObject"))
            .put("authenticatorData", registration.getString("authenticatorData"))
            .put("publicKey", registration.getString("publicKey"))
            .put("publicKeyAlgorithm", registration.getInt("publicKeyAlgorithm"))
            .put("transports", JSONArray(listOf("internal", "hybrid")))
        return credential(id, response)
            .put("clientExtensionResults", JSONObject().put("credProps", JSONObject().put("rk", true)))
            .toString()
    }

    /** The WebAuthn AuthenticationResponseJSON for the page's signature. */
    fun assertionResponse(assertion: JSONObject): String {
        val id = assertion.getString("credentialId")
        if (credentialIds.isNotEmpty() && id !in credentialIds)
            throw PasskeyRefused("The site doesn't accept this passkey.")
        val response = JSONObject()
            .put("clientDataJSON", clientDataForResponse())
            .put("authenticatorData", assertion.getString("authenticatorData"))
            .put("signature", assertion.getString("signature"))
            .put("userHandle", assertion.getString("userHandle"))
        return credential(id, response).put("clientExtensionResults", JSONObject()).toString()
    }

    private fun credential(id: String, response: JSONObject) = JSONObject()
        .put("id", id)
        .put("rawId", id)
        .put("type", "public-key")
        .put("authenticatorAttachment", "platform")
        .put("response", response)

    /** A browser that made the client data puts its own in the response;
     *  this one (unsigned) only fills the field. */
    private fun clientDataForResponse(): String = (clientDataJson ?: clientData()).toByteArray().toBase64Url()

    companion object {
        /** Reads a request; throws PasskeyRefused if it's malformed or the
         *  caller can't use passkeys for its site. */
        fun parse(
            create: Boolean,
            caller: PasskeyCaller,
            requestJson: String,
            clientDataHash: ByteArray?,
        ): PasskeyRequest {
            val options = try {
                JSONObject(requestJson)
            } catch (_: Exception) {
                throw PasskeyRefused("The request isn't valid.")
            }
            val claimed = if (create) options.optJSONObject("rp")?.optString("id") else options.optString("rpId")
            // a browser's page asks for its own domain if it names none
            val rpId = claimed?.takeIf(String::isNotEmpty)
                ?: (caller as? PasskeyCaller.Browser)?.let { Uri.parse(it.origin).host?.lowercase() }
                ?: throw PasskeyRefused("The request doesn't say which site it's for.")
            if (!RP_ID.matches(rpId)) throw PasskeyRefused("\"$rpId\" isn't a site's domain.")
            val challenge = options.optString("challenge")
            if (challenge.isEmpty() || !BASE64URL.matches(challenge))
                throw PasskeyRefused("The request has no valid challenge.")
            val user = if (create) account(options.optJSONObject("user")) else null
            val algorithms = options.optJSONArray("pubKeyCredParams")?.let { params ->
                (0 until params.length()).mapNotNull { params.optJSONObject(it) }
                    .filter { it.optString("type") == "public-key" }
                    .map { it.optInt("alg") }
            }.orEmpty()
            val credentials = options.optJSONArray(if (create) "excludeCredentials" else "allowCredentials")
            val credentialIds = credentials?.let { list ->
                (0 until list.length()).mapNotNull { list.optJSONObject(it)?.optString("id") }
                    .filter { it.isNotEmpty() && BASE64URL.matches(it) }
            }.orEmpty()
            return PasskeyRequest(create, caller, rpId, challenge, user, algorithms, credentialIds, clientDataHash)
        }

        /** The account a passkey is registered for (WebAuthn's user). */
        private fun account(user: JSONObject?): JSONObject {
            if (user == null) throw PasskeyRefused("The request doesn't say which account it's for.")
            val id = user.optString("id")
            if (!BASE64URL.matches(id) || id.fromBase64Url().size !in 1..64)
                throw PasskeyRefused("The site's id for the account isn't valid.")
            return JSONObject()
                .put("id", id)
                .put("name", user.optString("name"))
                .put("displayName", user.optString("displayName"))
        }

        private val RP_ID = Regex("^(?!-)[a-z0-9-]{1,63}(?<!-)(\\.(?!-)[a-z0-9-]{1,63}(?<!-))*$")
        private val BASE64URL = Regex("^[A-Za-z0-9_-]+$")

        /** Whether a page at `origin` is on the domain `rpId` (as
         *  frontend/passkeys.ts: rpIdAllowedFor). */
        fun originMatches(origin: String, rpId: String): Boolean {
            val uri = Uri.parse(origin)
            val host = uri.host?.lowercase() ?: return false
            val secure = uri.scheme == "https" ||
                (uri.scheme == "http" && (host == "localhost" || host.endsWith(".localhost")))
            return secure && (host == rpId || host.endsWith(".$rpId"))
        }

        private fun quote(text: String): String = buildString {
            append('"')
            for (c in text) when {
                c == '"' -> append("\\\"")
                c == '\\' -> append("\\\\")
                c < ' ' -> append("\\u%04x".format(c.code))
                else -> append(c)
            }
            append('"')
        }
    }
}
