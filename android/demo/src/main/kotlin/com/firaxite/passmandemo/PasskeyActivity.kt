package com.firaxite.passmandemo

import android.app.Activity
import android.os.Bundle
import android.util.Base64
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.credentials.CreateCredentialResponse
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.CredentialManager
import androidx.credentials.CredentialManagerCallback
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Registers a passkey and signs in with it through Credential Manager, as a
 * browser would for a page on https://demo.example (debug builds of Passman
 * take apps signed with their key, like this one, for browsers), or as an app
 * (which demo.example doesn't list as its own, so Passman refuses it). Shows
 * what came back: the client data and the response, for the tests to check.
 *
 * Intent extras: "exclude" (registering) and "allow" (signing in), a
 * credential id the site already knows or accepts.
 */
class PasskeyActivity : Activity() {
    private lateinit var result: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // drawn edge to edge, the action bar would cover the first button
        actionBar?.hide()
        val padding = (24 * resources.displayMetrics.density).toInt()
        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(padding, padding * 3, padding, padding)
        }
        column.addView(TextView(this).apply { text = "Passkeys for $RP_ID"; textSize = 24f })
        fun action(id: Int, label: String, run: () -> Unit) = column.addView(
            Button(this).apply {
                this.id = id
                text = label
                setOnClickListener { run() }
            },
        )
        action(R.id.create_passkey, "Create passkey") { create() }
        action(R.id.sign_in_passkey, "Sign in with passkey") { signIn(asBrowser = true) }
        action(R.id.sign_in_app, "Sign in as an app") { signIn(asBrowser = false) }
        result = TextView(this).apply {
            id = R.id.passkey_result
            setTextIsSelectable(true)
        }
        column.addView(result)
        setContentView(ScrollView(this).apply { addView(column) })
    }

    private fun create() {
        val challenge = randomBase64Url()
        val options = JSONObject()
            .put("rp", JSONObject().put("id", RP_ID).put("name", "Demo"))
            .put(
                "user",
                JSONObject().put("id", "alice-id".toByteArray().toBase64Url())
                    .put("name", "alice").put("displayName", "Alice"),
            )
            .put("challenge", challenge)
            .put(
                "pubKeyCredParams",
                JSONArray().put(JSONObject().put("type", "public-key").put("alg", -7))
                    .put(JSONObject().put("type", "public-key").put("alg", -257)),
            )
            .put(
                "authenticatorSelection",
                JSONObject().put("residentKey", "required").put("userVerification", "required"),
            )
            .put("excludeCredentials", credentials("exclude"))
        val clientData = clientData("webauthn.create", challenge)
        val request = CreatePublicKeyCredentialRequest(options.toString(), clientData.sha256(), false, ORIGIN)
        result.text = ""
        CredentialManager.create(this).createCredentialAsync(
            this, request, null, mainExecutor,
            object : CredentialManagerCallback<CreateCredentialResponse, CreateCredentialException> {
                override fun onResult(result: CreateCredentialResponse) = show(
                    clientData,
                    challenge,
                    (result as CreatePublicKeyCredentialResponse).registrationResponseJson,
                )

                override fun onError(e: CreateCredentialException) = showError(e.type, e.message)
            },
        )
    }

    private fun signIn(asBrowser: Boolean) {
        val challenge = randomBase64Url()
        val options = JSONObject()
            .put("rpId", RP_ID)
            .put("challenge", challenge)
            .put("userVerification", "required")
            .put("allowCredentials", credentials("allow"))
        // as an app, Passman makes the client data itself
        val clientData = if (asBrowser) clientData("webauthn.get", challenge) else null
        val request = GetCredentialRequest.Builder()
            .addCredentialOption(GetPublicKeyCredentialOption(options.toString(), clientData?.sha256()))
            .apply { if (asBrowser) setOrigin(ORIGIN) }
            .build()
        result.text = ""
        CredentialManager.create(this).getCredentialAsync(
            this, request, null, mainExecutor,
            object : CredentialManagerCallback<GetCredentialResponse, GetCredentialException> {
                override fun onResult(result: GetCredentialResponse) = show(
                    clientData,
                    challenge,
                    (result.credential as PublicKeyCredential).authenticationResponseJson,
                )

                override fun onError(e: GetCredentialException) = showError(e.type, e.message)
            },
        )
    }

    private fun show(clientData: String?, challenge: String, response: String) {
        result.text = JSONObject()
            .put("clientDataJSON", clientData?.toByteArray()?.toBase64Url() ?: JSONObject.NULL)
            .put("challenge", challenge)
            .put("response", JSONObject(response))
            .toString()
    }

    private fun showError(type: String, message: CharSequence?) {
        result.text = "Error: $type: $message"
    }

    private fun credentials(extra: String): JSONArray = JSONArray().apply {
        intent.getStringExtra(extra)?.let { put(JSONObject().put("type", "public-key").put("id", it)) }
    }

    /** The client data a browser makes for the page. */
    private fun clientData(type: String, challenge: String) =
        """{"type":"$type","challenge":"$challenge","origin":"$ORIGIN","crossOrigin":false}"""

    private fun randomBase64Url() = ByteArray(32).also { SecureRandom().nextBytes(it) }.toBase64Url()

    private fun ByteArray.toBase64Url(): String =
        Base64.encodeToString(this, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)

    private fun String.sha256(): ByteArray = MessageDigest.getInstance("SHA-256").digest(toByteArray())

    private companion object {
        const val RP_ID = "demo.example"
        const val ORIGIN = "https://$RP_ID"
    }
}
