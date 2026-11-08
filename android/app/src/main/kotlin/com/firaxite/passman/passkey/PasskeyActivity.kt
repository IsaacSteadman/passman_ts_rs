package com.firaxite.passman.passkey

import android.content.Intent
import android.os.Build
import android.os.Bundle
import androidx.annotation.RequiresApi
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.domerrors.DomError
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.exceptions.domerrors.NotAllowedError
import androidx.credentials.exceptions.domerrors.NotSupportedError
import androidx.credentials.exceptions.domerrors.SecurityError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.exceptions.publickeycredential.GetPublicKeyCredentialDomException
import androidx.credentials.provider.PendingIntentHandler
import com.firaxite.passman.PageHost
import com.firaxite.passman.Reply
import org.json.JSONObject
import kotlin.concurrent.thread

/**
 * The passkey screen (android/web/autofill.html, as for autofill): unlocks an
 * account, then saves a new passkey in the vault or signs in with one the
 * user picks. The page is the authenticator (frontend/passkeys.ts); this
 * checks who's asking and answers Credential Manager. Shown over the app
 * that asks, and not in recent apps.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class PasskeyActivity : PageHost() {
    override val page = "autofill.html"

    private var create = false
    private var request: PasskeyRequest? = null
    /** Why the request can't be answered, once that's known. */
    private var refusal: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setResult(RESULT_CANCELED)
        create = intent.getStringExtra(MODE) == CREATE
        try {
            request = if (create) {
                val provider = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
                val calling = provider?.callingRequest as? CreatePublicKeyCredentialRequest
                val caller = provider?.let { PasskeyCaller.of(this, it.callingAppInfo) }
                if (calling == null || caller == null) null
                else PasskeyRequest.parse(true, caller, calling.requestJson, calling.clientDataHash)
            } else {
                val provider = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
                val option = provider?.credentialOptions?.filterIsInstance<GetPublicKeyCredentialOption>()?.firstOrNull()
                val caller = provider?.let { PasskeyCaller.of(this, it.callingAppInfo) }
                if (option == null || caller == null) null
                else PasskeyRequest.parse(false, caller, option.requestJson, option.clientDataHash)
            }
        } catch (e: PasskeyRefused) {
            refusal = e.message
        }
        if (request == null && refusal == null) {
            finish()
            return
        }
        showPage()
    }

    override fun handle(method: String, params: JSONObject, reply: Reply): Boolean {
        when (method) {
            "autofillContext" -> {
                val request = request
                if (request == null) {
                    reply.error(refusal ?: "", "refused")
                    return true
                }
                // checking an app's site uses the network
                thread {
                    try {
                        request.verifyCaller()
                        reply.ok(
                            JSONObject()
                                .put("mode", if (create) "passkey-create" else "passkey-get")
                                .put("target", request.caller.target.toJson())
                                .put("passkey", request.toJson()),
                        )
                    } catch (e: PasskeyRefused) {
                        refusal = e.message
                        reply.error(e.message ?: "", "refused")
                    } catch (e: Exception) {
                        reply.fail(e)
                    }
                }
            }

            "passkeyRegistration" -> {
                val request = request ?: return false
                val result = Intent()
                PendingIntentHandler.setCreateCredentialResponse(
                    result,
                    CreatePublicKeyCredentialResponse(request.registrationResponse(params)),
                )
                finishWith(result, reply)
            }

            "passkeyAssertion" -> {
                val request = request ?: return false
                val response = try {
                    request.assertionResponse(params)
                } catch (e: PasskeyRefused) {
                    reply.error(e.message ?: "")
                    return true
                }
                val result = Intent()
                PendingIntentHandler.setGetCredentialResponse(result, GetCredentialResponse(PublicKeyCredential(response)))
                finishWith(result, reply)
            }

            "passkeyError" -> finishWith(error(domError(params.getString("name")), params.getString("message")), reply)

            "autofillDone" -> {
                val refused = refusal
                finishWith(
                    if (refused != null) error(SecurityError(), refused)
                    else Intent().also {
                        if (create) PendingIntentHandler.setCreateCredentialException(it, CreateCredentialCancellationException())
                        else PendingIntentHandler.setGetCredentialException(it, GetCredentialCancellationException())
                    },
                    reply,
                )
            }

            else -> return false
        }
        return true
    }

    private fun finishWith(result: Intent, reply: Reply) {
        setResult(RESULT_OK, result)
        reply.ok()
        finish()
    }

    /** The error WebAuthn names `name`, from the page. */
    private fun domError(name: String): DomError = when (name) {
        "InvalidStateError" -> InvalidStateError()
        "NotSupportedError" -> NotSupportedError()
        else -> NotAllowedError()
    }

    private fun error(error: DomError, message: String) = Intent().also {
        if (create) PendingIntentHandler.setCreateCredentialException(it, CreatePublicKeyCredentialDomException(error, message))
        else PendingIntentHandler.setGetCredentialException(it, GetPublicKeyCredentialDomException(error, message))
    }

    companion object {
        const val MODE = "mode"
        const val CREATE = "create"
        const val GET = "get"
    }
}
