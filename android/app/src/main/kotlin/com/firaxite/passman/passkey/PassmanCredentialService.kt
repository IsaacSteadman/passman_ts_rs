package com.firaxite.passman.passkey

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import com.firaxite.passman.R
import com.firaxite.passman.ServerSettings
import java.util.concurrent.atomic.AtomicInteger

/**
 * Android's Credential Manager (Android 14 and later): offers Passman for
 * saving a new passkey, and for signing in with a passkey. Like autofill,
 * nothing is read from the vault here: Passman is offered as one entry, and
 * picking it opens PasskeyActivity, which unlocks the vault and lets the user
 * choose. (So it's offered for every site, whether or not the vault holds a
 * passkey for it.)
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class PassmanCredentialService : CredentialProviderService() {
    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        val response = BeginCreateCredentialResponse.Builder()
        if (request is BeginCreatePublicKeyCredentialRequest && usable(request.callingAppInfo)) {
            response.addCreateEntry(
                CreateEntry.Builder(getString(R.string.app_name), pendingIntent(PasskeyActivity.CREATE))
                    .setDescription(getString(R.string.passkey_save))
                    .build(),
            )
        }
        callback.onResult(response.build())
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        val response = BeginGetCredentialResponse.Builder()
        if (usable(request.callingAppInfo)) {
            for (option in request.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>()) {
                response.addCredentialEntry(
                    PublicKeyCredentialEntry.Builder(
                        this,
                        getString(R.string.passkey_entry),
                        pendingIntent(PasskeyActivity.GET),
                        option,
                    ).setDisplayName(getString(R.string.passkey_entry_detail)).build(),
                )
            }
        }
        callback.onResult(response.build())
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        // nothing is kept between requests
        callback.onResult(null)
    }

    /** Whether to offer Passman: a server is set up, and who's asking can be
     *  told (and isn't Passman itself). */
    private fun usable(info: androidx.credentials.provider.CallingAppInfo?): Boolean =
        info != null && ServerSettings(this).origin != null && PasskeyCaller.of(this, info) != null

    /** Opens PasskeyActivity; mutable, as Android adds the request to it. */
    private fun pendingIntent(mode: String): PendingIntent = PendingIntent.getActivity(
        this,
        requestCodes.incrementAndGet(),
        Intent(this, PasskeyActivity::class.java).putExtra(PasskeyActivity.MODE, mode),
        PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    private companion object {
        val requestCodes = AtomicInteger()
    }
}
