package app.authenticator.autofill

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.widget.RemoteViews
import app.authenticator.Lang
import app.authenticator.R
import app.authenticator.SettingsStore
import app.authenticator.t

/**
 * Android Autofill: when another app or a browser shows a sign-in form, the
 * system asks this service what to offer. It only offers one line,
 * "Authenticator"; nothing is decrypted here. Tapping the line opens
 * [AutofillActivity], which checks the fingerprint (if the app lock is on)
 * and returns the login.
 */
class AuthenticatorAutofillService : AutofillService() {
    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        val response = runCatching { respond(request) }.getOrNull()
        callback.onSuccess(response)
    }

    private fun respond(request: FillRequest): FillResponse? {
        val structure = request.fillContexts.lastOrNull()?.structure ?: return null
        // Never fill this app's own screens.
        if (structure.activityComponent.packageName == packageName) return null
        if (!SettingsStore(this).hasLogins) return null
        val target = ScreenParser.parse(structure) ?: return null
        Lang.load(this)

        val presentation = RemoteViews(packageName, R.layout.autofill_item).apply {
            setTextViewText(R.id.autofill_title, "Authenticator")
            setTextViewText(
                R.id.autofill_subtitle,
                if (target.password == null && target.username == null) t("Fill in the 2FA code") else t("Choose a saved login"),
            )
        }
        val intent = Intent(this, AutofillActivity::class.java)
            .putExtra(AutofillActivity.EXTRA_PACKAGE, target.packageName)
            .putExtra(AutofillActivity.EXTRA_DOMAIN, target.webDomain)
            .putExtra(AutofillActivity.EXTRA_SCHEME, target.webScheme)
            .putExtra(AutofillActivity.EXTRA_USERNAME_ID, target.username)
            .putExtra(AutofillActivity.EXTRA_PASSWORD_ID, target.password)
            .putExtra(AutofillActivity.EXTRA_OTP_ID, target.otp)
        // The system adds its own extras when it starts the screen, so the intent must be mutable.
        val flags = PendingIntent.FLAG_CANCEL_CURRENT or (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
        val sender = PendingIntent.getActivity(this, nextRequestCode++, intent, flags).intentSender

        @Suppress("DEPRECATION")
        val dataset = Dataset.Builder(presentation)
        // No values yet: they are returned by AutofillActivity after the user is verified.
        for (id in listOfNotNull(target.username, target.password, target.otp)) {
            @Suppress("DEPRECATION")
            dataset.setValue(id, null)
        }
        dataset.setAuthentication(sender)
        return FillResponse.Builder().addDataset(dataset.build()).build()
    }

    /** Saving from other apps is not offered; logins are added in the app. */
    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        callback.onSuccess()
    }

    private companion object {
        var nextRequestCode = 1
    }
}
