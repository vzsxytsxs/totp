package app.authenticator.autofill

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_WEAK
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import app.authenticator.Lang
import app.authenticator.R
import app.authenticator.SettingsStore
import app.authenticator.VaultStore
import app.authenticator.core.Account
import app.authenticator.core.AutofillLogic
import app.authenticator.core.Login
import app.authenticator.core.Otp
import app.authenticator.core.OtpType
import app.authenticator.t
import app.authenticator.ui.AuthenticatorTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Opened by the system when the user taps "Authenticator" in the autofill
 * suggestions of another app. Verifies the user (when the app lock is on),
 * then returns the login to fill in: directly when a trusted browser shows a
 * website with exactly one saved login, otherwise after the user picks one.
 */
class AutofillActivity : FragmentActivity() {
    private class Choices(val suggested: List<Login>, val others: List<Login>)

    private var choices by mutableStateOf<Choices?>(null)
    private var accounts: List<Account> = emptyList()

    private val targetPackage get() = intent.getStringExtra(EXTRA_PACKAGE).orEmpty()
    private val domain get() = intent.getStringExtra(EXTRA_DOMAIN).orEmpty()
    private val scheme get() = intent.getStringExtra(EXTRA_SCHEME).orEmpty()
    private val usernameId get() = id(EXTRA_USERNAME_ID)
    private val passwordId get() = id(EXTRA_PASSWORD_ID)
    private val otpId get() = id(EXTRA_OTP_ID)

    @Suppress("DEPRECATION")
    private fun id(name: String): AutofillId? =
        if (Build.VERSION.SDK_INT >= 33) intent.getParcelableExtra(name, AutofillId::class.java) else intent.getParcelableExtra(name)

    private val otpOnly get() = usernameId == null && passwordId == null

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        Lang.load(this)
        val settings = SettingsStore(this).load()
        if (settings.blockScreenshots) {
            window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        }
        setContent {
            AuthenticatorTheme {
                choices?.let { Chooser(it) }
            }
        }
        val canAuthenticate = BiometricManager.from(this).canAuthenticate(BIOMETRIC_WEAK or DEVICE_CREDENTIAL) ==
            BiometricManager.BIOMETRIC_SUCCESS
        if (settings.appLock && canAuthenticate) authenticate() else load()
    }

    private fun authenticate() {
        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = load()

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) = cancel()
            },
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(t("Fill in with Authenticator"))
            .setSubtitle(t("Use your fingerprint, face or screen lock"))
            .setAllowedAuthenticators(BIOMETRIC_WEAK or DEVICE_CREDENTIAL)
            .build()
        prompt.authenticate(info)
    }

    private fun load() {
        lifecycleScope.launch {
            val data = withContext(Dispatchers.IO) { runCatching { VaultStore(applicationContext).load() } }.getOrNull()
            if (data == null) {
                fail(t("Could not open your passwords. Open Authenticator to check."))
                return@launch
            }
            accounts = data.accounts
            // On a 2FA code page only logins with a time-based code linked can help.
            val usable = if (otpOnly) data.logins.filter { code(it) != null } else data.logins
            val suggested = AutofillLogic.suggestions(usable, targetPackage, domain, scheme)
            val trusted = domain.isNotEmpty() && targetPackage in AutofillLogic.trustedBrowsers && Build.VERSION.SDK_INT >= 28
            if (trusted && suggested.size == 1) {
                reply(suggested[0])
            } else if (usable.isEmpty()) {
                fail(if (otpOnly) t("No saved login has a 2FA code linked.") else t("No passwords saved yet."))
            } else {
                val ids = suggested.map { it.id }.toSet()
                choices = Choices(suggested, usable.filterNot { it.id in ids }.sortedBy { it.displayTitle.lowercase() })
            }
        }
    }

    /** The current code of the time-based 2FA account linked to a login. */
    private fun code(login: Login): String? {
        if (login.otp.isEmpty()) return null
        val account = accounts.firstOrNull { it.id == login.otp && it.type == OtpType.TOTP } ?: return null
        return account.codeAt(Otp.nowSeconds())
    }

    private fun reply(login: Login) {
        val values = buildList {
            usernameId?.let { if (login.username.isNotEmpty()) add(it to login.username) }
            passwordId?.let { if (login.password.isNotEmpty()) add(it to login.password) }
            otpId?.let { id -> code(login)?.let { add(id to it) } }
        }
        if (values.isEmpty()) {
            fail(t("This login has nothing to fill in here."))
            return
        }
        val presentation = RemoteViews(packageName, R.layout.autofill_item).apply {
            setTextViewText(R.id.autofill_title, login.displayTitle)
            setTextViewText(R.id.autofill_subtitle, login.username)
        }
        @Suppress("DEPRECATION")
        val dataset = Dataset.Builder(presentation)
        for ((id, value) in values) {
            @Suppress("DEPRECATION")
            dataset.setValue(id, AutofillValue.forText(value))
        }
        setResult(Activity.RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset.build()))
        finish()
    }

    private fun fail(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show()
        cancel()
    }

    private fun cancel() {
        setResult(Activity.RESULT_CANCELED)
        finish()
    }

    @Composable
    private fun Chooser(choices: Choices) {
        var query by remember { mutableStateOf("") }
        val q = query.trim()
        fun matches(login: Login) = q.isEmpty() || login.displayTitle.contains(q, ignoreCase = true) ||
            login.username.contains(q, ignoreCase = true) || login.url.contains(q, ignoreCase = true)
        val suggested = choices.suggested.filter(::matches)
        val others = choices.others.filter(::matches)

        Box(
            Modifier
                .fillMaxSize()
                .background(Color.Black.copy(alpha = 0.45f))
                .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null, onClick = ::cancel)
                .statusBarsPadding()
                .imePadding(),
            contentAlignment = Alignment.BottomCenter,
        ) {
            Surface(
                shape = RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp),
                tonalElevation = 3.dp,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 520.dp)
                    // Taps on the sheet itself must not close it.
                    .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null, onClick = {}),
            ) {
                Column(Modifier.navigationBarsPadding().padding(top = 16.dp)) {
                    Text(
                        if (otpOnly) t("Which 2FA code?") else t("Which login?"),
                        style = MaterialTheme.typography.titleLarge,
                        modifier = Modifier.padding(horizontal = 20.dp),
                    )
                    Text(
                        if (domain.isNotEmpty()) t("For %s, in the app %s", domain, targetPackage) else t("For the app %s", targetPackage),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(horizontal = 20.dp, vertical = 4.dp),
                    )
                    if (choices.suggested.size + choices.others.size > 6) {
                        OutlinedTextField(
                            query,
                            { query = it },
                            placeholder = { Text(t("Search passwords")) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 8.dp),
                        )
                    }
                    LazyColumn(Modifier.fillMaxWidth()) {
                        if (suggested.isNotEmpty()) {
                            item { SectionLabel(t("Suggested")) }
                            items(suggested, key = { "s" + it.id }) { LoginRow(it) }
                        }
                        if (others.isNotEmpty()) {
                            item { SectionLabel(if (choices.suggested.isEmpty()) t("All passwords") else t("Other passwords")) }
                            items(others, key = { "o" + it.id }) { LoginRow(it) }
                        }
                        if (suggested.isEmpty() && others.isEmpty()) {
                            item {
                                Text(
                                    t("No passwords match your search."),
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.padding(20.dp),
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    @Composable
    private fun SectionLabel(text: String) {
        Text(
            text,
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.primary,
            modifier = Modifier.padding(start = 20.dp, end = 20.dp, top = 12.dp, bottom = 4.dp),
        )
    }

    @Composable
    private fun LoginRow(login: Login) {
        ListItem(
            headlineContent = { Text(login.displayTitle, maxLines = 1, overflow = TextOverflow.Ellipsis) },
            supportingContent = {
                Text(login.username.ifEmpty { login.host }, maxLines = 1, overflow = TextOverflow.Ellipsis)
            },
            colors = ListItemDefaults.colors(containerColor = Color.Transparent),
            modifier = Modifier.clickable { reply(login) },
        )
        HorizontalDivider(Modifier.padding(horizontal = 20.dp))
    }

    companion object {
        const val EXTRA_PACKAGE = "package"
        const val EXTRA_DOMAIN = "domain"
        const val EXTRA_SCHEME = "scheme"
        const val EXTRA_USERNAME_ID = "username_id"
        const val EXTRA_PASSWORD_ID = "password_id"
        const val EXTRA_OTP_ID = "otp_id"
    }
}
