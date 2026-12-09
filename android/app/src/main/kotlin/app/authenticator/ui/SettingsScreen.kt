package app.authenticator.ui

import android.view.autofill.AutofillManager
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import app.authenticator.AppSettings
import app.authenticator.AutoBackup
import app.authenticator.BackupStatus
import app.authenticator.BuildConfig
import app.authenticator.Lang
import app.authenticator.core.AutoBackupFiles
import app.authenticator.core.Backup
import app.authenticator.t
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle

/** The automatic backup as shown in the settings; null when it is off. */
class BackupInfo(val folder: String, val status: BackupStatus)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    settings: AppSettings,
    lockAvailable: Boolean,
    backup: BackupInfo?,
    revealedBackupPassword: String?,
    snackbar: SnackbarHostState,
    onChange: (AppSettings) -> Unit,
    onAutofillSettings: () -> Unit,
    onBackupSetup: (String) -> Unit,
    onBackupNow: () -> Unit,
    onBackupOff: () -> Unit,
    onBackupReveal: () -> Unit,
    onBackupHide: () -> Unit,
    onBack: () -> Unit,
) {
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(t("Settings")) },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = t("Back")) } },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { padding ->
        Column(Modifier.padding(padding).verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
            SettingsCard(t("Security")) {
                SettingSwitch(
                    title = t("App lock"),
                    subtitle = if (lockAvailable) t("Fingerprint, face or screen lock (PIN, pattern, password)") else t("Set up a screen lock on your phone to use this"),
                    checked = settings.appLock && lockAvailable,
                    enabled = lockAvailable,
                ) { onChange(settings.copy(appLock = it)) }
                if (settings.appLock && lockAvailable) {
                    Text(t("Lock after leaving the app"), style = MaterialTheme.typography.labelLarge)
                    listOf(
                        0 to t("Immediately"),
                        30 to t("After 30 seconds"),
                        60 to t("After 1 minute"),
                        300 to t("After 5 minutes"),
                    ).forEach { (seconds, label) ->
                        RadioRow(label, settings.lockDelaySeconds == seconds) { onChange(settings.copy(lockDelaySeconds = seconds)) }
                    }
                }
                SettingSwitch(
                    title = t("Block screenshots"),
                    subtitle = t("Also hides the codes in the recent apps screen"),
                    checked = settings.blockScreenshots,
                ) { onChange(settings.copy(blockScreenshots = it)) }
                SettingSwitch(
                    title = t("Clear copied codes and passwords"),
                    subtitle = t("Removes them from the clipboard after 30 seconds"),
                    checked = settings.clearClipboard,
                ) { onChange(settings.copy(clearClipboard = it)) }
            }
            AutofillCard(onAutofillSettings)
            BackupCard(backup, onBackupSetup, onBackupNow, onBackupOff, onBackupReveal)
            SettingsCard(t("Language")) {
                RadioRow("English", settings.language != Lang.PORTUGUESE) { onChange(settings.copy(language = Lang.ENGLISH)) }
                RadioRow("Português", settings.language == Lang.PORTUGUESE) { onChange(settings.copy(language = Lang.PORTUGUESE)) }
            }
            SettingsCard(t("About")) {
                Text("Authenticator ${BuildConfig.VERSION_NAME}", style = MaterialTheme.typography.bodyMedium)
                Note(
                    t("This app has no internet permission: your codes and passwords never leave the phone unless you export them. They are stored encrypted with a key kept in the Android Keystore."),
                )
            }
        }
    }
    if (revealedBackupPassword != null) {
        AlertDialog(
            onDismissRequest = onBackupHide,
            title = { Text(t("Backup password")) },
            text = {
                SelectionContainer {
                    Text(revealedBackupPassword, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.titleMedium)
                }
            },
            confirmButton = { TextButton(onClick = onBackupHide) { Text(t("Close")) } },
        )
    }
}

@Composable
private fun SettingsCard(title: String, content: @Composable () -> Unit) {
    Card {
        Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            content()
        }
    }
}

@Composable
private fun Note(text: String) {
    Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

/** Lets the user make this app the phone's autofill service, and shows whether it is. */
@Composable
private fun AutofillCard(onOpenSettings: () -> Unit) {
    val context = LocalContext.current
    val manager = remember { context.getSystemService(AutofillManager::class.java) }
    if (manager == null || !manager.isAutofillSupported) return
    var enabled by remember { mutableStateOf(manager.hasEnabledAutofillServices()) }
    // The choice is made in the phone's settings: look again when coming back.
    val owner = LocalLifecycleOwner.current
    DisposableEffect(owner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) enabled = manager.hasEnabledAutofillServices()
        }
        owner.lifecycle.addObserver(observer)
        onDispose { owner.lifecycle.removeObserver(observer) }
    }
    SettingsCard(t("Autofill")) {
        if (enabled) {
            Text(
                t("On. Tap a user name or password field in another app or in the browser and choose Authenticator."),
                style = MaterialTheme.typography.bodyMedium,
            )
        } else {
            Text(
                t("Fills in your saved user names, passwords and 2FA codes in other apps and in the browser."),
                style = MaterialTheme.typography.bodyMedium,
            )
        }
        Note(t("Nothing is filled in without your fingerprint, face or screen lock while the app lock is on."))
        Note(t("In Chrome, also open Chrome's Settings, Autofill services, and choose \"Autofill using another service\"."))
        if (enabled) {
            OutlinedButton(onClick = {
                manager.disableAutofillServices()
                enabled = false
            }) { Text(t("Turn off")) }
        } else {
            Button(onClick = onOpenSettings) { Text(t("Turn on…")) }
        }
    }
}

@Composable
private fun BackupCard(
    backup: BackupInfo?,
    onSetup: (String) -> Unit,
    onNow: () -> Unit,
    onOff: () -> Unit,
    onReveal: () -> Unit,
) {
    var asking by remember { mutableStateOf(false) }
    SettingsCard(t("Automatic backup")) {
        if (backup == null) {
            Text(
                t("Keeps an encrypted copy of your 2FA codes and passwords in a folder you choose, updated whenever something changes."),
                style = MaterialTheme.typography.bodyMedium,
            )
            Note(
                t("Choose a folder that your cloud or sync app copies, or a memory card, and you are covered if the phone is lost. The app itself still never uses the internet."),
            )
            Button(onClick = { asking = true }) { Text(t("Set up…")) }
        } else {
            Text(t("Folder: %s", AutoBackup.folderName(backup.folder)), style = MaterialTheme.typography.bodyMedium)
            val status = backup.status
            when {
                status.time == 0L -> Text(t("No backup written yet."), style = MaterialTheme.typography.bodyMedium)
                status.error.isEmpty() -> Text(t("Last backup: %s", formatTime(status.time)), style = MaterialTheme.typography.bodyMedium)
                else -> Text(
                    t("Last backup failed (%s): %s", formatTime(status.time), status.error),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.error,
                )
            }
            Note(
                t("One file per day; the newest %d are kept. To restore, use \"Restore backup file\" with the backup password.", AutoBackupFiles.KEEP),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = onNow) { Text(t("Back up now")) }
                OutlinedButton(onClick = onReveal) { Text(t("Show password")) }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { asking = true }) { Text(t("Change…")) }
                TextButton(onClick = onOff) { Text(t("Turn off")) }
            }
        }
    }
    if (asking) {
        BackupSetupDialog(
            onConfirm = { password ->
                asking = false
                onSetup(password)
            },
            onDismiss = { asking = false },
        )
    }
}

@Composable
private fun BackupSetupDialog(onConfirm: (String) -> Unit, onDismiss: () -> Unit) {
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(t("Automatic backup")) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(t("Choose a password for the backup files. You need it to restore them, so write it down somewhere safe."))
                OutlinedTextField(
                    password,
                    { password = it },
                    label = { Text(t("Password (at least %d characters)", Backup.MIN_PASSWORD_LENGTH)) },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    confirm,
                    { confirm = it },
                    label = { Text(t("Repeat password")) },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    modifier = Modifier.fillMaxWidth(),
                )
                error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            }
        },
        confirmButton = {
            TextButton(onClick = {
                error = when {
                    password.length < Backup.MIN_PASSWORD_LENGTH -> t("Use at least %d characters.", Backup.MIN_PASSWORD_LENGTH)
                    password != confirm -> t("The passwords do not match.")
                    else -> null
                }
                if (error == null) onConfirm(password)
            }) { Text(t("Choose folder…")) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(t("Cancel")) } },
    )
}

private fun formatTime(millis: Long): String =
    DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM, FormatStyle.SHORT).withLocale(Lang.locale)
        .format(Instant.ofEpochMilli(millis).atZone(ZoneId.systemDefault()))

@Composable
private fun RadioRow(label: String, selected: Boolean, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().selectable(selected = selected, role = Role.RadioButton, onClick = onClick),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RadioButton(selected = selected, onClick = null)
        Spacer(Modifier.size(8.dp))
        Text(label)
    }
}

@Composable
private fun SettingSwitch(title: String, subtitle: String, checked: Boolean, enabled: Boolean = true, onChange: (Boolean) -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked = checked, onCheckedChange = onChange, enabled = enabled)
    }
}
