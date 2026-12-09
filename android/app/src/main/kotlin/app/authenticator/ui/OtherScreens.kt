package app.authenticator.ui

import android.app.Activity
import android.view.WindowManager
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import app.authenticator.AppSettings
import app.authenticator.BuildConfig
import app.authenticator.Entry
import app.authenticator.QrCodes
import app.authenticator.core.Backup
import app.authenticator.t

@Composable
fun LockScreen(snackbar: SnackbarHostState, onUnlock: () -> Unit) {
    LaunchedEffect(Unit) { onUnlock() }
    Scaffold(snackbarHost = { SnackbarHost(snackbar) }) { padding ->
        LockContent(Modifier.padding(padding), onUnlock)
    }
}

@Composable
private fun LockContent(modifier: Modifier, onUnlock: () -> Unit) {
    Column(
        modifier.fillMaxSize().padding(32.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            Modifier
                .size(80.dp)
                .background(Color.Black, RoundedCornerShape(22.dp))
                .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(22.dp)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(AppIcons.Shield, contentDescription = null, tint = Color.White, modifier = Modifier.size(48.dp))
        }
        Spacer(Modifier.height(24.dp))
        Text(t("Authenticator is locked"), style = MaterialTheme.typography.headlineSmall)
        Spacer(Modifier.height(8.dp))
        Text(
            t("Use your fingerprint, face or screen lock to continue."),
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(24.dp))
        Button(onClick = onUnlock) { Text(t("Unlock")) }
    }
}

@Composable
fun VaultErrorScreen(error: String, onReset: () -> Unit) {
    var confirm by remember { mutableStateOf(false) }
    Column(
        Modifier.fillMaxSize().background(MaterialTheme.colorScheme.surface).padding(32.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(t("Your accounts could not be opened"), style = MaterialTheme.typography.headlineSmall, textAlign = TextAlign.Center)
        Spacer(Modifier.height(12.dp))
        Text(error, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
        Spacer(Modifier.height(24.dp))
        OutlinedButton(onClick = { confirm = true }) { Text(t("Delete stored data and start over")) }
    }
    if (confirm) {
        AlertDialog(
            onDismissRequest = { confirm = false },
            title = { Text(t("Delete stored data?")) },
            text = { Text(t("This permanently deletes the unreadable data. You can then restore your accounts from a backup file or re-add them.")) },
            confirmButton = { TextButton(onClick = { confirm = false; onReset() }) { Text(t("Delete"), color = MaterialTheme.colorScheme.error) } },
            dismissButton = { TextButton(onClick = { confirm = false }) { Text(t("Cancel")) } },
        )
    }
}

@Composable
fun BusyOverlay(text: String) {
    Dialog(onDismissRequest = {}) {
        Surface(shape = RoundedCornerShape(16.dp)) {
            Row(Modifier.padding(24.dp), verticalAlignment = Alignment.CenterVertically) {
                CircularProgressIndicator(Modifier.size(32.dp))
                Spacer(Modifier.size(16.dp))
                Text(text)
            }
        }
    }
}

@Composable
fun EditDialog(
    entry: Entry,
    onSave: (String, String) -> Unit,
    onDelete: () -> Unit,
    onMove: (Int) -> Unit,
    onShowQr: () -> Unit,
    onDismiss: () -> Unit,
) {
    var issuer by rememberSaveable { mutableStateOf(entry.account.issuer) }
    var name by rememberSaveable { mutableStateOf(entry.account.name) }
    var confirmDelete by rememberSaveable { mutableStateOf(false) }
    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = onDismiss,
            title = { Text(t("Delete account?")) },
            text = {
                Text(
                    t("\"%s\" will be removed from this phone. Make sure you can still sign in another way (for example, the account is also on another device), or you may lose access.", entry.account.displayTitle),
                )
            },
            confirmButton = {
                TextButton(onClick = onDelete) { Text(t("Delete"), color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = onDismiss) { Text(t("Cancel")) } },
        )
        return
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(t("Edit account")) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(issuer, { issuer = it }, label = { Text(t("Service")) }, singleLine = true)
                OutlinedTextField(name, { name = it }, label = { Text(t("Account")) }, singleLine = true)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { onMove(-1) }) { Text(t("Move up")) }
                    OutlinedButton(onClick = { onMove(1) }) { Text(t("Move down")) }
                }
                TextButton(onClick = onShowQr) {
                    Icon(AppIcons.QrCode, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.size(8.dp))
                    Text(t("Show QR code (export this account)"))
                }
                TextButton(onClick = { confirmDelete = true }) {
                    Text(t("Delete account…"), color = MaterialTheme.colorScheme.error)
                }
            }
        },
        confirmButton = { TextButton(onClick = { onSave(issuer, name) }) { Text(t("Save")) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(t("Cancel")) } },
    )
}

@Composable
fun BackupPasswordDialog(onRestore: (String) -> Unit, onDismiss: () -> Unit) {
    var password by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(t("Backup password")) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(t("Enter the password used when the backup was created."))
                OutlinedTextField(
                    password,
                    { password = it },
                    label = { Text(t("Password")) },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                )
            }
        },
        confirmButton = {
            TextButton(onClick = { onRestore(password); password = "" }, enabled = password.isNotEmpty()) { Text(t("Restore")) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(t("Cancel")) } },
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ExportScreen(
    accounts: Int,
    accountsTotal: Int,
    logins: Int,
    loginsTotal: Int,
    snackbar: SnackbarHostState,
    onChoose: () -> Unit,
    onShowQr: () -> Unit,
    onSaveBackup: (String) -> Unit,
    onBack: () -> Unit,
) {
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(t("Export / transfer")) },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = t("Back")) } },
            )
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { padding ->
        Column(
            Modifier.padding(padding).verticalScroll(rememberScrollState()).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Card {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(t("What to export"), style = MaterialTheme.typography.titleMedium)
                    Text(
                        buildString {
                            append(if (accounts == accountsTotal) t("All %s 2FA codes", accountsTotal) else t("%s of %s 2FA codes", accounts, accountsTotal))
                            if (loginsTotal > 0) {
                                append(if (logins == loginsTotal) t(", all %s passwords", loginsTotal) else t(", %s of %s passwords", logins, loginsTotal))
                            }
                        },
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Text(
                        t("To export a single 2FA code, long-press it in the list and choose \"Show QR code\"."),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    OutlinedButton(onClick = onChoose) { Text(t("Choose…")) }
                }
            }
            Card {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(t("QR codes (Google Authenticator format)"), style = MaterialTheme.typography.titleMedium)
                    Text(
                        t("Scan them with Google Authenticator, this app on another phone, or most other authenticator apps. Only 2FA codes: passwords go only in the backup file."),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Text(
                        t("Anyone who sees these codes can copy your accounts. Show them only to your own device."),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                    Button(onClick = onShowQr, enabled = accounts > 0) { Text(t("Show QR codes")) }
                }
            }
            Card {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(t("Encrypted backup file"), style = MaterialTheme.typography.titleMedium)
                    Text(
                        t("Saves the chosen 2FA codes and passwords in a password-protected file (Argon2id + AES-256). Restore it with this app on Windows or on another phone. Without the password the file cannot be opened."),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    OutlinedTextField(
                        password,
                        { password = it },
                        label = { Text(t("Password (at least %s characters)", Backup.MIN_PASSWORD_LENGTH)) },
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
                    FilledTonalButton(
                        enabled = accounts + logins > 0,
                        onClick = {
                            error = when {
                                password.length < Backup.MIN_PASSWORD_LENGTH -> t("Use at least %s characters.", Backup.MIN_PASSWORD_LENGTH)
                                password != confirm -> t("The passwords do not match.")
                                else -> null
                            }
                            if (error == null) {
                                onSaveBackup(password)
                                password = ""
                                confirm = ""
                            }
                        },
                    ) { Text(t("Save backup file…")) }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ExportQrScreen(uris: List<String>, note: String, single: Boolean, onDone: () -> Unit) {
    var index by rememberSaveable { mutableIntStateOf(0) }
    val bitmap = remember(index) { QrCodes.encode(uris[index]).asImageBitmap() }
    // Full brightness makes the code easier to scan from another device.
    val activity = LocalContext.current as? Activity
    DisposableEffect(activity) {
        val window = activity?.window
        val previous = window?.attributes?.screenBrightness ?: WindowManager.LayoutParams.BRIGHTNESS_OVERRIDE_NONE
        if (window != null) window.attributes = window.attributes.apply { screenBrightness = 1f }
        onDispose {
            if (window != null) window.attributes = window.attributes.apply { screenBrightness = previous }
        }
    }
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(t("Scan with your other device")) },
                navigationIcon = { IconButton(onClick = onDone) { Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = t("Back")) } },
            )
        },
    ) { padding ->
        Column(
            Modifier.padding(padding).fillMaxSize().padding(16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                if (single) {
                    t("Scan it with any authenticator app. In Google Authenticator: + → Scan a QR code. In this app: + → Scan QR code.")
                } else {
                    t("In Google Authenticator: Transfer accounts → Import accounts. In this app: + → Scan QR code.")
                },
                textAlign = TextAlign.Center,
                style = MaterialTheme.typography.bodyMedium,
            )
            Box(
                Modifier
                    .weight(1f, fill = false)
                    .widthIn(max = 420.dp)
                    .fillMaxWidth()
                    .aspectRatio(1f)
                    .background(Color.White, RoundedCornerShape(8.dp))
                    .padding(8.dp),
            ) {
                Image(
                    bitmap = bitmap,
                    contentDescription = t("Export QR code %s", index + 1),
                    filterQuality = FilterQuality.None,
                    modifier = Modifier.fillMaxSize(),
                )
            }
            if (uris.size > 1) Text(t("Code %s of %s", index + 1, uris.size), style = MaterialTheme.typography.titleMedium)
            Text(note, textAlign = TextAlign.Center, style = MaterialTheme.typography.bodySmall)
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedButton(onClick = { index-- }, enabled = index > 0) { Text(t("Previous")) }
                if (index < uris.size - 1) {
                    Button(onClick = { index++ }) { Text(t("Next")) }
                } else {
                    Button(onClick = onDone) { Text(t("Done")) }
                }
            }
        }
    }
}
