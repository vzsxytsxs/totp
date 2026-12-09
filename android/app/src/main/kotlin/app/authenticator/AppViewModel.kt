package app.authenticator

import android.app.Application
import android.net.Uri
import android.os.SystemClock
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_WEAK
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import app.authenticator.core.Account
import app.authenticator.core.Backup
import app.authenticator.core.ImportParser
import app.authenticator.core.Login
import app.authenticator.core.Merge
import app.authenticator.core.Migration
import app.authenticator.core.Otp
import app.authenticator.core.OtpException
import app.authenticator.core.OtpType
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.security.SecureRandom

data class Entry(val id: Long, val account: Account)

enum class HomeTab { Codes, Passwords }

sealed interface Screen {
    data object Home : Screen
    data object Scanner : Screen
    data object Manual : Screen
    data object Export : Screen

    /** QR codes to scan; [single] is one account's otpauth:// code (shown from the list). */
    data class ExportQr(val uris: List<String>, val note: String, val single: Boolean = false) : Screen

    /** What goes into an export (ids of accounts and logins). */
    data object ExportChoose : Screen
    data object Settings : Screen

    /** Add ([id] null) or view and edit a saved login; [fromCheck] returns to the password check. */
    data class LoginEdit(val id: String?, val fromCheck: Boolean = false) : Screen

    /** Weak and reused passwords. */
    data object PasswordCheck : Screen
}

/** Ids of the accounts and logins chosen for an export. */
data class ExportSelection(val accounts: Set<String>, val logins: Set<String>)

sealed interface ScanOutcome {
    val message: String

    /** Import finished: go back to the list. */
    data class Done(override val message: String) : ScanOutcome

    /** Part of a multi-code Google Authenticator export: keep scanning. */
    data class Continue(override val message: String) : ScanOutcome
    data class Error(override val message: String) : ScanOutcome
}

const val MAX_BACKUP_BYTES = 20 * 1024 * 1024

/** A change is written to the automatic backup this long after the last one. */
private const val BACKUP_DELAY_MS = 5_000L

@OptIn(ExperimentalCoroutinesApi::class)
class AppViewModel(app: Application) : AndroidViewModel(app) {
    private val store = VaultStore(app)
    private val settingsStore = SettingsStore(app)
    private val ioSerial = Dispatchers.IO.limitedParallelism(1)

    var settings by mutableStateOf(settingsStore.load())
        private set
    var locked by mutableStateOf(false)
        private set
    var loaded by mutableStateOf(false)
        private set
    var vaultError by mutableStateOf<String?>(null)
        private set
    var entries by mutableStateOf<List<Entry>>(emptyList())
        private set
    var logins by mutableStateOf<List<Login>>(emptyList())
        private set
    var screen by mutableStateOf<Screen>(Screen.Home)
    var homeTab by mutableStateOf(HomeTab.Codes)
    var exportSelection by mutableStateOf(ExportSelection(emptySet(), emptySet()))
    var busy by mutableStateOf<String?>(null)
        private set
    var scanStatus by mutableStateOf<String?>(null)

    /** Backup file chosen for restore, waiting for its password. */
    var pendingBackup by mutableStateOf<ByteArray?>(null)

    /** Password typed for a backup being saved, waiting for the file location. */
    var pendingExportPassword: String? = null

    /** Password of the automatic backup (kept in the vault); empty when it is off or the app is locked. */
    var backupPassword by mutableStateOf("")
        private set
    var backupStatus by mutableStateOf(settingsStore.backupStatus)
        private set

    /** Password typed for the automatic backup, waiting for the folder. */
    var pendingAutoBackupPassword: String? = null

    /** True while a system screen we opened (picker, prompt) covers the app. */
    var suppressLock = false

    val messages = Channel<String>(Channel.BUFFERED)

    private var nextId = 0L
    private val seenBatches = mutableMapOf<Int, MutableSet<Int>>()
    private var backgroundedAt: Long? = null
    private var pendingLink: String? = null
    private var backupJob: Job? = null
    private var backupGeneration = 0
    private val backupLock = Mutex()

    init {
        Lang.code = settings.language
        if (settings.appLock && canAuthenticate()) locked = true else load()
    }

    fun canAuthenticate(): Boolean =
        BiometricManager.from(getApplication()).canAuthenticate(BIOMETRIC_WEAK or DEVICE_CREDENTIAL) ==
            BiometricManager.BIOMETRIC_SUCCESS

    val lockActive: Boolean get() = settings.appLock && canAuthenticate()

    fun message(text: String) {
        messages.trySend(text)
    }

    // ---------------------------------------------------------------- lock

    fun unlocked() {
        locked = false
        if (!loaded) load()
    }

    fun lock() {
        if (!lockActive) return
        locked = true
        loaded = false
        entries = emptyList()
        logins = emptyList()
        exportSelection = ExportSelection(emptySet(), emptySet())
        screen = Screen.Home
        pendingBackup = null
        pendingExportPassword = null
        pendingAutoBackupPassword = null
        backupPassword = ""
        scanStatus = null
        seenBatches.clear()
    }

    fun onStop() {
        if (!suppressLock) backgroundedAt = SystemClock.elapsedRealtime()
    }

    fun onStart() {
        val since = backgroundedAt
        backgroundedAt = null
        suppressLock = false
        if (since != null && lockActive && !locked) {
            val away = SystemClock.elapsedRealtime() - since
            if (away >= settings.lockDelaySeconds * 1000L) lock()
        }
        Clipboard.clearIfExpired(getApplication())
    }

    private fun load() {
        viewModelScope.launch {
            try {
                val data = withContext(ioSerial) { store.load() }
                // Accounts saved before 2.0 have no id; logins link to accounts by id.
                val fixed = Merge.ensureIds(data.accounts, data.logins)
                entries = fixed.accounts.map { Entry(nextId++, it) }
                logins = fixed.logins
                backupPassword = data.backupPassword
                settingsStore.hasLogins = fixed.logins.isNotEmpty()
                vaultError = null
                loaded = true
                if (fixed.changed) save() else if (settingsStore.backupPending) scheduleBackup()
                pendingLink?.let {
                    pendingLink = null
                    openLink(it)
                }
            } catch (e: Exception) {
                vaultError = e.message ?: e.toString()
            }
        }
    }

    /** Deletes unreadable data so the app can be used again (after confirmation). */
    fun resetVault() {
        viewModelScope.launch {
            withContext(ioSerial) { store.destroy() }
            entries = emptyList()
            logins = emptyList()
            settingsStore.hasLogins = false
            if (settings.backupFolder.isNotEmpty()) disableAutoBackup()
            vaultError = null
            loaded = true
        }
    }

    fun updateSettings(new: AppSettings) {
        settings = new
        settingsStore.save(new)
        Lang.code = new.language
    }

    // ---------------------------------------------------------------- accounts

    private fun save() {
        val snapshot = entries.map { it.account }
        val loginSnapshot = logins
        val password = backupPassword
        settingsStore.hasLogins = loginSnapshot.isNotEmpty()
        viewModelScope.launch {
            try {
                withContext(ioSerial) { store.save(snapshot, loginSnapshot, password) }
            } catch (e: Exception) {
                message(t("Could not save: %s", e.message))
            }
        }
        scheduleBackup()
    }

    // ---------------------------------------------------------------- automatic backup

    val autoBackupOn: Boolean get() = settings.backupFolder.isNotEmpty() && backupPassword.isNotEmpty()

    /**
     * Writes an encrypted backup into the chosen folder a moment after the last
     * change. Works on a copy of the lists, so it also finishes after a lock.
     */
    private fun scheduleBackup(delayMs: Long = BACKUP_DELAY_MS) {
        val folder = settings.backupFolder
        val password = backupPassword
        if (folder.isEmpty() || password.isEmpty()) return
        val accounts = entries.map { it.account }
        val loginSnapshot = logins
        // An empty list is never written over a good backup.
        if (accounts.isEmpty() && loginSnapshot.isEmpty()) return
        settingsStore.backupPending = true
        val generation = ++backupGeneration
        val app = getApplication<Application>()
        backupJob?.cancel()
        backupJob = viewModelScope.launch {
            delay(delayMs)
            // Once started, a backup is finished even if another change arrives meanwhile.
            withContext(NonCancellable) {
                val error = backupLock.withLock {
                    runCatching {
                        val contents = withContext(Dispatchers.Default) { Backup.create(accounts, password, logins = loginSnapshot) }
                        withContext(Dispatchers.IO) { AutoBackup.write(app, Uri.parse(folder), contents) }
                    }.exceptionOrNull()
                }
                if (settings.backupFolder != folder) return@withContext
                if (error == null && generation == backupGeneration) settingsStore.backupPending = false
                val failedBefore = backupStatus.error.isNotEmpty()
                val status = BackupStatus(System.currentTimeMillis(), error?.let { it.message ?: it.toString() }.orEmpty())
                settingsStore.backupStatus = status
                backupStatus = status
                if (error != null && !failedBefore) message(t("Automatic backup failed: %s", status.error))
            }
        }
    }

    /** Turns the automatic backup on, into [folder] (from the system folder chooser). */
    fun enableAutoBackup(folder: Uri, password: String) {
        if (!loaded) return
        val resolver = getApplication<Application>().contentResolver
        try {
            resolver.takePersistableUriPermission(folder, AutoBackup.ACCESS)
        } catch (e: SecurityException) {
            message(t("This folder cannot be used. Choose another one."))
            return
        }
        releaseBackupFolder(except = folder.toString())
        backupPassword = password
        backupStatus = BackupStatus()
        settingsStore.backupStatus = backupStatus
        updateSettings(settings.copy(backupFolder = folder.toString()))
        save()
        backupNow()
    }

    fun backupNow() {
        if (entries.isEmpty() && logins.isEmpty()) {
            message(t("Nothing to back up yet."))
            return
        }
        scheduleBackup(0)
    }

    fun disableAutoBackup() {
        backupJob?.cancel()
        releaseBackupFolder(except = null)
        backupPassword = ""
        settingsStore.backupPending = false
        backupStatus = BackupStatus()
        settingsStore.backupStatus = backupStatus
        updateSettings(settings.copy(backupFolder = ""))
        if (loaded) save()
    }

    private fun releaseBackupFolder(except: String?) {
        val old = settings.backupFolder
        if (old.isEmpty() || old == except) return
        runCatching { getApplication<Application>().contentResolver.releasePersistableUriPermission(Uri.parse(old), AutoBackup.ACCESS) }
    }

    /** Adds accounts (skipping duplicates) and returns a summary for the user. */
    fun addAccounts(accounts: List<Account>, skipped: List<String> = emptyList()): String {
        if (!loaded) return t("Unlock the app first.")
        var added = 0
        var duplicates = 0
        val current = entries.toMutableList()
        for (account in accounts) {
            if (current.any { it.account.sameAs(account) }) {
                duplicates++
            } else {
                val id = if (account.id.isEmpty() || current.any { it.account.id == account.id }) Merge.newId() else account.id
                current.add(Entry(nextId++, account.copy(id = id)))
                added++
            }
        }
        if (added > 0) {
            entries = current
            save()
        }
        val summary = when {
            added == 0 && duplicates == 0 -> t("Nothing to add.")
            added == 0 -> if (duplicates == 1) t("This account is already in the list.") else t("All %s accounts are already in the list.", duplicates)
            duplicates == 0 -> count(added, "Added 1 account.", "Added %s accounts.")
            else -> count(added, "Added 1 account.", "Added %s accounts.") + " " +
                count(duplicates, "1 was already in the list.", "%s were already in the list.")
        }
        return if (skipped.isEmpty()) summary else summary + skipped.joinToString("") { "\n" + t("Skipped %s", tCore(it)) }
    }

    fun rename(id: Long, issuer: String, name: String) {
        entries = entries.map {
            if (it.id == id) it.copy(account = it.account.copy(issuer = issuer.trim().take(256), name = name.trim().take(256))) else it
        }
        save()
    }

    fun delete(id: Long) {
        val accountId = entries.firstOrNull { it.id == id }?.account?.id ?: return
        entries = entries.filterNot { it.id == id }
        // Logins that used this 2FA code keep their password but lose the link.
        logins = logins.map { if (it.otp == accountId) it.copy(otp = "") else it }
        save()
        message(t("Account deleted."))
    }

    fun account(id: String): Account? = if (id.isEmpty()) null else entries.firstOrNull { it.account.id == id }?.account

    // ---------------------------------------------------------------- logins

    fun login(id: String): Login? = logins.firstOrNull { it.id == id }

    /** Adds or updates a login; returns an error to show, or null when it was saved. */
    fun saveLogin(edited: Login): String? {
        if (!loaded) return t("Unlock the app first.")
        val now = Otp.nowSeconds()
        var login = edited.copy(
            title = edited.title.trim(),
            username = edited.username.trim(),
            url = edited.url.trim(),
            otp = if (account(edited.otp) != null) edited.otp else "",
        )
        login.validationError()?.let { return tCore(it) }
        val existing = logins.indexOfFirst { it.id == login.id }
        if (existing >= 0) {
            login = login.copy(created = logins[existing].created, modified = now)
            logins = logins.toMutableList().also { it[existing] = login }
        } else {
            login = login.copy(id = Merge.newId(), created = now, modified = now)
            logins = logins + login
        }
        save()
        return null
    }

    fun deleteLogin(id: String) {
        logins = logins.filterNot { it.id == id }
        save()
        message(t("Password deleted."))
    }

    fun nextHotp(id: Long) {
        entries = entries.map { if (it.id == id) it.copy(account = it.account.copy(counter = it.account.counter + 1)) else it }
        save()
    }

    fun move(id: Long, offset: Int) {
        val list = entries.toMutableList()
        val from = list.indexOfFirst { it.id == id }
        val to = from + offset
        if (from < 0 || to !in list.indices) return
        list.add(to, list.removeAt(from))
        entries = list
        save()
    }

    // ---------------------------------------------------------------- import

    /** Handles the text of a scanned QR code (camera or image). */
    fun importText(text: String): ScanOutcome {
        val result = try {
            ImportParser.parse(text)
        } catch (e: OtpException) {
            return ScanOutcome.Error(e.message?.let(::tCore) ?: t("Not an authenticator QR code"))
        }
        val summary = addAccounts(result.accounts, result.skipped)
        val batch = result.batch
        if (batch != null && batch.size > 1) {
            val seen = seenBatches.getOrPut(batch.id) { mutableSetOf() }
            seen.add(batch.index)
            if (seen.size < batch.size) {
                return ScanOutcome.Continue(summary + "\n" + t("Google Authenticator code %s of %s done. Scan the next one.", seen.size, batch.size))
            }
            seenBatches.remove(batch.id)
            return ScanOutcome.Done(summary + " " + t("All %s QR codes imported.", batch.size))
        }
        return ScanOutcome.Done(summary)
    }

    /** `otpauth://` link opened from a website. */
    fun openLink(link: String) {
        if (!loaded) {
            pendingLink = link
            return
        }
        message(importText(link).message)
    }

    fun importImage(uri: Uri) {
        val resolver = getApplication<Application>().contentResolver
        busy = t("Looking for a QR code…")
        viewModelScope.launch {
            val texts = withContext(Dispatchers.Default) {
                runCatching { QrCodes.decodeImage(resolver, uri) }
            }
            busy = null
            texts.onFailure { message(t("Could not read the image: %s", it.message)) }
            val found = texts.getOrNull() ?: return@launch
            if (found.isEmpty()) {
                message(t("No QR code found in this image. Make sure the whole code is visible."))
                return@launch
            }
            val outcomes = found.map(::importText)
            val text = outcomes.joinToString("\n") { it.message }
            message(text)
            if (outcomes.none { it !is ScanOutcome.Error }) return@launch
            if (screen != Screen.Home && outcomes.none { it is ScanOutcome.Continue }) screen = Screen.Home
        }
    }

    fun readBackup(uri: Uri) {
        val resolver = getApplication<Application>().contentResolver
        viewModelScope.launch {
            val bytes = withContext(Dispatchers.IO) {
                runCatching {
                    resolver.openInputStream(uri)?.use { input ->
                        val data = input.readNBytesCompat(MAX_BACKUP_BYTES + 1)
                        require(data.size <= MAX_BACKUP_BYTES) { t("This file is too large to be a backup.") }
                        data
                    } ?: error(t("Could not open the file."))
                }
            }
            bytes.onSuccess { pendingBackup = it }.onFailure { message(it.message?.let(::tCore) ?: t("Could not read the file.")) }
        }
    }

    fun restoreBackup(password: String) {
        val bytes = pendingBackup ?: return
        busy = t("Decrypting backup…")
        viewModelScope.launch {
            val result = withContext(Dispatchers.Default) { runCatching { Backup.open(bytes, password) } }
            busy = null
            result.onSuccess { restored ->
                pendingBackup = null
                if (!loaded) return@onSuccess
                var text = if (restored.accounts.isEmpty() && restored.logins.isEmpty()) {
                    t("The backup is empty.")
                } else {
                    mergeIn(restored.accounts, restored.logins)
                }
                if (restored.invalidEntries > 0) text += "\n" + count(restored.invalidEntries, "1 entry could not be read.", "%s entries could not be read.")
                message(text)
                screen = Screen.Home
            }.onFailure { e ->
                if (e is Backup.BackupException && e.failure == Backup.Failure.WRONG_PASSWORD) {
                    message(t("Wrong password for this backup."))
                } else {
                    pendingBackup = null
                    message(e.message?.let(::tCore) ?: t("Could not restore the backup."))
                }
            }
        }
    }

    /** Adds accounts and logins from a backup (same rules as the Windows app). */
    private fun mergeIn(newAccounts: List<Account>, newLogins: List<Login>): String {
        val merged = Merge.merge(entries.map { it.account }, logins, newAccounts, newLogins)
        val known = entries.associateBy { it.account.id }
        entries = merged.accounts.map { account -> known[account.id]?.copy(account = account) ?: Entry(nextId++, account) }
        logins = merged.logins
        save()
        return mergeSummary(merged.report)
    }

    // ---------------------------------------------------------------- export

    /** Opens the export screen with everything chosen. */
    fun openExport() {
        exportSelection = ExportSelection(entries.map { it.account.id }.toSet(), logins.map { it.id }.toSet())
        screen = Screen.Export
    }

    private fun selectedAccounts() = entries.map { it.account }.filter { it.id in exportSelection.accounts }

    private fun selectedLogins() = logins.filter { it.id in exportSelection.logins }

    /** One account as a standard otpauth:// QR code, which any authenticator app can scan. */
    fun showAccountQr(entry: Entry) {
        val account = entries.firstOrNull { it.id == entry.id }?.account ?: return
        var note = account.displayTitle
        if (!Migration.exportable(account) || account.type == OtpType.HOTP) {
            note += " · " + t("uses settings some apps (like Google Authenticator) may not support")
        }
        screen = Screen.ExportQr(listOf(account.toOtpAuth()), note, single = true)
    }

    fun showExportQr() {
        val all = selectedAccounts()
        if (all.isEmpty()) {
            message(t("Choose at least one 2FA code to export."))
            return
        }
        val exportable = all.filter(Migration::exportable)
        if (exportable.isEmpty()) {
            message(t("Google Authenticator only supports 30-second codes with 6 or 8 digits. Use an encrypted backup file instead."))
            return
        }
        val batchId = SecureRandom().nextInt() and 0x7fffffff
        val uris = Migration.encodeUris(exportable, batchId)
        val leftOut = all.size - exportable.size
        var note = t("%s in %s.", plural(exportable.size, "account", "accounts"), count(uris.size, "1 QR code", "%s QR codes"))
        if (leftOut > 0) {
            note += " " + count(
                leftOut,
                "1 account left out (not supported by Google Authenticator): use a backup file for it.",
                "%s accounts left out (not supported by Google Authenticator): use a backup file for those.",
            )
        }
        screen = Screen.ExportQr(uris, note)
    }

    fun writeBackup(uri: Uri) {
        val password = pendingExportPassword ?: return
        pendingExportPassword = null
        val accounts = selectedAccounts()
        val chosenLogins = selectedLogins()
        val resolver = getApplication<Application>().contentResolver
        busy = t("Encrypting backup…")
        viewModelScope.launch {
            val result = withContext(Dispatchers.Default) {
                runCatching {
                    val contents = Backup.create(accounts, password, logins = chosenLogins)
                    withContext(Dispatchers.IO) {
                        resolver.openOutputStream(uri, "wt")?.use { it.write(contents.toByteArray(Charsets.UTF_8)) }
                            ?: error(t("Could not open the file for writing."))
                    }
                }
            }
            busy = null
            result.onSuccess {
                val codes = count(accounts.size, "1 2FA code", "%s 2FA codes")
                val passwords = plural(chosenLogins.size, "password", "passwords")
                message(
                    when {
                        chosenLogins.isEmpty() -> t("Backup of %s saved.", codes)
                        accounts.isEmpty() -> t("Backup of %s saved.", passwords)
                        else -> t("Backup of %s and %s saved.", codes, passwords)
                    },
                )
            }
                .onFailure { message(t("Could not save the backup: %s", it.message)) }
        }
    }
}

private fun java.io.InputStream.readNBytesCompat(limit: Int): ByteArray {
    val out = java.io.ByteArrayOutputStream()
    val buffer = ByteArray(16 * 1024)
    while (out.size() < limit) {
        val n = read(buffer, 0, minOf(buffer.size, limit - out.size()))
        if (n < 0) break
        out.write(buffer, 0, n)
    }
    return out.toByteArray()
}
