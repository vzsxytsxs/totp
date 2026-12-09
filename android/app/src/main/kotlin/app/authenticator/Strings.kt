package app.authenticator

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import app.authenticator.core.Merge
import java.util.Locale

/**
 * Language of the app. The texts in the code are English; [t] looks them up
 * in [Portuguese] when that language is chosen in the settings.
 */
object Lang {
    const val ENGLISH = "en"
    const val PORTUGUESE = "pt"

    /** Read by composables, so the screen redraws when the language changes. */
    var code by mutableStateOf(ENGLISH)

    /** For dates and times. */
    val locale: Locale get() = if (code == PORTUGUESE) Locale("pt", "BR") else Locale.ENGLISH

    fun load(context: Context) {
        code = SettingsStore(context).load().language
    }
}

/** "1 password" / "3 passwords" in the chosen language. */
fun plural(n: Int, one: String, many: String): String = "$n ${t(if (n == 1) one else many)}"

/** The text for one or for several: `count(n, "1 row skipped.", "%s rows skipped.")`. */
fun count(n: Int, one: String, many: String): String = if (n == 1) t(one) else t(many, n)

/**
 * Translates a message made by the core library (errors of links, QR codes
 * and backup files), which is always English.
 */
fun tCore(message: String): String {
    if (Lang.code != Lang.PORTUGUESE) return message
    Portuguese.table[message]?.let { return it }
    for ((pattern, translation) in Portuguese.patterns) {
        val match = pattern.matchEntire(message) ?: continue
        return match.groupValues.drop(1).fold(translation) { text, value -> text.replaceFirst("%s", value) }
    }
    return message
}

/** What a restore or import did: "Added 2 accounts and 5 passwords. 1 password updated." */
fun mergeSummary(report: Merge.Report): String {
    val accounts = plural(report.accountsAdded, "account", "accounts")
    val passwords = plural(report.loginsAdded, "password", "passwords")
    val parts = buildList {
        when {
            report.accountsAdded > 0 && report.loginsAdded > 0 -> add(t("Added %s and %s.", accounts, passwords))
            report.accountsAdded > 0 -> add(count(report.accountsAdded, "Added 1 account.", "Added %s accounts."))
            report.loginsAdded > 0 -> add(count(report.loginsAdded, "Added 1 password.", "Added %s passwords."))
        }
        if (report.loginsUpdated > 0) add(count(report.loginsUpdated, "1 password updated.", "%s passwords updated."))
        val skipped = report.accountsSkipped + report.loginsSkipped
        if (skipped > 0) add(count(skipped, "1 was already here.", "%s were already here."))
    }
    return if (parts.isEmpty()) t("Nothing to import.") else parts.joinToString(" ")
}

/** Translates [text] (and fills in `%s` / `%d` placeholders with [args]). */
fun t(text: String, vararg args: Any?): String {
    val pattern = if (Lang.code == Lang.PORTUGUESE) Portuguese.table[text] ?: text else text
    return if (args.isEmpty()) pattern else String.format(Locale.ROOT, pattern, *args)
}
