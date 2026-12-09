package app.authenticator

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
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

/** Translates [text] (and fills in `%s` / `%d` placeholders with [args]). */
fun t(text: String, vararg args: Any?): String {
    val pattern = if (Lang.code == Lang.PORTUGUESE) Portuguese.table[text] ?: text else text
    return if (args.isEmpty()) pattern else String.format(Locale.ROOT, pattern, *args)
}
