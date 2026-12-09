package app.authenticator.autofill

import android.app.assist.AssistStructure
import android.app.assist.AssistStructure.ViewNode
import android.os.Build
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import app.authenticator.core.AutofillLogic
import app.authenticator.core.FieldInfo

/** The sign-in fields found on another app's screen. */
class FillTarget(
    val packageName: String,
    /** Host of the web page the fields are on; empty for a normal app screen. */
    val webDomain: String,
    val webScheme: String,
    val username: AutofillId?,
    val password: AutofillId?,
    val otp: AutofillId?,
)

object ScreenParser {
    private class Found(val id: AutofillId, val info: FieldInfo, val domain: String, val scheme: String)

    fun parse(structure: AssistStructure): FillTarget? {
        val found = ArrayList<Found>()
        for (i in 0 until structure.windowNodeCount) {
            walk(structure.getWindowNodeAt(i).rootViewNode, "", "", found)
        }
        val choice = AutofillLogic.choose(found.map { it.info })
        val anchor = found.getOrNull(choice.password ?: choice.username ?: choice.otp ?: return null) ?: return null
        return FillTarget(
            packageName = structure.activityComponent.packageName,
            webDomain = anchor.domain,
            webScheme = anchor.scheme,
            username = choice.username?.let { found[it].id },
            password = choice.password?.let { found[it].id },
            otp = choice.otp?.let { found[it].id },
        )
    }

    private fun walk(node: ViewNode, parentDomain: String, parentScheme: String, out: MutableList<Found>) {
        if (node.visibility != View.VISIBLE) return
        val ownDomain = node.webDomain.orEmpty()
        val domain = ownDomain.ifEmpty { parentDomain }
        val scheme = when {
            ownDomain.isEmpty() -> parentScheme
            Build.VERSION.SDK_INT >= 28 -> node.webScheme.orEmpty()
            else -> ""
        }
        val id = node.autofillId
        if (id != null && node.autofillType == View.AUTOFILL_TYPE_TEXT && node.isEnabled) {
            out.add(Found(id, describe(node), domain, scheme))
        }
        for (i in 0 until node.childCount) walk(node.getChildAt(i), domain, scheme, out)
    }

    private fun describe(node: ViewNode): FieldInfo {
        val html = node.htmlInfo
        val attributes = html?.attributes.orEmpty().associate { it.first.lowercase() to it.second.orEmpty() }
        val inputClass = node.inputType and InputType.TYPE_MASK_CLASS
        val variation = node.inputType and InputType.TYPE_MASK_VARIATION
        val textClass = inputClass == InputType.TYPE_CLASS_TEXT
        return FieldInfo(
            hints = node.autofillHints?.toList().orEmpty(),
            htmlType = attributes["type"].orEmpty(),
            htmlAutocomplete = attributes["autocomplete"].orEmpty(),
            name = listOf(attributes["name"], attributes["id"], node.idEntry).filterNot { it.isNullOrEmpty() }.joinToString(" "),
            label = node.hint.orEmpty(),
            passwordInput = (
                textClass && (
                    variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                        variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD
                    )
                ) || (inputClass == InputType.TYPE_CLASS_NUMBER && variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD),
            emailInput = textClass && (
                variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
                    variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS
                ),
            text = html == null || html.tag.equals("input", ignoreCase = true),
        )
    }
}
