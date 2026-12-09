package app.authenticator.core

/**
 * Deciding what to fill on another app's screen (Android Autofill). Plain
 * logic with no Android classes, so it is tested on the PC.
 */

/** What is known about one input field. */
data class FieldInfo(
    /** Autofill hints given by the app ("username", "password", ...). */
    val hints: List<String> = emptyList(),
    /** For fields of a web page: the input's `type` and `autocomplete`. */
    val htmlType: String = "",
    val htmlAutocomplete: String = "",
    /** The input's `name` and `id` (web) or the view's id name (apps). */
    val name: String = "",
    /** Placeholder or label shown to the user. */
    val label: String = "",
    val passwordInput: Boolean = false,
    val emailInput: Boolean = false,
    /** An editable text field (not a checkbox, list, button...). */
    val text: Boolean = true,
)

enum class FieldKind { USERNAME, PASSWORD, NEW_PASSWORD, OTP, OTHER }

/** Indexes (into the list of fields) of what to fill; null = not on this screen. */
data class FieldChoice(val username: Int? = null, val password: Int? = null, val otp: Int? = null) {
    val isEmpty: Boolean get() = username == null && password == null && otp == null
}

object AutofillLogic {
    private val passwordTokens = setOf("password", "current-password", "currentpassword")
    private val newPasswordTokens = setOf("new-password", "newpassword")
    private val otpTokens = setOf("one-time-code", "smsotpcode", "2faappotpcode", "emailotpcode", "otp", "totp")
    private val usernameTokens = setOf("username", "email", "emailaddress")

    private val otpWords = listOf(
        "otp", "2fa", "mfa", "onetime", "one-time", "one_time", "twofactor", "two-factor", "two_factor",
        "verificationcode", "verification-code", "verification_code", "authcode", "auth-code", "auth_code",
        "securitycode", "security-code", "security_code",
    )
    private val notLoginWords = listOf("search", "query", "busca", "pesquis", "filter", "coupon", "captcha", "comment", "message")
    private val usernameWords = listOf(
        "user", "login", "email", "e-mail", "mail", "usuario", "usuário", "identif", "account", "acct", "cpf", "nickname",
    )
    private val strongUsernameWords = listOf("user", "login", "identif", "usuario", "usuário")

    private fun tokens(field: FieldInfo): List<String> =
        (field.hints + field.htmlAutocomplete.split(' ', '\t')).map { it.trim().lowercase() }.filter { it.isNotEmpty() }

    private fun words(field: FieldInfo) = (field.name + " " + field.label).lowercase()

    fun classify(field: FieldInfo): FieldKind {
        if (!field.text) return FieldKind.OTHER
        val tokens = tokens(field)
        if (tokens.any { it in newPasswordTokens }) return FieldKind.NEW_PASSWORD
        if (tokens.any { it in passwordTokens }) return FieldKind.PASSWORD
        if (tokens.any { it in otpTokens }) return FieldKind.OTP
        if (tokens.any { it in usernameTokens }) return FieldKind.USERNAME
        val words = words(field)
        val type = field.htmlType.lowercase()
        if (type == "password" || field.passwordInput) return FieldKind.PASSWORD
        if (type in setOf("hidden", "submit", "button", "checkbox", "radio", "file", "search")) return FieldKind.OTHER
        if (otpWords.any { it in words }) return FieldKind.OTP
        if (notLoginWords.any { it in words }) return FieldKind.OTHER
        if (type == "email" || field.emailInput) return FieldKind.USERNAME
        if (usernameWords.any { it in words }) return FieldKind.USERNAME
        return FieldKind.OTHER
    }

    /** A user name field clear enough to offer a login when the page has no password field yet. */
    private fun clearlyUsername(field: FieldInfo): Boolean {
        if (tokens(field).any { it == "username" }) return true
        val words = words(field)
        return strongUsernameWords.any { it in words }
    }

    /**
     * Picks the fields of a sign-in form. Forms that create an account or
     * change a password (a "new password" field, or two password fields) are
     * left alone.
     */
    fun choose(fields: List<FieldInfo>): FieldChoice {
        val kinds = fields.map(::classify)
        val passwords = kinds.indices.filter { kinds[it] == FieldKind.PASSWORD }
        val hasNew = FieldKind.NEW_PASSWORD in kinds
        val password = when {
            passwords.size == 1 -> passwords[0]
            // "Current password" next to new ones is still worth filling.
            passwords.isNotEmpty() && hasNew -> passwords[0]
            else -> null
        }
        if (password != null) {
            val before = (0 until password).reversed()
            val username = if (hasNew) {
                null
            } else {
                before.firstOrNull { kinds[it] == FieldKind.USERNAME }
                    // Many apps do not label the field above the password at all.
                    ?: before.firstOrNull()?.takeIf { fields[it].text && kinds[it] == FieldKind.OTHER && !isNotLogin(fields[it]) }
            }
            return FieldChoice(username = username, password = password)
        }
        if (passwords.size > 1 || hasNew) return FieldChoice()
        val otp = kinds.indexOf(FieldKind.OTP)
        if (otp >= 0) return FieldChoice(otp = otp)
        val username = kinds.indices.firstOrNull { kinds[it] == FieldKind.USERNAME && clearlyUsername(fields[it]) }
        return FieldChoice(username = username)
    }

    private fun isNotLogin(field: FieldInfo): Boolean {
        val words = words(field)
        return notLoginWords.any { it in words } || field.htmlType.lowercase() == "search"
    }

    private val genericSegments = setOf("com", "org", "net", "android", "app", "apps", "mobile", "www", "br", "co")
    private val secondLevel = setOf("com", "co", "org", "net", "gov", "edu")

    /** "github" for github.com, "nubank" for app.nubank.com.br; empty for IP addresses. */
    fun siteName(url: String): String {
        val site = Site.parse(url) ?: return ""
        if (site.isIpOrLocal) return ""
        val labels = site.host.removePrefix("www.").split('.').toMutableList()
        if (labels.size < 2) return ""
        labels.removeAt(labels.size - 1)
        if (labels.size >= 2 && labels.last() in secondLevel) labels.removeAt(labels.size - 1)
        return labels.last()
    }

    /** Whether a login looks like it belongs to an Android app (`com.github.android` and github.com). */
    fun matchesApp(login: Login, packageName: String): Boolean {
        val name = siteName(login.url)
        if (name.length < 3 || name in genericSegments) return false
        return packageName.lowercase().split('.').any { it == name }
    }

    /**
     * Logins to suggest, best first: by website when the screen is a web page
     * ([webDomain] not empty), otherwise by the app's package name.
     */
    fun suggestions(logins: List<Login>, packageName: String, webDomain: String, webScheme: String): List<Login> {
        if (webDomain.isNotBlank()) {
            val scheme = if (webScheme.equals("http", ignoreCase = true)) "http" else "https"
            val page = "$scheme://${webDomain.trim()}"
            return logins.mapNotNull { login -> Site.matchScore(login.url, page)?.let { it to login } }
                .sortedByDescending { it.first }
                .map { it.second }
        }
        return logins.filter { matchesApp(it, packageName) }
    }

    /** Browsers whose reported web address is trusted enough to fill without asking which login. */
    val trustedBrowsers = setOf(
        "com.android.chrome", "com.chrome.beta", "com.chrome.dev", "com.chrome.canary", "org.chromium.chrome",
        "org.mozilla.firefox", "org.mozilla.firefox_beta", "org.mozilla.fenix", "org.mozilla.focus",
        "com.brave.browser", "com.brave.browser_beta", "com.microsoft.emmx", "com.opera.browser", "com.opera.gx",
        "com.sec.android.app.sbrowser", "com.sec.android.app.sbrowser.beta", "com.duckduckgo.mobile.android",
        "com.vivaldi.browser", "com.kiwibrowser.browser", "org.torproject.torbrowser", "org.cromite.cromite",
        "org.bromite.bromite", "org.chromium.thorium", "com.ecosia.android", "org.mozilla.klar", "io.github.forkmaintainers.iceraven",
    )
}
