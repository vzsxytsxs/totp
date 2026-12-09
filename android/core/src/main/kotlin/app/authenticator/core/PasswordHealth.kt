package app.authenticator.core

/**
 * Finds weak and reused passwords. Everything is computed on the device.
 * Same rules as the Windows app (windows/src/health.rs), checked by the
 * shared vectors in docs/test-vectors/password-health.json.
 */
object PasswordHealth {
    /** Problems of one password, in this order. */
    enum class Issue(val code: String) {
        /** The same password is used by another login. */
        REUSED("reused"),

        /** Fewer than 8 characters. */
        SHORT("short"),

        /** A very common password, one repeated character or a run like 12345678. */
        COMMON("common"),

        /** Fewer than 12 characters of a single kind (only digits, only small letters...). */
        SIMPLE("simple"),

        /** Contains the user name or the name of the website. */
        NAME("name"),
    }

    class Finding(val login: Login, val issues: List<Issue>)

    const val MIN_LENGTH = 8
    const val SIMPLE_BELOW = 12

    val common = setOf(
        "123456", "123456789", "12345678", "12345", "1234567", "1234567890", "111111", "000000", "123123", "654321",
        "666666", "121212", "112233", "password", "passw0rd", "p@ssw0rd", "qwerty", "qwertyuiop", "1q2w3e4r", "1q2w3e",
        "1qaz2wsx", "asdfghjkl", "asdfgh", "zxcvbnm", "abc123", "abcd1234", "iloveyou", "admin", "administrator", "root",
        "letmein", "welcome", "monkey", "dragon", "master", "login", "princess", "sunshine", "football", "baseball",
        "superman", "batman", "trustno1", "shadow", "michael", "jordan", "hunter", "test", "teste", "guest", "changeme",
        "default", "secret", "senha", "mudar", "brasil", "flamengo", "corinthians", "palmeiras", "starwars", "pokemon",
        "computer", "internet", "whatever", "freedom", "google", "facebook", "minecraft", "roblox",
    )

    private fun codePoints(text: String): IntArray = text.codePoints().toArray()

    private fun isCommon(password: String): Boolean {
        val lower = password.lowercase()
        if (lower in common) return true
        val stem = lower.trimEnd { it in '0'..'9' }
        if (stem.isNotEmpty() && stem in common) return true
        val points = codePoints(password)
        if (points.size < 3) return false
        if (points.all { it == points[0] }) return true
        val step = points[1] - points[0]
        return (step == 1 || step == -1) && (1 until points.size).all { points[it] - points[it - 1] == step }
    }

    private fun classes(password: String): Int {
        var lower = false
        var upper = false
        var digit = false
        var other = false
        for (c in password) {
            when {
                c in '0'..'9' -> digit = true
                c.isLowerCase() -> lower = true
                c.isUpperCase() -> upper = true
                else -> other = true
            }
        }
        return listOf(lower, upper, digit, other).count { it }
    }

    private fun names(login: Login): List<String> {
        val user = login.username.substringBefore('@').lowercase()
        val host = Site.parse(login.url)?.takeIf { !it.isIpOrLocal }?.host.orEmpty()
        return (listOf(user) + host.split('.')).filter { it.length >= 4 && it != "www" }
    }

    /** Problems of one login's password; [uses] is how many logins have this password. */
    fun issues(login: Login, uses: Int): List<Issue> {
        val password = login.password
        if (password.isEmpty()) return emptyList()
        val length = password.codePointCount(0, password.length)
        val short = length < MIN_LENGTH
        val common = isCommon(password)
        val lower = password.lowercase()
        return buildList {
            if (uses > 1) add(Issue.REUSED)
            if (short) add(Issue.SHORT)
            if (common) add(Issue.COMMON)
            if (!short && !common && length < SIMPLE_BELOW && classes(password) == 1) add(Issue.SIMPLE)
            if (names(login).any { it in lower }) add(Issue.NAME)
        }
    }

    /** Every login that has a problem, in the order given. */
    fun analyze(logins: List<Login>): List<Finding> {
        val uses = logins.filter { it.password.isNotEmpty() }.groupingBy { it.password }.eachCount()
        return logins.mapNotNull { login ->
            val found = issues(login, uses[login.password] ?: 0)
            if (found.isEmpty()) null else Finding(login, found)
        }
    }
}
