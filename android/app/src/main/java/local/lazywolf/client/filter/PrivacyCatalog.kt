package local.lazywolf.client.filter

import android.content.Context
import org.json.JSONObject
import org.json.JSONTokener
import java.net.URI
import java.util.Locale

internal data class PrivacyText(val zh: String, val en: String) {
    fun localized(locale: Locale) = if (locale.language == "zh") zh else en
}

internal data class PrivacyRule(
    val id: String, val packageName: String, val category: String,
    val evidence: EvidenceStatus, val title: PrivacyText, val reason: PrivacyText, val impact: PrivacyText,
    val scope: PrivacyText, val sourceName: String, val sourceUrl: String
)

internal enum class EvidenceStatus { REPORTED_TRANSFER, REVIEW_LEAD }

internal data class PrivacySuggestion(val name: String, val impacts: List<String>)

internal data class PrivacyCatalog(
    val id: String, val rules: List<PrivacyRule>, val available: Boolean = true
) {
    // Some studies cover embedded SDKs without identifying a host package.
    // Those records stay in the published catalog and must never match an installed app.
    private val byPackage = rules.filter { it.packageName.isNotEmpty() }.groupBy { it.packageName }
    val packages: Set<String> get() = byPackage.keys
    fun matching(packages: Set<String>) = packages.flatMap { byPackage[it].orEmpty() }
        .sortedWith(compareBy({ it.evidence }, { it.id }))

    fun suggestion(packages: Set<String>, locale: Locale): PrivacySuggestion? {
        val records = matching(packages)
        val first = records.firstOrNull() ?: return null
        return PrivacySuggestion(first.title.localized(locale), records.map { it.impact.localized(locale) }.distinct())
    }

    companion object {
        const val ASSET_NAME = "privacy-rules.v2.json"
        private const val MAX_BYTES = 128 * 1024
        private val identifier = Regex("[a-z0-9][a-z0-9._-]{0,95}")
        private val packageName = Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")
        private val categories = setOf("carrier-registration", "system-update", "diagnostics", "preinstalled-sdk", "telemetry", "ads")
        fun load(context: Context): PrivacyCatalog = try {
            val bytes = context.assets.open(ASSET_NAME).use { input ->
                val output = java.io.ByteArrayOutputStream()
                val buffer = ByteArray(4096)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    require(output.size() + count <= MAX_BYTES)
                    output.write(buffer, 0, count)
                }
                output.toByteArray()
            }
            parse(String(bytes, Charsets.UTF_8))
        } catch (_: Exception) { PrivacyCatalog("", emptyList(), false) }

        internal fun parse(text: String): PrivacyCatalog {
            require(text.toByteArray(Charsets.UTF_8).size <= MAX_BYTES)
            val parser = JSONTokener(text)
            val root = parser.nextValue() as JSONObject
            require(parser.nextClean() == '\u0000')
            require(root.keys().asSequence().toSet() == setOf("schema", "id", "rules"))
            require(root.get("schema") == 2)
            val id = root.get("id") as? String ?: throw IllegalArgumentException("catalog id")
            require(identifier.matches(id))
            val rules = root.getJSONArray("rules")
            require(rules.length() in 1..256)
            val ids = mutableSetOf<String>()
            val samples = mutableSetOf<Triple<String, String, String>>()
            fun phrase(value: JSONObject): PrivacyText {
                require(value.keys().asSequence().toSet() == setOf("zh", "en"))
                return PrivacyText(value.text("zh", 1024), value.text("en", 1024))
            }
            val entries = (0 until rules.length()).map { index ->
                val rule = rules.getJSONObject(index)
                require(rule.keys().asSequence().toSet() == setOf("id", "package", "category", "confidence", "title", "reason", "impact", "scope", "source"))
                val ruleId = rule.text("id", 96).also { require(identifier.matches(it) && ids.add(it)) }
                val pkg = rule.get("package") as? String ?: throw IllegalArgumentException("package")
                require(pkg.isEmpty() || (pkg.length <= 255 && packageName.matches(pkg)))
                val category = rule.text("category", 64).also { require(it in categories) }
                val evidence = when (rule.get("confidence")) {
                    "reported-transfer" -> EvidenceStatus.REPORTED_TRANSFER
                    "review-lead" -> EvidenceStatus.REVIEW_LEAD
                    else -> throw IllegalArgumentException("confidence")
                }
                val source = rule.getJSONObject("source")
                require(source.keys().asSequence().toSet() == setOf("name", "url"))
                val name = source.text("name", 80)
                val url = source.text("url", 512)
                val uri = URI.create(url)
                require(uri.scheme == "https" && !uri.host.isNullOrBlank() && uri.rawUserInfo == null)
                val scope = phrase(rule.getJSONObject("scope"))
                require(samples.add(Triple(pkg, scope.zh, url)))
                PrivacyRule(ruleId, pkg, category, evidence, phrase(rule.getJSONObject("title")),
                    phrase(rule.getJSONObject("reason")), phrase(rule.getJSONObject("impact")),
                    scope, name, url)
            }
            return PrivacyCatalog(id, entries)
        }

        private fun JSONObject.text(key: String, limit: Int): String {
            val text = get(key) as? String ?: throw IllegalArgumentException(key)
            require(text.isNotBlank() && text.length <= limit && text.none(Char::isISOControl))
            return text
        }
    }
}
