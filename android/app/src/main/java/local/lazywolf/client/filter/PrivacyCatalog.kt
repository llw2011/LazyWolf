package local.lazywolf.client.filter

import android.content.Context
import org.json.JSONObject
import org.json.JSONTokener
import java.util.Locale

internal data class PrivacyText(val zh: String, val en: String) {
    fun localized(locale: Locale) = if (locale.language == "zh") zh else en
}

internal data class PrivacyRule(
    val id: String, val packageName: String, val category: String,
    val title: PrivacyText, val reason: PrivacyText, val impact: PrivacyText
)

internal data class PrivacyCatalog(
    val id: String, val sourceName: String, val sourceUrl: String, val sourceCommit: String,
    val rules: List<PrivacyRule>, val available: Boolean = true
) {
    fun matching(packages: Set<String>) = rules.filter { it.packageName in packages }

    companion object {
        private const val MAX_BYTES = 128 * 1024
        private val identifier = Regex("[a-z0-9][a-z0-9._-]{0,95}")
        private val packageName = Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")
        fun load(context: Context): PrivacyCatalog = try {
            val bytes = context.assets.open("privacy-rules.v1.json").use { input ->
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
        } catch (_: Exception) { PrivacyCatalog("", "", "", "", emptyList(), false) }

        internal fun parse(text: String): PrivacyCatalog {
            require(text.toByteArray(Charsets.UTF_8).size <= MAX_BYTES)
            val parser = JSONTokener(text)
            val root = parser.nextValue() as JSONObject
            require(parser.nextClean() == '\u0000')
            require(root.keys().asSequence().toSet() == setOf("schema", "id", "source", "rules"))
            require(root.get("schema") == 1)
            val id = root.getString("id").also { require(identifier.matches(it)) }
            val source = root.getJSONObject("source")
            require(source.keys().asSequence().toSet() == setOf("name", "url", "commit"))
            val name = source.getString("name").also { require(it.isNotBlank() && it.length <= 80) }
            val url = source.getString("url").also {
                require(it.startsWith("https://") && it.length <= 512 && it.none(Char::isISOControl))
            }
            val commit = source.getString("commit").also { require(it.matches(Regex("[0-9a-f]{40}"))) }
            val rules = root.getJSONArray("rules")
            require(rules.length() <= 256)
            val ids = mutableSetOf<String>()
            val packages = mutableSetOf<String>()
            fun phrase(value: JSONObject): PrivacyText {
                require(value.keys().asSequence().toSet() == setOf("zh", "en"))
                fun field(key: String) = value.getString(key).also {
                    require(it.isNotBlank() && it.length <= 1024 && it.none(Char::isISOControl))
                }
                return PrivacyText(field("zh"), field("en"))
            }
            val entries = (0 until rules.length()).map { index ->
                val rule = rules.getJSONObject(index)
                require(rule.keys().asSequence().toSet() == setOf("id", "package", "category", "confidence", "title", "reason", "impact"))
                val ruleId = rule.getString("id").also { require(identifier.matches(it) && ids.add(it)) }
                val pkg = rule.getString("package").also { require(it.length <= 255 && packageName.matches(it) && packages.add(it)) }
                val category = rule.getString("category").also { require(it in setOf("telemetry", "ads")) }
                require(rule.getString("confidence") == "package-name-only")
                PrivacyRule(ruleId, pkg, category, phrase(rule.getJSONObject("title")), phrase(rule.getJSONObject("reason")), phrase(rule.getJSONObject("impact")))
            }
            return PrivacyCatalog(id, name, url, commit, entries)
        }
    }
}
