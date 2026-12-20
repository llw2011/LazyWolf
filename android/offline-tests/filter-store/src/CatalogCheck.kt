package local.lazywolf.client.filter

import org.json.JSONObject
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale

internal fun checkPrivacyCatalog(asset: Path) {
    val contents = String(Files.readAllBytes(asset), Charsets.UTF_8)
    val catalog = PrivacyCatalog.parse(contents)
    val packages = catalog.packages
    check(catalog.rules.map { it.evidence }.toSet() == EvidenceStatus.values().toSet())
    check(catalog.rules.map { it.category }.containsAll(listOf("carrier-registration", "system-update", "diagnostics", "preinstalled-sdk")))
    check(packages.isNotEmpty() && "" !in packages)
    check(catalog.matching(setOf("")).isEmpty())
    for (rule in catalog.rules) {
        for (locale in listOf(Locale.ENGLISH, Locale.CHINESE)) {
            check(rule.scope.localized(locale).isNotBlank() && rule.reason.localized(locale).isNotBlank())
        }
        if (rule.packageName.isEmpty()) continue
        check(rule in catalog.matching(setOf(rule.packageName)))
        check(catalog.matching(setOf(rule.packageName + ".unrelated")).isEmpty())
        for (locale in listOf(Locale.ENGLISH, Locale.CHINESE)) {
            val suggestion = catalog.suggestion(setOf(rule.packageName), locale)!!
            check(rule.impact.localized(locale) in suggestion.impacts)
            check(suggestion.impacts.distinct() == suggestion.impacts)
            check(rule.sourceUrl !in suggestion.toString() && rule.scope.localized(locale) !in suggestion.toString())
        }
    }

    val root = JSONObject(contents)
    val entries = root.getJSONArray("rules")
    val first = (0 until entries.length()).map { entries.getJSONObject(it) }.first { it.getString("package").isNotEmpty() }
    fun copy(id: String) = JSONObject(first.toString()).put("id", id)
    val pkg = first.getString("package")
    val other = copy("test-other-sample").apply {
        getJSONObject("scope").put("zh", "离线测试中的不同版本")
        put("confidence", if (getString("confidence") == "review-lead") "reported-transfer" else "review-lead")
    }
    val study = copy("test-unattributed-sdk").put("package", "")
    val additions = JSONObject(contents)
    additions.getJSONArray("rules").put(other).put(study)
    val extended = PrivacyCatalog.parse(additions.toString())
    val matched = extended.matching(setOf(pkg, "", "invalid"))
    check(matched.size == catalog.matching(setOf(pkg)).size + 1)
    check(matched.map { it.evidence }.distinct() == listOf(EvidenceStatus.REPORTED_TRANSFER, EvidenceStatus.REVIEW_LEAD))
    check(extended.packages == packages && matched.none { it.id == "test-unattributed-sdk" })
    check(extended.suggestion(setOf(""), Locale.ENGLISH) == null)

    fun rejects(change: (JSONObject) -> Unit) {
        val changed = JSONObject(contents)
        change(changed)
        check(runCatching { PrivacyCatalog.parse(changed.toString()) }.isFailure) { "Accepted malformed evidence" }
    }
    rejects { it.put("schema", 1) }
    rejects { it.getJSONArray("rules").put(copy("test-duplicate-sample")) }
    rejects { it.getJSONArray("rules").put(study.put("id", first.getString("id"))) }
    rejects { it.getJSONArray("rules").getJSONObject(0).put("confidence", "local-leak") }
    rejects { it.getJSONArray("rules").getJSONObject(0).put("autoBlock", true) }
    rejects { it.getJSONArray("rules").getJSONObject(0).put("package", "com.example.*") }
    rejects { it.getJSONArray("rules").getJSONObject(0).getJSONObject("scope").put("en", false) }
    rejects { it.getJSONArray("rules").getJSONObject(0).getJSONObject("source").put("url", "file:///private") }
    println("PASS production privacy catalog: ${catalog.rules.size} public records, ${packages.size} exact package names, both evidence states, bilingual scopes and invalid-data checks")
}
