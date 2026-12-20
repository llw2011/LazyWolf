package local.lazywolf.client

/** Exercises the real local admission gate without a camera, network, or Android. */
fun main() {
    var checks = 0
    fun expect(value: Boolean, message: String) { checks++; check(value) { message } }
    var calls = 0
    val accept: (String) -> Unit = { calls++ }
    val code = "lazywolf://claim?v=1&u=synthetic&spki=synthetic"
    expect(QrClaimPolicy.accepts(code, true, accept), "accepted format rejected")
    expect(calls == 1, "parser not invoked once")
    expect(QrClaimPolicy.accepts(code.replace("lazywolf://claim?", "LAZYWOLF://CLAIM?"), true, accept), "case rejected")
    expect(!QrClaimPolicy.accepts(code, false, accept), "disallowed state accepted")
    expect(!QrClaimPolicy.accepts("https://example.invalid/", true, accept), "foreign QR accepted")
    expect(!QrClaimPolicy.accepts("", true, accept), "empty accepted")
    expect(!QrClaimPolicy.accepts("lazywolf://claim?" + "x".repeat(513), true, accept), "long accepted")
    expect(!QrClaimPolicy.accepts("lazywolf://claim?" + "中".repeat(200), true, accept), "byte limit bypassed")
    expect(calls == 2, "parser invoked on a rejected input")
    expect(!QrClaimPolicy.accepts(code, true) { throw IllegalArgumentException("synthetic") }, "parser failure accepted")
    expect(!QrClaimPolicy.accepts(code, true) { throw UnsatisfiedLinkError("synthetic") }, "linkage failure accepted")
    println("PASS QR admission gate: $checks assertions")
}
