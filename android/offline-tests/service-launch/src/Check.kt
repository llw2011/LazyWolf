package local.lazywolf.client

fun main() {
    var checks = 0
    fun verify(ok: Boolean) { checks++; check(ok) { "service launch assertion $checks failed" } }
    val p = ServiceLaunchPolicy
    verify(p.action("tcp", 80) == ServiceLaunchPolicy.Action.HTTP)
    verify(p.action("tcp", 443) == ServiceLaunchPolicy.Action.HTTPS)
    verify(p.action("tcp", 8080) == ServiceLaunchPolicy.Action.CHOOSE_WEB)
    for (port in listOf(22, 3389, 0, -1, 65536)) {
        verify(p.action("tcp", port) == ServiceLaunchPolicy.Action.COPY)
        verify(p.webUrl("10.66.67.2", port, "tcp", false) == null)
    }
    verify(p.webUrl("10.66.67.2", 80, "tcp", false) == "http://10.66.67.2:80/")
    verify(p.webUrl("10.66.67.254", 443, "tcp", true) == "https://10.66.67.254:443/")
    verify(p.webUrl("10.66.67.1", 65535, "tcp", true) == "https://10.66.67.1:65535/")
    for (address in listOf("10.66.67.0", "10.66.67.255", "10.66.67.02", "10.66.67.+2", "10.66.67.2/evil",
        "10.66.67.2@evil.invalid", "10.66.67.2#fragment", "10.66.67.2?query", "10.66.67.2\n", "10.66.67.2:443",
        "10.66.66.2", "127.0.0.1", "192.0.2.1", "example.com", "::1", "intent://10.66.67.2", "")) {
        verify(p.webUrl(address, 80, "tcp", false) == null)
    }
    for (protocol in listOf("udp", "TCP", "https", "")) {
        verify(p.action(protocol, 80) == ServiceLaunchPolicy.Action.COPY)
        verify(p.webUrl("10.66.67.2", 80, protocol, false) == null)
    }
    println("PASS service launch policy: $checks assertions")
}
