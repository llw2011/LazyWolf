package local.lazywolf.client.vpn

/**
 * Local debug override for path-force=relay-tls. Leave enabled=false for
 * normal builds: the console "连接模式" / device catalog connect_path chooses
 * the path. Flip true only for a one-off acceptance APK that must ignore the
 * console setting.
 */
object DebugPathForce {
    @Volatile
    var enabled: Boolean = false
}
