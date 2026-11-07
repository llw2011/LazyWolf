package local.lazywolf.client

import android.app.Application
import local.lazywolf.client.storage.ProfileStore
import local.lazywolf.client.vpn.VpnController
import java.util.concurrent.Executors

/** Process ownership keeps one claim alive across Activity recreation. */
open class LazyWolfApplication : Application() {
    // Claim, storage and VPN lifecycle operations share the same serial queue.
    private val worker = Executors.newSingleThreadExecutor { task -> Thread(task, "lazywolf-runtime") }
    private val store: ProfileStore by lazy { createProfileStore() }
    val coordinator: ClaimCoordinator by lazy { createCoordinator() }
    val vpn: VpnController by lazy { createVpnController() }
    val catalog: ServiceCatalogCoordinator by lazy { createCatalogCoordinator() }

    protected open fun createProfileStore(): ProfileStore = ProfileStore(this)
    protected open fun createCoordinator(): ClaimCoordinator = ClaimCoordinator(store, worker)
    protected open fun createVpnController(): VpnController = VpnController(this, store, worker)
    protected open fun createCatalogCoordinator(): ServiceCatalogCoordinator = ServiceCatalogCoordinator(store, worker)
}
