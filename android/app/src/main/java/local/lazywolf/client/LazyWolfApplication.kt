package local.lazywolf.client

import android.app.Application
import local.lazywolf.client.storage.ProfileStore
import local.lazywolf.client.storage.StoredProfile
import local.lazywolf.client.update.ClientUpdates
import local.lazywolf.client.vpn.VpnController
import local.lazywolf.client.vpn.VpnState
import local.lazywolf.go.lwmobile.Lwmobile
import java.util.concurrent.Executors

/** Process ownership keeps one claim alive across Activity recreation. */
open class LazyWolfApplication : Application() {
    // Claim, storage and VPN lifecycle operations share the same serial queue.
    private val worker = Executors.newSingleThreadExecutor { task -> Thread(task, "lazywolf-runtime") }
    private val store: ProfileStore by lazy { createProfileStore() }
    val coordinator: ClaimCoordinator by lazy { createCoordinator() }
    val vpn: VpnController by lazy { createVpnController() }
    val catalog: ServiceCatalogCoordinator by lazy { createCatalogCoordinator() }
    internal val purpose: PurposeCoordinator by lazy { createPurposeCoordinator() }
    internal val updates by lazy { ClientUpdates(this, store) }
    internal val access by lazy {
        DeviceAccessCoordinator(
            mainExecutor,
            Executors.newSingleThreadExecutor { task -> Thread(task, "lazywolf-access") },
            worker,
            verify = { json ->
                val key = store.openCatalogKey(json)
                try {
                    checkNotNull(Lwmobile.fetchServices(json, key))
                } catch (error: Exception) {
                    if (Lwmobile.errorCode(error.message.orEmpty()) == "device_unauthorized") null
                    else throw error
                } finally { key.fill(0) }
            },
            persist = store::setAccessDenied,
            gate = { denied ->
                if (denied) {
                    catalog.cancel()
                    purpose.cancel()
                    vpn.authorizationDenied()
                } else {
                    vpn.authorizationRestored()
                }
            },
            snapshotReceiver = catalog::snapshotReceiver
        )
    }

    // The connected session keeps one authenticated catalog stream open in
    // the application process, not in a dialog. Presence, grants and purpose
    // changes therefore arrive while the UI is closed and the server can
    // report this phone online from the stream itself.
    private var savedProfile: StoredProfile? = null
    private var editingConnection = false
    private var vpnPhase = VpnState.Phase.STOPPED
    private var loading = true
    private var checkAfterLoad = false
    private var networkReturning = false

    override fun onCreate() {
        super.onCreate()
        // The native tunnel runs in a separate process. Only the main app
        // owns the connection journal and starts authorization checks.
        if (Application.getProcessName() != applicationInfo.processName) return
        catalog.observe {
            if (catalog.belongsTo(savedProfile)) {
                when {
                    it.errorCode == "device_unauthorized" -> access.refused()
                    it.errorCode == "catalog_auth" -> access.check(authSignal = true)
                    it.phase == ServiceCatalogCoordinator.Phase.READY && it.errorCode == null -> access.catalogReceived()
                }
            }
        }
        purpose.observe {
            if (it.errorCode == "catalog_auth" && it.saved != null && it.saved == savedProfile) access.check(authSignal = true)
        }
        vpn.observe { state ->
            val previous = vpnPhase
            if (previous == state.phase) return@observe
            vpnPhase = state.phase
            syncCatalogStream()
            // A revoked peer may never handshake again. Check when a usable
            // network returns or the tunnel has lost its live subscription.
            if (previous == VpnState.Phase.WAITING_NETWORK) networkReturning = true
            if (!access.state.denied &&
                (vpnPhase == VpnState.Phase.CONNECTING ||
                    previous == VpnState.Phase.CONNECTED && vpnPhase == VpnState.Phase.ERROR)) {
                access.check(authSignal = networkReturning)
            }
            if (vpnPhase != VpnState.Phase.STARTING) networkReturning = false
        }
        coordinator.observe { state ->
            val loaded = loading && state.phase == ClaimCoordinator.Phase.SAVED
            loading = state.phase == ClaimCoordinator.Phase.LOADING
            savedProfile = state.saved
            editingConnection = state.deletingConnection || state.updatingSettings
            val saved = state.saved?.takeIf { it.catalogVersion == 1 }
            access.bind(saved?.profileJson, saved?.accessDenied == true, editingConnection)
            syncCatalogStream()
            if (!loading && checkAfterLoad) onHomeStarted()
            else if (loaded && vpnPhase == VpnState.Phase.CONNECTING) access.check()
        }
    }

    internal fun onHomeStarted() {
        checkAfterLoad = loading
        val saved = savedProfile ?: return
        if (editingConnection || saved.catalogVersion != 1) return
        if (vpnPhase == VpnState.Phase.CONNECTED && !access.state.denied && catalog.needsFeed(saved)) {
            // The feed's initial authenticated GET doubles as the check and
            // corrects a missed individual grant without opening a second feed.
            catalog.resumeFeed(saved)
        } else {
            access.check()
        }
    }

    internal fun onHomeStopped() {
        checkAfterLoad = false
        access.cancelConnect()
        if (vpnPhase != VpnState.Phase.CONNECTED) {
            catalog.cancel()
            purpose.cancel()
        }
    }

    private fun syncCatalogStream() {
        val saved = savedProfile
        if (vpnPhase == VpnState.Phase.CONNECTED && saved != null && !editingConnection &&
            saved.catalogVersion == 1 && !access.state.denied) {
            catalog.ensureOpen(saved)
            purpose.ensureOpen(saved)
        } else {
            catalog.cancel()
            purpose.cancel()
        }
    }

    protected open fun createProfileStore(): ProfileStore = ProfileStore(this)
    protected open fun createCoordinator(): ClaimCoordinator = ClaimCoordinator(store, worker)
    protected open fun createVpnController(): VpnController = VpnController(this, store, worker)
    protected open fun createCatalogCoordinator(): ServiceCatalogCoordinator = ServiceCatalogCoordinator(store, worker)
    internal open fun createPurposeCoordinator(): PurposeCoordinator = PurposeCoordinator(store, worker)
}
