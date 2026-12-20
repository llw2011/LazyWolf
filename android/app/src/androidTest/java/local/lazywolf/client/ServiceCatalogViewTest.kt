@file:Suppress("DEPRECATION")

package local.lazywolf.client

import android.test.InstrumentationTestCase
import android.graphics.Bitmap
import android.view.View
import android.widget.Button
import android.widget.ImageView
import android.widget.TextView

class ServiceCatalogViewTest : InstrumentationTestCase() {
    fun testDashboardOnlyPreviewsOnRequestAndCannotBeOpenedExternally() {
        instrumentation.runOnMainSync {
            val context = instrumentation.targetContext
            val view = ServiceCatalogView(context)
            val board = ServiceCatalogCoordinator.Service("svc_0123456789abcdef", "Stats",
                "10.66.67.2", 80, "tcp", browser = true, dashboard = true)
            val state = ServiceCatalogCoordinator.State(ServiceCatalogCoordinator.Phase.READY, listOf(board))
            var opens = 0
            var previews = 0
            view.onPreview = { assertEquals(board, it); previews++ }
            view.onOpen = { assertEquals(board, it); opens++ }
            view.onOpenWith = { fail("dashboard escaped to another browser") }
            view.onCopy = { fail("dashboard exposed an address") }
            view.update(state)
            val toggle = view.findViewById<View>(R.id.dashboard_preview)
            val row = view.findViewById<View>(R.id.catalog_service_row)
            assertNull(view.findViewById<View>(R.id.catalog_choose_browser))
            assertNull(view.findViewById<View>(R.id.dashboard_thumbnail))
            assertFalse(row.isLongClickable)
            assertEquals(0, opens + previews)
            assertTrue(toggle.performClick())
            assertEquals(1, previews)
            val preview = DashboardPreview(context, board)
            view.update(state, preview = preview)
            val thumb = view.findViewById<DashboardPreview>(R.id.dashboard_thumbnail)
            assertSame(preview, thumb)
            val bitmap = Bitmap.createBitmap(4, 4, Bitmap.Config.ARGB_8888)
            preview.render(bitmap)
            assertTrue(thumb.performClick())
            assertEquals(1, opens)
            preview.clear()
            assertNull((preview.getChildAt(0) as ImageView).drawable)
            view.update(state.copy(errorCode = "offline"), preview = preview)
            assertNull(view.findViewById<View>(R.id.dashboard_thumbnail))
            assertNull(view.findViewById<View>(R.id.dashboard_preview))
            view.update(state.copy(services = emptyList()))
            toggle.performClick()
            thumb.performClick()
            row.performClick()
            assertEquals(1, previews)
            assertEquals(1, opens)
            bitmap.recycle()
        }
    }

    fun testReopenAppearsOnlyForConfirmedOnlineBrowserAndNeverOpensByItself() {
        instrumentation.runOnMainSync {
            val context = instrumentation.targetContext
            val view = ServiceCatalogView(context)
            val browser = ServiceCatalogCoordinator.Service("svc_0123456789abcdef", "Shelf",
                "10.66.67.2", 80, "tcp", browser = true)
            val state = ServiceCatalogCoordinator.State(ServiceCatalogCoordinator.Phase.READY, listOf(browser))
            val reopen = context.getString(R.string.browser_reopen_description, browser.name)
            var clicks = 0
            view.onOpen = { assertEquals(browser, it); clicks++ }
            fun row(): View = view.findViewById(R.id.catalog_service_row)
            for (status in listOf(R.string.vpn_waiting_network, R.string.vpn_connecting)) {
                view.update(state, browserReady = false, interrupted = browser, waiting = status)
                assertTrue(row().contentDescription.contains(context.getString(status)))
                assertFalse(row().isEnabled)
                assertFalse(row().performClick())
            }
            view.update(state.copy(errorCode = "offline"), interrupted = browser)
            assertFalse(row().isEnabled)
            assertFalse(row().contentDescription == reopen)
            view.update(state, interrupted = browser.copy(id = "svc_fedcba9876543210"))
            assertFalse(row().contentDescription == reopen)
            view.update(state, interrupted = browser)
            val previous = row()
            assertEquals(reopen, previous.contentDescription)
            assertEquals(0, clicks)
            assertTrue(previous.performClick())
            assertEquals(1, clicks)
            view.update(state.copy(services = emptyList()), interrupted = browser)
            assertNull(view.findViewById<View>(R.id.catalog_service_row))
            previous.performClick()
            assertEquals(1, clicks)
        }
    }

    fun testWindowOnlyUsesBrowserActionAndHidesAddress() {
        instrumentation.runOnMainSync {
            val view = ServiceCatalogView(instrumentation.targetContext)
            val browser = ServiceCatalogCoordinator.Service("svc_0123456789abcdef", "My shelf",
                "10.66.67.2", 80, "tcp", browser = true)
            var opened: ServiceCatalogCoordinator.Service? = null
            view.onOpen = { opened = it }
            view.onCopy = { fail("a browser window has no address to copy") }
            view.update(ServiceCatalogCoordinator.State(ServiceCatalogCoordinator.Phase.READY, listOf(browser)))
            val row = view.findViewById<View>(R.id.catalog_service_row)
            assertEquals("", browser.destination)
            assertEquals(view.context.getString(R.string.browser_open, browser.name), row.contentDescription)
            val addresses = arrayListOf<View>()
            view.findViewsWithText(addresses, browser.address, View.FIND_VIEWS_WITH_TEXT)
            assertTrue(addresses.isEmpty())
            assertFalse(row.isLongClickable)
            assertNull(row.tooltipText)
            assertTrue(row.performClick())
            assertEquals(browser, opened)
        }
    }

    fun testRowsShowTypeBadgesAndDividerWithoutChangingActions() {
        instrumentation.runOnMainSync {
            val context = instrumentation.targetContext
            val view = ServiceCatalogView(context)
            val web = ServiceCatalogCoordinator.Service("svc_0123456789abcdef", "相册", "10.66.67.2", 8080, "tcp")
            val rdp = ServiceCatalogCoordinator.Service("svc_fedcba9876543210", "书房电脑", "10.66.67.3", 3389, "tcp")
            val board = ServiceCatalogCoordinator.Service(
                "svc_1111111111111111", "统计", "10.66.67.4", 80, "tcp", browser = true, dashboard = true)
            view.update(ServiceCatalogCoordinator.State(ServiceCatalogCoordinator.Phase.READY, listOf(web, rdp, board)))
            assertEquals(3, view.childCount)
            val badges = (0 until view.childCount).map { index ->
                view.getChildAt(index).findViewById<View>(R.id.catalog_service_row)
                    .findViewById<TextView>(R.id.catalog_service_badge).text.toString()
            }
            assertEquals(listOf(
                context.getString(R.string.catalog_badge_web),
                context.getString(R.string.catalog_badge_desktop),
                context.getString(R.string.catalog_badge_dashboard)
            ), badges)
        }
    }

    fun testLoadingShowsSpinnerAndLabelInOneBlock() {
        instrumentation.runOnMainSync {
            val view = ServiceCatalogView(instrumentation.targetContext)
            view.update(ServiceCatalogCoordinator.State(ServiceCatalogCoordinator.Phase.LOADING))
            assertEquals(1, view.childCount)
            val block = view.getChildAt(0) as android.view.ViewGroup
            val labels = (0 until block.childCount).mapNotNull { block.getChildAt(it) as? TextView }
            assertEquals(listOf(view.context.getString(R.string.catalog_loading)), labels.map { it.text.toString() })
        }
    }

    fun testServiceDescriptionAppearsWithTypeOrAddress() {
        instrumentation.runOnMainSync {
            val view = ServiceCatalogView(instrumentation.targetContext)
            val service = ServiceCatalogCoordinator.Service(
                "svc_0123456789abcdef", "相册", "10.66.67.2", 8080, "tcp", description = "家庭照片和视频备份")
            view.update(ServiceCatalogCoordinator.State(ServiceCatalogCoordinator.Phase.READY, listOf(service)))
            val descriptions = arrayListOf<View>()
            view.findViewsWithText(descriptions, "家庭照片和视频备份", View.FIND_VIEWS_WITH_TEXT)
            assertEquals(1, descriptions.size)
            val addresses = arrayListOf<View>()
            view.findViewsWithText(addresses, "10.66.67.2:8080", View.FIND_VIEWS_WITH_TEXT)
            assertEquals(1, addresses.size)
        }
    }

    fun testBrowserCoordinatesMatchTheVisiblePageAcrossKeyboardResize() {
        val v = BrowserViewport.forScreen(1170, 2340, 3f)
        assertEquals(BrowserViewport(390, 780), v)
        assertEquals(BrowserViewport.Point(195, 390), v.point(585f, 1170f, 1170, 2340))
        assertEquals(BrowserViewport.Point(389, 779), v.point(1169f, 2339f, 1170, 2340))
        assertNull(v.point(1170f, 2340f, 1170, 2340))
        assertNull(v.point(Float.NaN, 0f, 1170, 2340))
        assertNull(v.point(389f, 250f, 1170, 780))
        assertEquals(BrowserViewport.Point(0, 250), v.point(390f, 250f, 1170, 780))
        assertNull(v.point(780f, 250f, 1170, 780))
        assertEquals(100, v.scroll(500f, 200f, 1170, 2340))
        assertEquals(-300, v.scroll(200f, 500f, 1170, 780))
        assertEquals(0, v.scroll(500f, 200f, 0, 0))
        // The same remote viewport remains active in landscape, then portrait.
        assertEquals(BrowserViewport.Point(195, 390), v.point(1170f, 585f, 2340, 1170))
        assertNull(v.point(877f, 585f, 2340, 1170))
        assertNull(v.point(1463f, 585f, 2340, 1170))
        assertEquals(200, v.scroll(500f, 200f, 2340, 1170))
        assertEquals(BrowserViewport.Point(195, 390), v.point(585f, 1170f, 1170, 2340))
        val wide = BrowserViewport.forScreen(2880, 1440, 2f)
        assertEquals(BrowserViewport(960, 480), wide)
        assertEquals(BrowserViewport.Point(0, 0), wide.point(0f, 240f, 960, 960))
        assertNull(wide.point(0f, 239f, 960, 960))
        assertNull(wide.point(0f, 720f, 960, 960))
    }

    fun testPurposeRequestKeepsOriginalAccessUntilServerApproves() {
        instrumentation.runOnMainSync {
            val context = instrumentation.targetContext
            val view = ConnectionPurposeView(context)
            val actions = mutableListOf<Pair<String, String>>()
            view.onAction = { target, id ->
                actions += target to id
                view.loading()
            }
            fun buttons() = (0 until view.childCount).map { view.getChildAt(it) }.filterIsInstance<Button>()
            fun texts() = (0 until view.childCount).map { view.getChildAt(it) }.filterIsInstance<TextView>()
                .map { it.text.toString() }
            fun expectCurrent(label: Int) = assertEquals(
                context.getString(R.string.purpose_current, context.getString(label)),
                (view.getChildAt(0) as TextView).text.toString()
            )
            val home = ConnectionPurpose.parse("""{"purpose":"home","can_office":true}""")
            view.update(home.copy(current = "legacy"))
            assertEquals(2, buttons().size)
            assertTrue(texts().contains(context.getString(R.string.purpose_legacy_hint)))
            view.update(home.copy(canOffice = false))
            assertTrue(buttons().isEmpty())
            assertTrue(texts().contains(context.getString(R.string.purpose_office_paused)))
            view.update(home.copy(current = "office", canOffice = false))
            assertTrue(texts().contains(context.getString(R.string.purpose_office_paused)))
            view.update(home)
            expectCurrent(R.string.purpose_home)
            assertTrue(texts().contains(context.getString(R.string.purpose_home_hint)))
            assertTrue(texts().contains(context.getString(R.string.purpose_access_hint)))
            assertTrue(actions.isEmpty())
            val request = buttons().single()
            assertEquals(context.getString(R.string.purpose_request_office), request.text.toString())
            assertTrue(request.performClick())
            request.performClick() // A detached button cannot repeat a write.
            assertEquals(listOf("office" to ""), actions)
            assertTrue(buttons().isEmpty())
            val pending = ConnectionPurpose.parse("""{"purpose":"home","can_office":true,
                "purpose_request":{"id":"req_0123456789abcdef","target":"office","expires_at":"2030-01-01T00:00:00Z"}}""")
            view.update(pending)
            expectCurrent(R.string.purpose_home)
            assertEquals(2, buttons().size)
            assertTrue(buttons().last().performClick())
            assertEquals("" to "req_0123456789abcdef", actions.last())
            view.error("catalog_unavailable")
            assertTrue(buttons().single().performClick())
            assertEquals("" to "", actions.last())
            view.error("catalog_unsupported")
            assertTrue(buttons().isEmpty())
            for (result in listOf("cancelled", "expired", "rejected")) {
                view.update(home.copy(result = result))
                expectCurrent(R.string.purpose_home)
                assertEquals(context.getString(R.string.purpose_request_office), buttons().single().text.toString())
            }
            view.update(ConnectionPurpose.parse("""{"purpose":"office","can_office":true,"result":"approved"}"""))
            expectCurrent(R.string.purpose_office)
            assertEquals(context.getString(R.string.purpose_request_home), buttons().single().text.toString())
            assertTrue(buttons().single().performClick())
            assertEquals("home" to "", actions.last())
        }
    }

    fun testDisconnectedCatalogShowsManualRefreshUntilNewSnapshot() {
        instrumentation.runOnMainSync {
            val view = ServiceCatalogView(instrumentation.targetContext)
            var refreshes = 0
            view.onRefresh = { refreshes++ }
            val ready = ServiceCatalogCoordinator.State(ServiceCatalogCoordinator.Phase.READY,
                listOf(ServiceCatalogCoordinator.Service("svc_0123456789abcdef", "Work", "10.66.67.2", 3389, "tcp")))
            view.update(ready.copy(errorCode = "offline"))
            assertEquals(2, view.childCount)
            assertTrue(view.getChildAt(1).performClick())
            assertEquals(1, refreshes)
            view.update(ready)
            assertEquals(1, view.childCount)
        }
    }

    fun testHomeCanOpenSharedWebAndRevocationDisablesOldActions() {
        instrumentation.runOnMainSync {
            val view = ServiceCatalogView(instrumentation.targetContext)
            var opened: String? = null
            var copied: String? = null
            var chosen = 0
            view.onOpen = { opened = it.destination }
            view.onOpenWith = { chosen++ }
            view.onCopy = { copied = it.destination }
            val ready = ServiceCatalogCoordinator.State(ServiceCatalogCoordinator.Phase.READY,
                listOf(ServiceCatalogCoordinator.Service("svc_0123456789abcdef", "书房电脑的网页", "10.66.67.2", 80, "tcp")),
                purpose = "home")
            view.update(ready)
            val row = view.findViewById<View>(R.id.catalog_service_row)
            assertTrue(row.performClick())
            assertEquals("10.66.67.2:80", opened)
            assertEquals(0, chosen)
            val choose = view.findViewById<View>(R.id.catalog_choose_browser)
            assertTrue(choose.performClick())
            assertEquals(1, chosen)
            assertNull(copied)
            assertTrue(row.performLongClick())
            assertEquals("10.66.67.2:80", copied)
            opened = null
            copied = null
            view.update(ready.copy(services = emptyList()))
            assertNull(view.findViewById<View>(R.id.catalog_service_row))
            row.performClick()
            row.performLongClick()
            choose.performClick()
            assertNull(opened)
            assertNull(copied)
            assertEquals(1, chosen)
            view.update(ready)
            val regranted = view.findViewById<View>(R.id.catalog_choose_browser)
            view.update(ServiceCatalogCoordinator.State(ServiceCatalogCoordinator.Phase.ERROR, errorCode = "catalog_auth"))
            assertNull(view.findViewById<View>(R.id.catalog_service_row))
            regranted.performClick()
            assertEquals(1, chosen)
        }
    }

    fun testOnlyCurrentRowsCanBeCopiedAndFailuresDoNotKeepOldServices() {
        instrumentation.runOnMainSync {
            val view = ServiceCatalogView(instrumentation.targetContext)
            var copied: String? = null
            var retries = 0
            view.onCopy = { copied = it.destination }
            view.onRetry = { retries++ }
            view.update(ServiceCatalogCoordinator.State(ServiceCatalogCoordinator.Phase.READY,
                listOf(ServiceCatalogCoordinator.Service("svc_0123456789abcdef", "家中电脑", "10.66.67.2", 3389, "tcp"))))
            assertTrue(view.findViewById<View>(R.id.catalog_service_row).performClick())
            assertEquals("10.66.67.2:3389", copied)
            view.update(ServiceCatalogCoordinator.State(ServiceCatalogCoordinator.Phase.ERROR, errorCode = "catalog_unavailable"))
            assertNull("failed refresh retained a service action", view.findViewById<View>(R.id.catalog_service_row))
            assertEquals(view.context.getString(R.string.catalog_unavailable), view.findViewById<TextView>(R.id.catalog_message).text.toString())
            assertTrue(view.findViewById<View>(R.id.catalog_retry).performClick())
            assertEquals(1, retries)
            view.update(ServiceCatalogCoordinator.State(ServiceCatalogCoordinator.Phase.READY))
            assertEquals(view.context.getString(R.string.catalog_empty), view.findViewById<TextView>(R.id.catalog_message).text.toString())
            assertNull(view.findViewById<View>(R.id.catalog_service_row))
            assertNull(view.findViewById<View>(R.id.catalog_retry))
            view.update(ServiceCatalogCoordinator.State(ServiceCatalogCoordinator.Phase.ERROR, errorCode = "catalog_auth"))
            assertTrue(view.findViewById<View>(R.id.catalog_retry).performClick())
            assertEquals(2, retries)
            view.update(ServiceCatalogCoordinator.State(ServiceCatalogCoordinator.Phase.ERROR, errorCode = "device_unauthorized"))
            assertNull(view.findViewById<View>(R.id.catalog_retry))
            assertNull(view.findViewById<View>(R.id.catalog_service_row))
        }
    }
}
