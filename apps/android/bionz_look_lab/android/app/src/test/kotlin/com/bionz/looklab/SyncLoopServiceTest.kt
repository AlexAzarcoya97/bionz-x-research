package com.bionz.looklab

import android.content.Context
import android.content.Intent
import android.os.Looper
import android.provider.MediaStore
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ServiceController
import org.robolectric.annotation.Config

/**
 * The real sync service against a WiFiSync camera on loopback (its queue and
 * its card): the loop the owner's second test caught (01/12), where a tap on
 * Download with the card routes refused made the phone read /status and the
 * whole manifest about 5 times a second and never ask for the file.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class SyncLoopServiceTest {
    private lateinit var context: Context
    private var controller: ServiceController<WifiSyncForegroundService>? = null
    private val cameraId = "a6400test"

    @Before
    fun setUp() {
        context = RuntimeEnvironment.getApplication()
        wipe()
        Robolectric.setupContentProvider(MediaStoreSavedNameTest.FakeMedia::class.java, MediaStore.AUTHORITY)
        WifiSyncForegroundService.cameraNetworkRequired = false
    }

    @After
    fun tearDown() {
        controller?.let { c ->
            c.get().onStartCommand(intent(WifiSyncForegroundService.ACTION_STOP), 0, 99)
            waitFor(5_000L) { !(WifiSyncForegroundService.getSnapshot(context)["serviceRunning"] as Boolean) }
            c.destroy()
        }
        WifiSyncForegroundService.cameraNetworkRequired = true
        wipe()
    }

    private fun wipe() {
        context.deleteDatabase("bionz_wifisync.db")
        context.deleteDatabase("bionz_card_ledger.db")
        SyncConfig.preferences(context).edit().clear().commit()
    }

    private fun intent(action: String) = Intent(context, WifiSyncForegroundService::class.java).setAction(action)

    /** Six RAWs in folder 102MSDCF, all of them in the camera's queue (seq 1 to 6). */
    private fun camera(): FakeCatalogCamera {
        val files = LinkedHashMap<String, ByteArray>()
        for (n in 1..6) files["102MSDCF/DSC%05d.ARW".format(n)] = ByteArray(2_000 + n) { (it * n).toByte() }
        val cam = FakeCatalogCamera(files)
        files.keys.forEachIndexed { i, key -> cam.queue[i + 1] = key }
        cam.eventsHoldMs = 1_500L
        return cam
    }

    private fun start(cam: FakeCatalogCamera) {
        SyncConfig.save(context, SyncConfig(host = "127.0.0.1", port = cam.port, autoSuggestWifi = false))
        val c = Robolectric.buildService(WifiSyncForegroundService::class.java).create()
        controller = c
        c.get().onStartCommand(intent(WifiSyncForegroundService.ACTION_START), 0, 1)
    }

    /** As the app does for a photo's Download (MainActivity.requestCardFiles). */
    private fun ask(key: String) {
        val n = CardLedger.open(context) { it.request(cameraId, listOf(key), System.currentTimeMillis(), urgent = true) }
        assertEquals("$key is on the phone's card list", 1, n)
        cardChanged()
    }

    /**
     * The card as an earlier run left it in the phone's ledger: every file
     * listed, [keys] asked for with "Download all files".
     */
    private fun askedBefore(cam: FakeCatalogCamera, keys: List<String>) {
        CardLedger.open(context) { l ->
            l.noteContact(cameraId, 1L)
            val entries = cam.files.map { (k, v) -> CardEntry(k.substringBefore('/'), k.substringAfter('/'), "ARW", v.size.toLong()) }
            l.merge(cameraId, entries, 1L) { false }
            l.finishScan(cameraId, entries.mapTo(HashSet()) { CardLedger.rowKey(it.folder, it.name, it.sizeBytes) })
            assertEquals(keys.size, l.request(cameraId, keys, 1L, urgent = false))
        }
    }

    private fun askedInLedger() = CardLedger.open(context) { l -> l.rows(cameraId).count { it.requestedMs > 0L } }

    /** The bar's "Downloading files: done of done + left", as the app gets it. */
    private data class Bar(val done: Int, val left: Int)

    private fun cardSync() = WifiSyncForegroundService.getSnapshot(context)["cardSync"] as Map<*, *>

    private fun bar(): Bar {
        val m = cardSync()
        return Bar((m["filesDone"] as Number).toInt(), (m["filesLeft"] as Number).toInt())
    }

    private fun cancel() {
        CardLedger.open(context) { it.cancelRequests(cameraId) }
        cardChanged()
    }

    private fun cardChanged() {
        controller!!.get().onStartCommand(intent(WifiSyncForegroundService.ACTION_CARD_CHANGED), 0, 2)
    }

    private fun waitFor(timeoutMs: Long, what: () -> Boolean): Boolean {
        val deadline = System.nanoTime() + timeoutMs * 1_000_000L
        while (System.nanoTime() < deadline) {
            shadowOf(Looper.getMainLooper()).idle()
            if (what()) return true
            Thread.sleep(25)
        }
        return what()
    }

    private fun FakeCatalogCamera.count(prefix: String) = synchronized(requests) { requests.count { it.startsWith(prefix) } }

    private fun FakeCatalogCamera.idle() = waitFor(15_000L) { count("GET /events") > 0 }

    /** Requests over [ms] once the loop has nothing to do. */
    private fun FakeCatalogCamera.requestsDuring(ms: Long): List<String> {
        val before = synchronized(requests) { requests.size }
        waitFor(ms) { false }
        return synchronized(requests) { requests.drop(before) }
    }

    @Test
    fun withTheCardRefusedAFileAskedForComesThroughTheQueueAndTheLoopRests() {
        camera().use { cam ->
            cam.refuseCard = true
            start(cam)
            assertTrue("the loop reaches its long poll", cam.idle())
            // Nothing left the queue: the card never answered.
            assertEquals(0, cam.count("POST /ack/"))
            assertEquals(6, cam.queue.size)

            ask("102MSDCF/DSC00003.ARW")
            assertTrue(
                "the file asked for comes by its seq, and is acked",
                waitFor(15_000L) { cam.count("POST /ack/3") == 1 }
            )
            assertEquals(1, cam.count("GET /file/3"))
            assertEquals("only that one", 5, cam.queue.size)

            val idle = cam.requestsDuring(4_000L)
            assertTrue("no manifest read again and again: $idle", idle.count { it.startsWith("GET /manifest") } <= 2)
            assertTrue("a resting loop: ${idle.size} requests in 4 s: $idle", idle.size <= 16)

            // Cancel only wakes the loop: it rests again.
            cancel()
            val afterCancel = cam.requestsDuring(4_000L)
            assertTrue("after Cancel: $afterCancel", afterCancel.count { it.startsWith("GET /manifest") } <= 2)
            assertTrue("after Cancel: ${afterCancel.size} requests in 4 s", afterCancel.size <= 16)
            assertEquals("nothing else downloaded", 1, cam.count("GET /file/"))
        }
    }

    @Test
    fun theQueueIsAckedWithoutDownloadOnlyOnceTheCardHasAnswered() {
        camera().use { cam ->
            start(cam)
            assertTrue(
                "every queued photo leaves the queue (the card serves it)",
                waitFor(20_000L) { cam.queue.isEmpty() }
            )
            val firstCatalog = cam.requests.indexOfFirst { it.startsWith("GET /catalog") }
            val firstAck = cam.requests.indexOfFirst { it.startsWith("POST /ack/") }
            assertTrue("a catalog page answered first: ${cam.requests}", firstCatalog in 0 until firstAck)
            assertEquals("no full file nobody asked for", 0, cam.count("GET /file/") + cam.count("GET /cfile/"))

            // A photo asked for later: the card serves it by name.
            ask("102MSDCF/DSC00002.ARW")
            assertTrue(waitFor(15_000L) { cam.count("GET /cfile/102MSDCF/DSC00002.ARW") >= 1 })
            assertTrue(cam.idle())
            val idle = cam.requestsDuring(4_000L)
            assertTrue("a resting loop: ${idle.size} requests in 4 s: $idle", idle.size <= 16)
        }
    }

    /**
     * The owner's test of 01/12: "Download all files" taken by an earlier
     * build stayed in the ledger, and the next build served it hours later.
     * An app put over another starts with nothing asked for.
     */
    @Test
    fun filesAskedForByAnEarlierInstallNeverComeAtTheNextStart() {
        camera().use { cam ->
            // The build before this one kept no install stamp.
            askedBefore(cam, cam.files.keys.toList())
            start(cam)
            assertTrue(cam.idle())
            assertEquals("no full file", 0, cam.count("GET /file/") + cam.count("GET /cfile/"))
            assertEquals(0, askedInLedger())
        }
    }

    /**
     * The owner's test of 01/12: files asked for came through the camera's
     * queue (/file/<seq>) while the app showed no bar with Pause and Cancel,
     * which followed the card's downloads only. The bar counts them from the
     * ledger whichever way they come, and Cancel stops the queue's
     * downloads after the file in flight, for good.
     */
    @Test
    fun filesAskedForThatComeThroughTheQueueShowInTheBarAndCancelStopsThem() {
        camera().use { cam ->
            cam.fileDelayMs = 700L
            // Asked for by this install (its stamp is kept): before the card
            // has answered, the queue serves them by seq.
            SyncConfig.migrateCardState(context)
            askedBefore(cam, cam.files.keys.toList())
            start(cam)
            assertTrue("a first file came: ${bar()}", waitFor(20_000L) { bar().done >= 1 })
            assertTrue("by the queue", cam.count("GET /file/") >= 1)
            assertEquals("the bar counts every file asked for", 6, bar().let { it.done + it.left })

            cancel()
            val atCancel = cam.count("GET /file/")
            assertEquals("the bar goes at once", Bar(0, 0), bar())
            assertTrue(cam.idle())
            val later = cam.requestsDuring(3_000L)
            assertEquals(
                "no full file after Cancel: $later",
                0,
                later.count { it.startsWith("GET /file/") || it.startsWith("GET /cfile/") }
            )
            assertTrue(
                "the file in flight finished, no other: ${cam.count("GET /file/")} after $atCancel",
                cam.count("GET /file/") <= atCancel + 1
            )
            assertTrue("fewer than asked for", cam.count("GET /file/") < 6)
            assertEquals(0, askedInLedger())
        }
    }

    /**
     * The owner's test of 01/12: the gallery grew (90, then 140...) with
     * nothing saying the card was still being read. The snapshot says it,
     * with the photos found so far, until the read is whole.
     */
    @Test
    fun theSnapshotSaysTheCardIsBeingReadAndThePhotosFoundSoFar() {
        camera().use { cam ->
            start(cam)
            // Two pages of three, 300 ms apart.
            var found = -1
            assertTrue(
                "the read shows with its first page: $found",
                waitFor(20_000L) {
                    val m = cardSync()
                    if (m["reading"] == true) found = maxOf(found, (m["found"] as Number).toInt())
                    found == 3
                }
            )
            assertTrue(cam.idle())
            val m = cardSync()
            assertEquals("the read is whole", false, m["reading"])
            assertEquals(0, (m["found"] as Number).toInt())
            assertEquals("the card's photos, for \"previews: N of 6\"", 6, (m["previewsTotal"] as Number).toInt())
        }
    }

    @Test
    fun theSnapshotSaysWhenSomethingLastMoved() {
        camera().use { cam ->
            cam.refuseCard = true
            start(cam)
            assertTrue(cam.idle())
            val asked = System.currentTimeMillis()
            ask("102MSDCF/DSC00004.ARW")
            assertTrue(waitFor(15_000L) { cam.count("POST /ack/4") == 1 })
            val moved = (WifiSyncForegroundService.getSnapshot(context)["movedAtMs"] as Number).toLong()
            assertTrue("the download moved at $moved, asked at $asked", moved >= asked)
        }
    }
}
