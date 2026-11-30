package com.bionz.looklab

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

private const val MB = 1024L * 1024L

private fun entry(seq: Int, n: Int, ext: String = "ARW", size: Long = 24 * MB) =
    ManifestEntry(seq, "DSC%05d.$ext".format(n), ext, size, 0L, "", "100MSDCF")

/**
 * The camera's queue under the sync modes (LiveSyncPass with a QueuePolicy):
 * new photos first, a file not wanted acked without a download, Pause for
 * the backlog. A camera without a catalog keeps the sync it had.
 */
private class QueueIo(private val onPreviewed: (ManifestEntry) -> Unit = {}) : LiveSyncIo {
    val calls = ArrayList<String>()
    val synced = HashSet<String>()
    val polls = ArrayDeque<List<ManifestEntry>?>()
    val views = ArrayList<LiveSyncView>()
    var running = true

    override fun isSynced(entry: ManifestEntry) = entry.name in synced
    override fun hasCachedPreview(entry: ManifestEntry) = false

    override fun fetchPreview(entry: ManifestEntry): PreviewFetch {
        calls.add("preview ${entry.seqId}")
        return PreviewFetch.Jpeg(byteArrayOf(-1, -40, 1))
    }

    override fun onPreview(entry: ManifestEntry, jpeg: ByteArray) = onPreviewed(entry)

    override fun transfer(entry: ManifestEntry, control: TransferControl): TransferEnd {
        calls.add("full ${entry.seqId}")
        control.progress(entry.sizeBytes)
        calls.add("ack ${entry.seqId}")
        synced.add(entry.name)
        return TransferEnd.Done(DownloadResult(entry.sizeBytes, "00000000", 0L))
    }

    override fun ack(entry: ManifestEntry, sizeBytes: Long, crc32Hex: String, watermarkCap: Int) {
        calls.add("ack ${entry.seqId}")
    }

    override fun skip(entry: ManifestEntry, watermarkCap: Int) {
        calls.add("skip ${entry.seqId}")
    }

    override fun pollNew(afterSeq: Int): List<ManifestEntry>? = if (polls.isEmpty()) emptyList() else polls.removeFirst()
    override fun cameraBytesPending() = -1L
    override fun hasLanded(entry: ManifestEntry) = false
    override fun keepGoing() = running
    override fun publish(view: LiveSyncView) {
        views.add(view)
    }

    override fun log(message: String) {}
}

class QueueModesTest {
    private var now = 0L
    private val clock: () -> Long = { now += 1_000_000L; now }
    private var paused = false
    private var asked = false

    /** The ledger's rows: photos 1 and 2 were on the card at first contact, 5 and up are new. */
    private val rows = HashMap<String, CardRow>()
    private val withPreview = HashSet<String>()

    private fun rowOf(e: ManifestEntry): CardRow = rows.getOrPut(e.key) {
        val n = e.name.substring(3, 8).toInt()
        CardRow(e.folder, e.name, e.sizeBytes, ext = e.ext, baseline = n < 5)
    }

    /** As the service: a preview fetched counts for its whole photo (RAW+JPG pair). */
    private fun io() = QueueIo { withPreview.add(rowOf(it).photoKey) }

    private fun policy(modes: SyncModes) = CatalogQueuePolicy(
        modes = modes,
        rowOf = ::rowOf,
        photoHasPreview = { it.photoKey in withPreview },
        paused = { paused },
        askedWaiting = { asked }
    )

    private fun pass(
        io: QueueIo,
        entries: List<ManifestEntry>,
        policy: QueuePolicy,
        perFileAcks: Boolean = true,
        freshAfterSeq: Int = Int.MAX_VALUE,
        pollEveryStep: Boolean = false
    ) = LiveSyncPass(
        io, entries, LiveSyncSession(),
        PreviewPolicy().apply { anyFile = policy is CatalogQueuePolicy },
        freshAfterSeq, clock,
        pollIntervalNanos = if (pollEveryStep) 0L else Long.MAX_VALUE,
        perFileAcks = perFileAcks,
        policy = policy
    )

    /** The queue after the camera's ON: the card's older pair, then a new pair. */
    private fun queue() = listOf(entry(1, 1), entry(2, 1, "JPG", 9 * MB), entry(3, 5), entry(4, 5, "JPG", 9 * MB))

    @Test
    fun previewsOnlyNewPhotosGetAPreviewAndNothingIsDownloaded() {
        // The defaults: previews, new photos only.
        val io = io()
        val outcome = pass(io, queue(), policy(SyncModes())).run()

        assertEquals(LiveSyncPass.Outcome.DONE, outcome)
        // One preview for the new pair (its newest file first), then every
        // entry acked without a download, new photos first, so the queue
        // frees its slots for new shots.
        assertEquals(listOf("preview 4", "skip 3", "skip 4", "skip 1", "skip 2"), io.calls)
        val v = io.views.last()
        assertEquals("nothing counts as coming", 0, v.filesTotal)
        assertTrue("no tile: the card's photos show from the ledger", v.items.isEmpty())
    }

    @Test
    fun aPairWithAPreviewAlreadyIsNotAskedAgain() {
        withPreview.add("100MSDCF/DSC00005")
        val io = io()
        pass(io, queue(), policy(SyncModes())).run()
        assertFalse(io.calls.any { it.startsWith("preview") })
    }

    @Test
    fun fullFilesNewOnlyDownloadsNewPhotosFirstAndSkipsTheBaseline() {
        val io = io()
        pass(io, queue(), policy(SyncModes(FetchMode.FULL, CardScope.NEW_ONLY, instantPreview = false))).run()

        // New photos jump the backlog (per-file acks); the card's older ones are only acked.
        assertEquals(listOf("full 3", "ack 3", "full 4", "ack 4", "skip 1", "skip 2"), io.calls)
    }

    @Test
    fun fullFilesWholeCardDownloadsEverythingNewFirst() {
        val io = io()
        pass(io, queue(), policy(SyncModes(FetchMode.FULL, CardScope.WHOLE_CARD, instantPreview = false))).run()
        assertEquals(listOf("full 3", "ack 3", "full 4", "ack 4", "full 1", "ack 1", "full 2", "ack 2"), io.calls)
    }

    @Test
    fun pauseHoldsTheBacklogWhileNewPhotosStillCome() {
        paused = true
        val io = io().apply { polls.add(listOf(entry(5, 6))) }
        pass(
            io, queue(), policy(SyncModes(FetchMode.FULL, CardScope.WHOLE_CARD, instantPreview = false)),
            pollEveryStep = true
        ).run()

        // New photos, the one shot during the pass too; the older pair waits.
        assertEquals(listOf("full 3", "ack 3", "full 4", "ack 4", "full 5", "ack 5"), io.calls)
        assertFalse(io.calls.contains("full 1"))
        assertEquals("the older pair still waits", 2, io.views.last().filesTotal - io.views.last().filesDone)
    }

    @Test
    fun pauseStillFreesQueueSlotsOfFilesNotWanted() {
        paused = true
        val io = io()
        pass(io, queue(), policy(SyncModes(FetchMode.FULL, CardScope.NEW_ONLY, instantPreview = false))).run()
        assertEquals(listOf("full 3", "ack 3", "full 4", "ack 4", "skip 1", "skip 2"), io.calls)
    }

    @Test
    fun filesAskedForOnTheCardEndTheQueuePassBetweenSteps() {
        asked = true
        val io = io()
        assertEquals(LiveSyncPass.Outcome.YIELDED, pass(io, queue(), policy(SyncModes())).run())
        assertTrue(io.calls.isEmpty())
    }

    @Test
    fun aFileAskedForOnTheCardComesThroughTheQueueWhenItIsThere() {
        rows["100MSDCF/DSC00001.ARW"] = CardRow("100MSDCF", "DSC00001.ARW", 24 * MB, baseline = true, requestedMs = 3L)
        val io = io()
        pass(io, queue(), policy(SyncModes())).run()
        assertTrue(io.calls.containsAll(listOf("full 1", "ack 1")))
        assertFalse(io.calls.contains("skip 1"))
    }

    @Test
    fun withoutACatalogEveryFileComesAsBefore() {
        // An older WiFiSync: the default policy, the sync it had.
        val io = io()
        pass(io, queue(), QueuePolicy.DEFAULT, perFileAcks = false).run()
        assertEquals(
            listOf("preview 3", "preview 1", "full 1", "ack 1", "full 2", "ack 2", "full 3", "ack 3", "full 4", "ack 4"),
            io.calls
        )
    }

    @Test
    fun withoutACatalogPauseHoldsTheBacklogUntilResume() {
        val pausable = object : QueuePolicy {
            override fun backlogPaused() = paused
        }
        paused = true
        val io = io()
        assertEquals(LiveSyncPass.Outcome.DONE, pass(io, queue(), pausable, perFileAcks = false).run())
        assertTrue("nothing of the backlog moves", io.calls.isEmpty())

        paused = false
        pass(io, queue(), pausable, perFileAcks = false).run()
        assertEquals(listOf("full 1", "ack 1", "full 2", "ack 2", "full 3", "ack 3", "full 4", "ack 4"), io.calls.filter { !it.startsWith("preview") })
    }
}
