package com.bionz.looklab

import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

private const val MB = 1024L * 1024L

private fun cardRow(n: Int, ext: String = "ARW", baseline: Boolean = true, size: Long = 24 * MB) =
    CardRow("100MSDCF", "DSC%05d.$ext".format(n), size, ext = ext, baseline = baseline)

private fun key(n: Int, ext: String = "ARW") = "100MSDCF/DSC%05d.$ext".format(n)

/**
 * The card as the ledger keeps it, and a camera that serves it, in memory. A
 * transfer writes into a partial file kept between attempts (a resumed one is
 * "full K from X") and records the file once it is whole.
 */
private class MemoryCatalogIo(rows: List<CardRow>) : CatalogIo {
    val rows = LinkedHashMap<String, CardRow>().apply { for (r in rows) put(r.rowKey, r) }
    val calls = ArrayList<String>()
    val views = ArrayList<CardSyncView>()
    val logs = ArrayList<String>()
    val previewAnswers = HashMap<String, PreviewFetch>()
    val parts = HashMap<String, Long>()

    /** Times each file was saved to the phone: once, never twice. */
    val saved = HashMap<String, Int>()

    /** Answers of the /status checks between steps, in order; false once they run out. */
    val arrivals = ArrayDeque<Boolean?>()

    /** The link drops during these files' first attempt, after their first chunk. */
    val dropOnce = HashSet<String>()

    /** /cfile of these keys answers this HTTP code. */
    val refused = HashMap<String, Int>()
    var asked = false
    var running = true

    /** Runs after each chunk of a download (key, bytes on the phone). */
    var afterChunk: (String, Long) -> Unit = { _, _ -> }

    fun row(key: String) = rows.values.first { it.key == key }

    fun ask(vararg keys: String, at: Long = 1L) {
        for (k in keys) {
            val r = row(k)
            rows[r.rowKey] = r.copy(requestedMs = at)
        }
        asked = true
    }

    override fun loadRows() = rows.values.toList()

    override fun fetchPreview(row: CardRow): PreviewFetch {
        calls.add("preview ${row.key}")
        return previewAnswers[row.key] ?: PreviewFetch.Jpeg(byteArrayOf(-1, -40, 1))
    }

    override fun onPreview(row: CardRow, jpeg: ByteArray) {
        rows[row.rowKey] = rows.getValue(row.rowKey).copy(preview = CardRow.PREVIEW_FETCHED)
    }

    override fun noPreview(row: CardRow) {
        rows[row.rowKey] = rows.getValue(row.rowKey).copy(preview = CardRow.PREVIEW_UNAVAILABLE)
    }

    override fun keptBytes(row: CardRow) = parts[row.key] ?: 0L

    override fun transfer(row: CardRow, control: TransferControl): TransferEnd {
        refused[row.key]?.let {
            calls.add("refused ${row.key}")
            throw CameraHttpException("/cfile/${row.key} HTTP $it", it)
        }
        if (!control.mayResume) parts.remove(row.key)
        val from = parts[row.key] ?: 0L
        calls.add(if (from > 0L) "full ${row.key} from $from" else "full ${row.key}")
        var at = from
        while (at < row.sizeBytes) {
            at = minOf(row.sizeBytes, at + row.sizeBytes / 2)
            parts[row.key] = at
            control.progress(at)
            if (dropOnce.remove(row.key)) throw IOException("Wi-Fi dropped")
            afterChunk(row.key, at)
        }
        parts.remove(row.key)
        saved[row.key] = (saved[row.key] ?: 0) + 1
        rows[row.rowKey] = rows.getValue(row.rowKey).copy(downloaded = true, requestedMs = 0L)
        return TransferEnd.Done(DownloadResult(row.sizeBytes, "00000000", from))
    }

    override fun newArrivals(): Boolean? {
        calls.add("status")
        return if (arrivals.isEmpty()) false else arrivals.removeFirst()
    }

    override fun requestsChanged() = asked.also { asked = false }

    override fun keepGoing() = running

    override fun publish(view: CardSyncView) {
        views.add(view)
    }

    override fun log(message: String) {
        logs.add(message)
    }

    fun steps() = calls.filter { it != "status" }
}

class CatalogPassTest {
    private var now = 0L
    private val clock: () -> Long = { now += 1_000_000L; now }
    private var paused = false

    private fun pass(
        io: MemoryCatalogIo,
        modes: SyncModes,
        queueDrained: Boolean = true,
        pollEveryStep: Boolean = false,
        unreadable: UnreadableFiles = UnreadableFiles()
    ) = CatalogPass(
        io = io,
        planner = CatalogPlanner(modes, { paused }) { unreadable.isWaiting(it.key, now) },
        queueDrained = queueDrained,
        paused = { paused },
        nanoTime = clock,
        pollIntervalNanos = if (pollEveryStep) 0L else Long.MAX_VALUE,
        unreadable = unreadable
    )

    private val full = SyncModes(FetchMode.FULL, CardScope.WHOLE_CARD)
    private val fullNew = SyncModes(FetchMode.FULL, CardScope.NEW_ONLY)
    private val previewsAll = SyncModes(FetchMode.PREVIEWS, CardScope.WHOLE_CARD)
    private val previewsNew = SyncModes() // the defaults

    /** A RAW+JPG pair and a JPG on the card at first contact, one RAW shot since. */
    private fun card() = listOf(
        cardRow(1), cardRow(1, "JPG", size = 9 * MB), cardRow(2, "JPG", size = 9 * MB),
        cardRow(3, baseline = false)
    )

    @Test
    fun profile1WholeCardOnceThenTheSyncIsDoneByItself() {
        val io = MemoryCatalogIo(card())

        assertEquals(CatalogPass.Outcome.DONE, pass(io, full).run())

        assertEquals(
            listOf(
                // Previews first, newest photo first, one per photo (the RAW's for a pair)...
                "preview ${key(3)}", "preview ${key(2, "JPG")}", "preview ${key(1)}",
                // ...then every full file, oldest first.
                "full ${key(1)}", "full ${key(1, "JPG")}", "full ${key(2, "JPG")}", "full ${key(3)}"
            ),
            io.steps()
        )
        assertTrue(io.saved.values.all { it == 1 })
        val last = io.views.last()
        assertEquals(0, last.filesLeft)
        assertEquals(4, last.filesDone)
        // Nothing left: a later pass has nothing to do.
        io.calls.clear()
        assertEquals(CatalogPass.Outcome.DONE, pass(io, full).run())
        assertTrue(io.steps().isEmpty())
    }

    @Test
    fun profile2NewPhotosOnlyAndTheQueueGoesFirst() {
        val rows = card() + cardRow(4, baseline = false)
        val io = MemoryCatalogIo(rows).apply {
            arrivals.addAll(listOf(false, false, true))
        }

        val outcome = pass(io, fullNew.copy(instantPreview = false), pollEveryStep = true).run()

        // New photos come (oldest first); a new shot in the queue ends the pass
        // so it goes before the rest; the card's older photos are never fetched.
        assertEquals(CatalogPass.Outcome.NEW_ARRIVALS, outcome)
        assertEquals(listOf("status", "full ${key(3)}", "status", "full ${key(4)}", "status"), io.calls)
        assertFalse(io.row(key(1)).downloaded)
        assertFalse(io.row(key(2, "JPG")).downloaded)
    }

    @Test
    fun profile2WaitsWhileTheQueueStillHasNewPhotos() {
        val io = MemoryCatalogIo(card())
        // The live pass gave way to files asked for: only those may come now.
        io.ask(key(2, "JPG"))
        assertEquals(CatalogPass.Outcome.DONE, pass(io, fullNew, queueDrained = false).run())
        assertEquals(listOf("full ${key(2, "JPG")}"), io.steps())
    }

    @Test
    fun profile3PauseStopsTheBacklogAfterTheFileInFlight() {
        val io = MemoryCatalogIo(card()).apply {
            // Pause pressed while the first file arrives.
            afterChunk = { k, _ -> if (k == key(1)) paused = true }
        }

        assertEquals(CatalogPass.Outcome.DONE, pass(io, full.copy(instantPreview = false)).run())

        assertEquals("the file in flight ends, nothing after it", listOf("full ${key(1)}"), io.steps())
        assertEquals(1, io.saved[key(1)])
        assertTrue(io.views.last().paused)
        assertEquals("what waits is still counted", 3, io.views.last().filesLeft)

        // Paused, a photo asked for still comes; the backlog does not.
        io.calls.clear()
        io.ask(key(3))
        assertEquals(CatalogPass.Outcome.DONE, pass(io, full.copy(instantPreview = false)).run())
        assertEquals(listOf("full ${key(3)}"), io.steps())

        // Resume: the backlog goes on where it was.
        paused = false
        io.calls.clear()
        assertEquals(CatalogPass.Outcome.DONE, pass(io, full.copy(instantPreview = false)).run())
        assertEquals(listOf("full ${key(1, "JPG")}", "full ${key(2, "JPG")}"), io.steps())
        assertTrue(io.saved.values.all { it == 1 })
    }

    @Test
    fun profile4PreviewsOfTheWholeCardAndAFileOnlyWhenAsked() {
        val io = MemoryCatalogIo(card()).apply {
            // This RAW has no preview: its JPG's is asked instead.
            previewAnswers[key(1)] = PreviewFetch.NotAvailable
        }

        assertEquals(CatalogPass.Outcome.DONE, pass(io, previewsAll).run())

        assertEquals(
            listOf("preview ${key(3)}", "preview ${key(2, "JPG")}", "preview ${key(1)}", "preview ${key(1, "JPG")}"),
            io.steps()
        )
        assertTrue("no full file by itself", io.saved.isEmpty())
        assertEquals(CardRow.PREVIEW_UNAVAILABLE, io.row(key(1)).preview)

        // Tap the pair, "both": the two files come, nothing else.
        io.calls.clear()
        io.ask(key(1), key(1, "JPG"))
        assertEquals(CatalogPass.Outcome.DONE, pass(io, previewsAll).run())
        assertEquals(listOf("full ${key(1)}", "full ${key(1, "JPG")}"), io.steps())
        assertFalse(io.row(key(3)).downloaded)
    }

    @Test
    fun byDefaultOnlyTheNewPhotosGetAPreview() {
        val io = MemoryCatalogIo(card())
        assertEquals(CatalogPass.Outcome.DONE, pass(io, previewsNew).run())
        assertEquals(listOf("preview ${key(3)}"), io.steps())
    }

    @Test
    fun aPreviewEvictedFromTheCacheIsNotFetchedAgainByItself() {
        // Fetched once, since dropped from the capped cache: shown again only when asked.
        val io = MemoryCatalogIo(listOf(cardRow(3, baseline = false).copy(preview = CardRow.PREVIEW_FETCHED)))
        assertEquals(CatalogPass.Outcome.DONE, pass(io, previewsAll).run())
        assertTrue(io.steps().isEmpty())
    }

    @Test
    fun aDroppedLinkResumesTheFileWithoutADuplicate() {
        val io = MemoryCatalogIo(card()).apply { dropOnce.add(key(3)) }
        val modes = fullNew.copy(instantPreview = false)
        try {
            pass(io, modes).run()
            fail("the link dropped")
        } catch (_: IOException) {
        }
        assertEquals(12 * MB, io.parts[key(3)])

        // The sync loop connects again; a new pass resumes the file.
        io.calls.clear()
        assertEquals(CatalogPass.Outcome.DONE, pass(io, modes).run())
        assertEquals(listOf("full ${key(3)} from ${12 * MB}"), io.steps())
        assertEquals(1, io.saved[key(3)])
        assertTrue(io.row(key(3)).downloaded)
    }

    @Test
    fun aRestartPicksUpTheFilesAskedFor() {
        // The phone restarted: the request was kept in the ledger, and comes first.
        val rows = card().map { if (it.key == key(2, "JPG")) it.copy(requestedMs = 5L) else it }
        val io = MemoryCatalogIo(rows)
        assertEquals(CatalogPass.Outcome.DONE, pass(io, previewsNew).run())
        assertEquals(listOf("full ${key(2, "JPG")}", "preview ${key(3)}"), io.steps())
    }

    @Test
    fun filesAskedForDuringThePassComeNext() {
        val io = MemoryCatalogIo(card()).apply {
            afterChunk = { k, at -> if (k == key(1) && at == 24 * MB) ask(key(2, "JPG"), at = 9L) }
        }
        pass(io, full.copy(instantPreview = false)).run()
        assertEquals(
            listOf("full ${key(1)}", "full ${key(2, "JPG")}", "full ${key(1, "JPG")}", "full ${key(3)}"),
            io.steps()
        )
    }

    @Test
    fun aFileTheCameraRefusesIsSetAsideWhileTheOthersCome() {
        val io = MemoryCatalogIo(card()).apply { refused[key(1)] = 503 }
        assertEquals(CatalogPass.Outcome.DONE, pass(io, full.copy(instantPreview = false)).run())
        assertEquals(
            listOf("refused ${key(1)}", "full ${key(1, "JPG")}", "full ${key(2, "JPG")}", "full ${key(3)}"),
            io.steps()
        )
        assertFalse(io.row(key(1)).downloaded)
    }

    @Test
    fun aNewCameraSessionEndsThePass() {
        val io = MemoryCatalogIo(card()).apply { arrivals.add(null) }
        assertEquals(CatalogPass.Outcome.CAMERA_RESTARTED, pass(io, full, pollEveryStep = true).run())
        assertTrue(io.steps().isEmpty())
    }

    @Test
    fun stopEndsThePassBetweenFiles() {
        val io = MemoryCatalogIo(card()).apply {
            afterChunk = { k, _ -> if (k == key(1)) running = false }
        }
        assertEquals(CatalogPass.Outcome.STOPPED, pass(io, full.copy(instantPreview = false)).run())
        assertEquals(listOf("full ${key(1)}"), io.steps())
        assertEquals(1, io.saved[key(1)])
    }

    @Test
    fun theViewCountsTheBytesAndFilesLeft() {
        val io = MemoryCatalogIo(card())
        io.ask(key(2, "JPG"))
        val p = pass(io, full.copy(instantPreview = false))
        io.running = false
        p.run()
        val v = io.views.last()
        assertEquals(4, v.filesLeft)
        assertEquals(1, v.askedLeft)
        assertEquals((24 + 9 + 9 + 24) * MB, v.bytesLeft)
    }
}
