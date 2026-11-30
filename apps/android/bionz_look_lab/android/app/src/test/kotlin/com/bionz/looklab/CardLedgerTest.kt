package com.bionz.looklab

import android.content.Context
import java.io.File
import java.nio.file.Files
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class CardLedgerTest {
    private lateinit var context: Context
    private lateinit var ledger: CardLedger
    private val cam = "a6400test"

    @Before
    fun setUp() {
        context = RuntimeEnvironment.getApplication()
        context.deleteDatabase("bionz_card_ledger.db")
        ledger = CardLedger(context)
    }

    @After
    fun tearDown() {
        ledger.close()
        context.deleteDatabase("bionz_card_ledger.db")
    }

    private fun e(n: Int, ext: String = "ARW", size: Long = 1000L) =
        CardEntry("100MSDCF", "DSC%05d.$ext".format(n), ext, size, date = 100L + n)

    private fun readCard(vararg entries: CardEntry, onPhone: (CardEntry) -> Boolean = { false }) {
        ledger.noteContact(cam, 1L)
        ledger.merge(cam, entries.toList(), 1L, onPhone)
        ledger.finishScan(cam, entries.mapTo(HashSet()) { CardLedger.rowKey(it.folder, it.name, it.sizeBytes) })
    }

    @Test
    fun theFirstReadOfTheCardIsTheBaselineAndLaterPhotosAreNew() {
        assertFalse(ledger.baselineDone(cam))
        readCard(e(1), e(2))
        assertTrue(ledger.baselineDone(cam))

        // A shot taken since: listed by the queue, then by the next read.
        val shot = ledger.noteQueued(cam, ManifestEntry(9, "DSC00003.ARW", "ARW", 1000L, 0L, "", "100MSDCF"), 2L) { false }
        readCard(e(1), e(2), e(3))

        val rows = ledger.rows(cam).associateBy { it.name }
        assertTrue(rows.getValue("DSC00001.ARW").baseline)
        assertTrue(rows.getValue("DSC00002.ARW").baseline)
        assertFalse("new", shot.baseline)
        assertFalse("still new after the next read", rows.getValue("DSC00003.ARW").baseline)
        assertEquals(103L, rows.getValue("DSC00003.ARW").date)
    }

    @Test
    fun aFormattedCardStartingAgainAtTheSameNameIsAnotherFile() {
        readCard(e(1, size = 1000L))
        // Same folder and name, another size: another photo, and a new one.
        readCard(e(1, size = 2222L))
        val rows = ledger.rows(cam)
        assertEquals(2, rows.size)
        val old = rows.first { it.sizeBytes == 1000L }
        val fresh = rows.first { it.sizeBytes == 2222L }
        assertFalse("no longer on the card", old.onCard)
        assertTrue(fresh.onCard)
        assertFalse(fresh.baseline)
    }

    @Test
    fun aReadThatMetASuspiciousPageMarksNothingGone() {
        readCard(e(1), e(2))
        ledger.noteContact(cam, 1L)
        ledger.finishScan(cam, setOf(CardLedger.rowKey("100MSDCF", "DSC00001.ARW", 1000L)), markGone = false)
        assertTrue(ledger.rows(cam).all { it.onCard })
    }

    @Test
    fun aPhotoAlreadyOnThePhoneIsNeverFetchedAgain() {
        readCard(e(1), e(2)) { it.name == "DSC00002.ARW" }
        val rows = ledger.rows(cam).associateBy { it.name }
        assertFalse(rows.getValue("DSC00001.ARW").downloaded)
        assertTrue(rows.getValue("DSC00002.ARW").downloaded)
    }

    @Test
    fun requestsAreKeptUntilTheFileIsOnThePhone() {
        readCard(e(1), e(1, "JPG"), e(2))
        assertEquals(2, ledger.request(cam, listOf("100MSDCF/DSC00001.ARW", "100MSDCF/DSC00001.JPG"), 50L))

        // Read again after a restart: still asked for.
        ledger.close()
        ledger = CardLedger(context)
        val asked = ledger.rows(cam).filter { it.requestedMs > 0L }.map { it.name }
        assertEquals(listOf("DSC00001.ARW", "DSC00001.JPG"), asked)

        ledger.setDownloaded(cam, ledger.rows(cam).first { it.name == "DSC00001.ARW" })
        val raw = ledger.rows(cam).first { it.name == "DSC00001.ARW" }
        assertTrue(raw.downloaded)
        assertEquals(0L, raw.requestedMs)
        assertEquals(0, ledger.request(cam, listOf("100MSDCF/DSC00001.ARW"), 60L))
        assertEquals(1, ledger.cancelRequests(cam))
    }

    @Test
    fun previewAckAndVersionAreKept() {
        readCard(e(1))
        val v = CardLedger.version()
        val row = ledger.rows(cam).single()
        ledger.setPreview(cam, row, CardRow.PREVIEW_FETCHED)
        ledger.setAcked(cam, row)
        val after = ledger.rows(cam).single()
        assertEquals(CardRow.PREVIEW_FETCHED, after.preview)
        assertTrue(after.acked)
        assertTrue(CardLedger.version() > v)
        assertNull(ledger.find(cam, "100MSDCF", "DSC00001.ARW", 1L))
        assertEquals(row.key, ledger.find(cam, "", "DSC00001.ARW", 1000L)?.key)
    }

    @Test
    fun theCardsOfTwoCamerasStayApart() {
        readCard(e(1))
        ledger.noteContact("other", 1L)
        ledger.merge("other", listOf(e(1)), 1L) { false }
        assertTrue(ledger.rows("other").single().baseline)
        ledger.request("other", listOf("100MSDCF/DSC00001.ARW"), 5L)
        assertEquals(0L, ledger.rows(cam).single().requestedMs)
    }
}

class CardPreviewCacheTest {
    private fun dir(): File = Files.createTempDirectory("previews").toFile()

    @Test
    fun pastItsCapTheOldestPreviewsGoFirst() {
        val root = dir()
        var cap = 2500L
        val cache = CardPreviewCache(root) { cap }
        cache.put("cam", "100MSDCF", "DSC00001.ARW", ByteArray(1000))
        Thread.sleep(5)
        cache.put("cam", "100MSDCF", "DSC00002.ARW", ByteArray(1000))
        Thread.sleep(5)
        val evicted = cache.put("cam", "100MSDCF", "DSC00003.ARW", ByteArray(1000))

        assertEquals(listOf("DSC00001.ARW.jpg"), evicted.map { it.name })
        assertFalse(cache.has("cam", "100MSDCF", "DSC00001.ARW"))
        assertTrue(cache.has("cam", "100MSDCF", "DSC00003.ARW"))
        assertEquals(2000L, cache.totalBytes())

        // A smaller cap (Settings): trimmed at once, the newest always kept.
        cap = 10L
        cache.trim(cap)
        assertTrue(cache.has("cam", "100MSDCF", "DSC00003.ARW"))
        assertEquals(1000L, cache.totalBytes())
    }

    @Test
    fun theCacheIsKeptAcrossRestartsAndSizedFromDisk() {
        val root = dir()
        CardPreviewCache(root) { Long.MAX_VALUE }.put("cam", "100MSDCF", "DSC00001.ARW", ByteArray(700))
        val again = CardPreviewCache(root) { Long.MAX_VALUE }
        assertTrue(again.has("cam", "100MSDCF", "DSC00001.ARW"))
        assertEquals(700L, again.totalBytes())
    }

    @Test
    fun namesFromTheCameraCannotLeaveTheCache() {
        val root = dir()
        val cache = CardPreviewCache(root) { Long.MAX_VALUE }
        val f = cache.fileFor("../x", "..", "../../y")
        assertTrue(f.canonicalPath.startsWith(root.canonicalPath))
    }

    @Test
    fun theMeasuredSpeedFollowsRecentDownloads() {
        var kept = 0.0
        val meter = ThroughputMeter({ kept }, { kept = it })
        meter.note(10_000_000L, 1_000_000_000L)
        assertEquals(10_000_000.0, meter.bytesPerSec, 1.0)
        meter.note(20_000_000L, 1_000_000_000L)
        assertEquals(13_000_000.0, meter.bytesPerSec, 1.0)
        meter.note(1L, 1L) // too short to tell
        assertEquals(13_000_000.0, meter.bytesPerSec, 1.0)
        assertEquals(8L, ThroughputMeter.seconds(100_000_000L, 13_000_000.0))
        assertNull(ThroughputMeter.seconds(100L, 0.0))
    }
}
