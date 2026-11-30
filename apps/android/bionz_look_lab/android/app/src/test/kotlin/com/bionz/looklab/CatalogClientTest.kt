package com.bionz.looklab

import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.util.zip.CRC32
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** The camera's catalog routes through the real CameraHttpClient, against FakeCatalogCamera. */
class CatalogClientTest {

    private fun card(n: Int, size: Int = 3000): LinkedHashMap<String, ByteArray> {
        val out = LinkedHashMap<String, ByteArray>()
        for (i in 1..n) {
            out["100MSDCF/DSC%05d.ARW".format(i)] = ByteArray(size) { (it * 7 + i).toByte() }
        }
        return out
    }

    @Test
    fun statusSaysWhetherTheCameraHasACatalog() {
        FakeCatalogCamera(card(1)).use { cam ->
            assertTrue(cam.client().fetchStatus().catalog)
        }
        FakeCatalogCamera(card(1), catalog = false).use { cam ->
            assertFalse("an older WiFiSync: no catalog", cam.client().fetchStatus().catalog)
        }
    }

    @Test
    fun theWholeCatalogIsReadPageAfterPage() {
        FakeCatalogCamera(card(8), pageLimit = 3).use { cam ->
            cam.protectedKeys.add("100MSDCF/DSC00002.ARW")
            val all = ArrayList<CardEntry>()
            cam.client().fetchCatalogAll({ all.addAll(it) })

            assertEquals((1..8).map { "100MSDCF/DSC%05d.ARW".format(it) }, all.map { it.key })
            assertEquals(3000L, all[0].sizeBytes)
            assertEquals("ARW", all[0].ext)
            assertEquals(1_700_000_000L, all[0].date)
            assertEquals(true, all[1].protected)
            assertEquals(false, all[0].protected)
            // Three pages of three at most: the last page says there is no next one.
            val pages = cam.requests.filter { it.startsWith("GET /catalog") }
            assertEquals(3, pages.size)
            assertEquals("GET /catalog?limit=200", pages[0])
            assertEquals("GET /catalog?limit=200&after=100MSDCF/DSC00003.ARW", pages[1])
        }
    }

    @Test
    fun aCardPreviewIsAnAnswerNotAnError() {
        FakeCatalogCamera(card(2)).use { cam ->
            val jpeg = byteArrayOf(-1, -40, 1, 2, 3)
            cam.previews["100MSDCF/DSC00001.ARW"] = jpeg
            val client = cam.client()
            val got = client.fetchCardPreview("100MSDCF", "DSC00001.ARW")
            assertArrayEquals(jpeg, (got as PreviewFetch.Jpeg).bytes)
            assertEquals(PreviewFetch.NotAvailable, client.fetchCardPreview("100MSDCF", "DSC00002.ARW"))
        }
    }

    @Test
    fun aCardFileComesWholeAndVerified() {
        FakeCatalogCamera(card(1, size = 600_000)).use { cam ->
            val dir = Files.createTempDirectory("cfile").toFile()
            val part = File(dir, "DSC00001.ARW.part")
            val entry = ManifestEntry(0, "DSC00001.ARW", "ARW", 600_000L, 0L, "", "100MSDCF")
            val dl = cam.client().downloadCardFile(entry, part, { _, _ -> })!!

            val bytes = cam.files.getValue("100MSDCF/DSC00001.ARW")
            assertArrayEquals(bytes, part.readBytes())
            assertEquals("%08x".format(CRC32().apply { update(bytes) }.value), dl.crc32Hex)
            assertEquals(0L, dl.resumedFromBytes)
            assertEquals("GET /cfile/100MSDCF/DSC00001.ARW", cam.requests.last())
        }
    }

    @Test
    fun aDroppedCardFileResumesWhereItStopped() {
        FakeCatalogCamera(card(1, size = 600_000)).use { cam ->
            val key = "100MSDCF/DSC00001.ARW"
            cam.dropAfter[key] = 250_000
            val dir = Files.createTempDirectory("cfile").toFile()
            val part = File(dir, "DSC00001.ARW.part")
            val entry = ManifestEntry(0, "DSC00001.ARW", "ARW", 600_000L, 0L, "", "100MSDCF")
            val client = cam.client()
            try {
                client.downloadCardFile(entry, part, { _, _ -> })
                fail("the link dropped")
            } catch (_: IOException) {
            }
            val kept = part.length()
            assertTrue("bytes kept: $kept", kept in 1..250_000)

            val dl = client.downloadCardFile(entry, part, { _, _ -> })!!
            assertEquals(kept, dl.resumedFromBytes)
            assertArrayEquals(cam.files.getValue(key), part.readBytes())
            assertTrue(cam.requests.last(), cam.requests.last().startsWith("GET /cfile/$key"))
        }
    }

    @Test
    fun onlyDcfFoldersAndNamesAreEverSent() {
        val client = CameraHttpClient("127.0.0.1", 9, requireBoundNetwork = false) { null }
        for ((folder, name) in listOf(
            ".." to "DSC00001.ARW",
            "100MSDCF" to "../../etc",
            "100MSDCF/.." to "DSC00001.ARW",
            "" to "DSC00001.ARW",
            "100MSDCF" to "DSC00001.ARW/..",
            "100MSDCF" to "A%2F.ARW"
        )) {
            try {
                client.fetchCardPreview(folder, name)
                fail("refused before any request: $folder/$name")
            } catch (_: IllegalArgumentException) {
            }
        }
        try {
            client.fetchCatalogPage("../DSC00001.ARW")
            fail("a catalog key is a card file")
        } catch (_: IllegalArgumentException) {
        }
    }

    @Test
    fun catalogPagesOfOtherShapesAreRead() {
        // "entries" and "mtime", no "next" (the last file is the key), "done".
        val page = CatalogFormat.page(
            """{"entries":[{"folder":"101MSDCF","name":"DSC00009.JPG","size":5,"mtime":12}],"done":false}"""
        )
        assertEquals(listOf("101MSDCF/DSC00009.JPG"), page.entries.map { it.key })
        assertEquals("JPG", page.entries[0].ext)
        assertEquals(12L, page.entries[0].date)
        assertNull("not said", page.entries[0].protected)
        assertEquals("101MSDCF/DSC00009.JPG", page.next)

        val last = CatalogFormat.page("""{"files":[{"folder":"101MSDCF","name":"DSC00010.JPG","size":5}],"done":true}""")
        assertNull(last.next)
        assertNull(CatalogFormat.page("""{"files":[]}""").next)

        // A name that is not a DCF name is never kept (it could not be asked for safely).
        val odd = CatalogFormat.page("""{"files":[{"folder":"100MSDCF","name":"../x","size":5}],"next":null}""")
        assertTrue(odd.entries.isEmpty())
    }
}
