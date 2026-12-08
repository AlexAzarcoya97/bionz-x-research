package com.bionz.looklab.mods

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

/**
 * The Senser / Jiritsu RAM-launch transport ([SonySenser.kt]) against a scripted
 * fake pipe, byte for byte with run_a7m3_ram_test.py and pmca.usb.sony: the auth
 * handshake (including the SHA-256 challenge material), the Senser packet header,
 * the Jiritsu SET_FILE2 framing, the guaranteed cleanup, the write gate, and the
 * execute_ram_launch orchestration (Mass Storage -> service re-enumeration). No
 * camera and no Android USB APIs are involved.
 */
class SonySenserTest {

    // ---- scripted fakes -----------------------------------------------------

    /** A [SenserPipe] that records writes and serves reads from a canned stream. */
    private class FakeSenserPipe(private val productId: Int, inbound: ByteArray) : SenserPipe {
        val writes = mutableListOf<ByteArray>()
        val controls = mutableListOf<Triple<Int, Int, Int>>()
        private val input = inbound
        private var pos = 0

        override fun write(data: ByteArray) { writes.add(data.copyOf()) }

        override fun read(length: Int): ByteArray {
            val n = minOf(length, input.size - pos)
            if (n <= 0) return ByteArray(0)
            val out = input.copyOfRange(pos, pos + n)
            pos += n
            return out
        }

        override fun controlOut(request: Int, value: Int, index: Int) {
            controls.add(Triple(request, value, index))
        }

        override fun productId(): Int = productId
    }

    // ---- reply builders (the camera's side) --------------------------------

    private fun authReply(ret: Int, data: ByteArray = ByteArray(SenserAuth.DATA_SIZE)): ByteArray {
        val field = ByteArray(SenserAuth.DATA_SIZE)
        System.arraycopy(data, 0, field, 0, minOf(data.size, field.size))
        // The transport reads ret = (~cmd & 0xffff) - salt, salt = 0 -> cmd = ~ret & 0xffff.
        return ByteBuffer.allocate(SenserAuth.PACKET_SIZE).order(ByteOrder.BIG_ENDIAN)
            .putShort((ret.inv() and 0xFFFF).toShort()).putShort(0).put(field).array()
    }

    private fun senserReply(response: Int, body: ByteArray, sequence: Int): ByteArray =
        SenserDevice.packHeader(body.size.toLong(), pFunc = 0, sequence = sequence, response = response) + body

    /** A Jiritsu reply body: little-endian status word + optional payload. */
    private fun jiritsuBody(status: Long, payload: ByteArray = ByteArray(0)): ByteArray =
        ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(status.toInt()).array() + payload

    /** The seven auth replies for a full 3-round + finish handshake, all answering [ret]. */
    private fun authStream(ret: Int, round1Data: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        repeat(3) { out.write(authReply(ret, round1Data)); out.write(authReply(4)) }
        out.write(authReply(6, byteArrayOf(1)))
        return out.toByteArray()
    }

    /** Six OK Jiritsu replies (mount, set-path, set-file2, set-path, delete, unmount). */
    private fun jiritsuOkStream(startSequence: Int = 1): ByteArray {
        val out = ByteArrayOutputStream()
        for (seq in startSequence until startSequence + 6) out.write(senserReply(0, jiritsuBody(0), seq))
        return out.toByteArray()
    }

    private fun decodeSenserBody(write: ByteArray): ByteArray =
        write.copyOfRange(SenserDevice.HEADER_SIZE, write.size)

    private fun sha256(data: ByteArray) = MessageDigest.getInstance("SHA-256").digest(data)

    private val libJit = ByteArray(21212) { ((it * 7 + 3) and 0xFF).toByte() }

    // ---- tests --------------------------------------------------------------

    @Test
    fun senserHeaderPacksLittleEndian() {
        val h = SenserDevice.packHeader(size = 0x1234L, pFunc = 0x40, sequence = 7, response = 0)
        assertArrayEquals(byteArrayOf(0x34, 0x12, 0, 0, 0x40, 0, 7, 0, 0, 0, 0, 0), h)
        val back = SenserDevice.unpackHeader(h + ByteArray(4))
        assertEquals(0x1234L, back.size)
        assertEquals(0x40, back.pFunc)
        assertEquals(7, back.sequence)
    }

    @Test
    fun authInvertsCommandAndPadsToFiveHundredSixteen() {
        val pipe = FakeSenserPipe(SenserPids.SERVICE, authStream(8, ByteArray(SenserAuth.DATA_SIZE) { 0x5A }))
        SenserAuth(pipe).authenticate()
        // First write is the cmd-1 challenge request.
        val first = pipe.writes.first()
        assertEquals(SenserAuth.PACKET_SIZE, first.size)
        val cmd = ByteBuffer.wrap(first).order(ByteOrder.BIG_ENDIAN).short.toInt() and 0xFFFF
        assertEquals(0x1.inv() and 0xFFFF, cmd) // 0xfffe
    }

    @Test
    fun serviceAuthHashesDataPlusRoundKeyWithSha256() {
        val round1 = ByteArray(SenserAuth.DATA_SIZE) { ((it xor 0x3C) and 0xFF).toByte() }
        val pipe = FakeSenserPipe(SenserPids.SERVICE, authStream(8, round1))
        SenserAuth(pipe).authenticate()

        // Writes are [c1,c3]*3 + [c5]; the three c3 packets carry 0x01 + SHA-256(round1 + key[i]).
        val c3Writes = listOf(pipe.writes[1], pipe.writes[3], pipe.writes[5])
        for (i in 0 until 3) {
            val data = c3Writes[i].copyOfRange(4, SenserAuth.PACKET_SIZE)
            assertEquals("round $i tag byte", 1, data[0].toInt())
            val got = data.copyOfRange(1, 1 + 32)
            val expected = sha256(round1 + SenserConstants.KEYS_SHA256[i])
            assertArrayEquals("round $i SHA-256(data+key[$i])", expected, got)
        }
        assertEquals("StartSenser + StopSenser", 0, pipe.controls.size) // authenticate() alone sends no control
    }

    @Test
    fun startAndStopSendTheVendorRequests() {
        val pipe = FakeSenserPipe(SenserPids.SERVICE, ByteArray(0))
        SenserAuth(pipe).start()
        SenserAuth(pipe).stop()
        assertEquals(Triple(1, 0x37FF, 0xD7AA), pipe.controls[0])
        assertEquals(Triple(1, 0xC800, 0x2855), pipe.controls[1])
    }

    @Test
    fun setFile2CarriesCategoryCommandAndFilePrefix() {
        val pipe = FakeSenserPipe(SenserPids.SERVICE, jiritsuOkStream())
        val events = mutableListOf<String>()
        val gated = mutableListOf<String>()
        val client = JiritsuClient(SenserDevice(pipe), JiritsuSession.WRITES, onCommand = { gated.add(it) })
        SenserRamLaunch.stageLibJit(client, libJit) { events.add(it) }

        // The third Senser write is SET_FILE2: <1001><4010> + 00 ff 00 + file.
        val body = decodeSenserBody(pipe.writes[2])
        val expectedPrefix = byteArrayOf(0x01, 0x10, 0x10, 0x40, 0x00, 0xFF.toByte(), 0x00)
        assertArrayEquals(expectedPrefix, body.copyOf(7))
        assertArrayEquals(libJit, body.copyOfRange(7, body.size))

        // pFunc 0x40 and sequence 3 on that packet.
        val header = SenserDevice.unpackHeader(pipe.writes[2])
        assertEquals(Jiritsu.PFUNC_ADJUST_CONTROL, header.pFunc)
        assertEquals(3, header.sequence)

        assertTrue("set_file2 ok event", "libjit_set_file2_ok" in events)
        assertTrue("delete event", "libjit_deleted" in events)
        assertTrue("unmount event", "unmounted" in events)
        assertEquals(
            listOf("jiritsu_4002", "jiritsu_400f", "jiritsu_4010", "jiritsu_400f", "jiritsu_4012", "jiritsu_4002"),
            gated,
        )
    }

    @Test
    fun cleanupRunsEvenWhenSetFile2Fails() {
        // mount ok(seq1), set_path ok(seq2), SET_FILE2 fails(seq3), then cleanup set_path/delete/unmount ok(4,5,6).
        val out = ByteArrayOutputStream()
        out.write(senserReply(0, jiritsuBody(0), 1))
        out.write(senserReply(0, jiritsuBody(0), 2))
        out.write(senserReply(0, jiritsuBody(0x1), 3)) // non-zero status
        out.write(senserReply(0, jiritsuBody(0), 4))
        out.write(senserReply(0, jiritsuBody(0), 5))
        out.write(senserReply(0, jiritsuBody(0), 6))
        val pipe = FakeSenserPipe(SenserPids.SERVICE, out.toByteArray())
        val events = mutableListOf<String>()
        val client = JiritsuClient(SenserDevice(pipe), JiritsuSession.WRITES)
        try {
            SenserRamLaunch.stageLibJit(client, libJit) { events.add(it) }
            fail("expected JiritsuStatusException")
        } catch (e: JiritsuStatusException) {
            assertEquals(Jiritsu.SET_FILE2, e.code)
            assertEquals(0x1L, e.status)
        }
        assertFalse("no success event on failure", "libjit_set_file2_ok" in events)
        assertTrue("delete still attempted", "libjit_deleted" in events)
        assertTrue("unmount still attempted", "unmounted" in events)
    }

    @Test
    fun gateRejectsReadOnlyAndUnknownCommands() {
        assertEquals("jiritsu_4002", JiritsuGate.admit(Jiritsu.MOUNT, JiritsuSession.WRITES))
        try {
            JiritsuGate.admit(Jiritsu.SET_FILE2, JiritsuSession.READ_ONLY)
            fail("read-only must be refused")
        } catch (_: NotImplementedInThisStep) {}
        try {
            JiritsuGate.admit(0x9999, JiritsuSession.WRITES)
            fail("unknown command must be refused")
        } catch (_: NotImplementedInThisStep) {}
    }

    @Test
    fun pidValidationMatchesTheHostRunner() {
        val launcher = SenserRamLauncher(object : SenserHost {
            override fun scanSonyPids() = emptySet<Int>()
            override fun openSenser(productId: Int) = throw IllegalStateException()
            override fun dispose(pipe: SenserPipe) {}
            override fun sleepMs(ms: Long) {}
        })
        assertEquals(SenserPids.SERVICE, launcher.validatePid(setOf(SenserPids.SERVICE, SenserPids.MASS_STORAGE)))
        assertEquals(SenserPids.MASS_STORAGE, launcher.validatePid(setOf(SenserPids.MASS_STORAGE)))
        for (pids in listOf(setOf(SenserPids.AUTO), setOf(0x0500), emptySet())) {
            try {
                launcher.validatePid(pids)
                fail("expected refusal for $pids")
            } catch (_: SenserTransportException) {}
        }
    }

    @Test
    fun fullRunReenumeratesThenStages() {
        // Entry device is Mass Storage (0C02): auth only. After entry auth, the bus shows 0336.
        val entryPipe = FakeSenserPipe(SenserPids.MASS_STORAGE, authStream(8, ByteArray(SenserAuth.DATA_SIZE)))
        val servicePipe = FakeSenserPipe(
            SenserPids.SERVICE,
            authStream(8, ByteArray(SenserAuth.DATA_SIZE)) + jiritsuOkStream(),
        )
        var scans = 0
        val opened = mutableListOf<Int>()
        val disposed = mutableListOf<Int>()
        val host = object : SenserHost {
            override fun scanSonyPids(): Set<Int> {
                scans += 1
                return if (scans == 1) setOf(SenserPids.MASS_STORAGE) else setOf(SenserPids.SERVICE)
            }
            override fun openSenser(productId: Int): SenserPipe {
                opened.add(productId)
                return if (productId == SenserPids.MASS_STORAGE) entryPipe else servicePipe
            }
            override fun dispose(pipe: SenserPipe) {
                disposed.add((pipe as FakeSenserPipe).productId())
            }
            override fun sleepMs(ms: Long) {}
        }
        val events = mutableListOf<String>()
        SenserRamLauncher(host, event = { events.add(it) }).run(libJit, pollSleepMs = 0L)

        assertEquals(listOf(SenserPids.MASS_STORAGE, SenserPids.SERVICE), opened)
        assertEquals(listOf(SenserPids.MASS_STORAGE, SenserPids.SERVICE), disposed)
        for (e in listOf("entry_auth_ok", "service_auth_ok", "libjit_set_file2_ok", "libjit_deleted", "unmounted", "service_stop_ok")) {
            assertTrue("missing event $e in $events", e in events)
        }
        // Both devices saw StartSenser; the service device also got StopSenser at teardown.
        assertTrue(entryPipe.controls.any { it == Triple(1, 0x37FF, 0xD7AA) })
        assertTrue(servicePipe.controls.any { it == Triple(1, 0xC800, 0x2855) })
    }
}
