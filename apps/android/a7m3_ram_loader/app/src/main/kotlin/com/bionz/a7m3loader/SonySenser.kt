package com.bionz.a7m3loader

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

/**
 * Local copies of the helpers this transport used from other bionz_look_lab
 * files, so a7m3_ram_loader has no dependency on that app.
 */
internal fun String.unhex(): ByteArray = ByteArray(length / 2) { substring(it * 2, it * 2 + 2).toInt(16).toByte() }
internal fun ByteArray.hex(): String = joinToString("") { "%02x".format(it.toInt() and 0xFF) }

/** A command the current step / session does not allow (same meaning as in bionz_look_lab). */
class NotImplementedInThisStep(reason: String) : RuntimeException(reason)

/**
 * Service-mode (Senser / Jiritsu) transport: the RAM-only mod launch route for
 * bodies whose bootstrap mode is "jiritsu_ram_only" (ILCE-7M3 FW 4.04). This is
 * a faithful, standalone port of tools/research/run_a7m3_ram_test.py
 * (execute_ram_launch) and the Senser classes in
 * research/zve10/pmca/usb/sony.py (SonySenserAuthDevice, SonySenserDevice),
 * driven over research/zve10/pmca/usb/driver/generic.
 *
 * It is SEPARATE from [SonyMscTransport] on purpose. [SonyMscTransport] speaks
 * the SCSI Bulk-Only Transport (CBW/CSW) with the Sony external command opcode
 * 0x7A in normal Mass Storage mode; it cannot stage a RAM mod on the 7M3, which
 * has no persistent USB debugger. The 7M3 route is the Senser packet protocol
 * over the service-mode USB function (054C:0336), reached by a vendor-request
 * auth handshake out of Mass Storage mode (054C:0C02).
 *
 * WRITE opt-in: every Jiritsu command (mount, set-path, SET_FILE2, delete,
 * unmount) is a camera write / mode change and passes [JiritsuGate] with an
 * explicit [JiritsuSession.allowWrites]; nothing reaches the camera otherwise.
 * This transport performs no USB I/O by itself: the Android USB layer supplies
 * a [SenserPipe] / [SenserHost]. Running it against a camera needs the standing
 * authorizations in AGENTS.md (service mode, writes); the unit tests drive a
 * fake pipe only.
 */

/** 054C product ids this route knows (pmca SONY_ID_PRODUCT_SENSER + the 7M3 MSC/auto). */
object SenserPids {
    const val VID = 0x054C
    const val AUTO = 0x0C01
    const val MASS_STORAGE = 0x0C02
    const val SERVICE = 0x0336
    const val SERVICE_OLD = 0x02A9
}

/** USB-level failure on the Senser function (unplug / replug). */
class SenserTransportException(message: String) : RuntimeException(message)

/** The Senser auth handshake was refused. */
class SenserAuthException(message: String) : RuntimeException(message)

/** A Jiritsu command returned a non-zero status word. */
class JiritsuStatusException(val code: Int, val status: Long) :
    RuntimeException("Jiritsu command 0x%04x failed with status 0x%08x".format(code, status))

/**
 * One claimed Senser interface: bulk IN/OUT on the first bulk endpoint pair and
 * the vendor control-OUT request. Mirrors pmca GenericUsbDriver.read/write and
 * vendorRequestOut (bmRequestType = CTRL_OUT | VENDOR | RECIPIENT_OTHER = 0x43).
 */
interface SenserPipe {
    /** Bulk OUT; throws [SenserTransportException] if the camera did not take it all. */
    fun write(data: ByteArray)

    /** Bulk IN: up to [length] bytes (a single transfer, may be short). */
    fun read(length: Int): ByteArray

    /** Vendor request, host to device, recipient OTHER, no data stage. */
    fun controlOut(request: Int, value: Int, index: Int)

    /** idProduct of the open device; selects the 0x0336 framing in [SenserDevice]/[SenserAuth]. */
    fun productId(): Int
}

/** Reads exactly [n] bytes, looping over short transfers as pmca _readAll does. */
internal fun SenserPipe.readExactly(n: Int): ByteArray {
    if (n == 0) return ByteArray(0)
    val out = ByteArrayOutputStream(n)
    while (out.size() < n) {
        val chunk = read(n - out.size())
        if (chunk.isEmpty()) throw SenserTransportException("Short Senser read (wanted $n, got ${out.size()})")
        out.write(chunk)
    }
    return out.toByteArray()
}

/** The embedded senser auth keys (pmca.usb.constants) and the faulty SHA-1 (pmca.usb.crypto). */
object SenserConstants {
    val KEYS_SHA1: List<ByteArray> = listOf(
        "7d02841e0eeddb2f7fc3d7df88b5d99ae38eb1b0b9e989a44402cb8c11568dec5d9dbc6d47e1a0662726582f7ecb6ea7bc2ee7fb12c9738aca4564cb94c0a79e573d39749616513fd1d3e95aabf1b3596d3c4f81e7125f927c1327d504d0e044886b15665d831798f4c3f1c93e63f90f876ed7be61da2f921e3e88a7085cbd3c20d309ab47dc24344f1c3aa5f18f17bdd5586351401a979b189e15c604db7b0793315c3d9a8bff63debf1b40b53f6cf31f3dd75117c6b8b843f3048c145be7895a4de76f44410f53527f41395963337df5f053aadc1e7cfaa289c7eb5674a1619ca44113e0fb3b9412f48df0855eef8ed8ce92626d6c4b9e4ca80eff100400a99dc643646b94392cd42ab5e83c8de52fd28bd7578eae8a1cd7d0289d27dbebabff0440b9a5ef2ba4292d933f9d8b00a957b230d605c409e5d577dd18be4bd6333ad7be7e204d4397a47fde037719d832df639d3705f6dfb8f7911ce049fbeb51b3c98bc10287c2de6f821d1495424b16fcf5c4395c0afac87b77c5f31229154e131ff4af8b7f00109591258f88677fa6106e63133e6fc9983055cf830af7e4cecddc81913c7397fe2561ed1d4152b79cd54e08fc429abbbb016948ee75a9fd4f6298ef0679d63eb604257dfb78e6c63ceb7884449c62abfa22d6eacd7a28d08b29ed3f6b20d38a4435f82a011576fd39870970a56d215e59c1d30a962fc3eed5",
        "d6fdf3746cbaa9470b714222c3b12d535af2aa4701fc6c26436e128cbc3fd088852f89688f6e3e8399eec3316735d8b98722b224fcf93cf4632dc972919ee2d6106cb59ed94032fc81ef38f99c29c118529071615f9606bb1ed38bb54f701c8904dd0b44c3e748cfd34e881fd59a79390c8a20827ee88729ab41c86b60f16ad02c121846046d82b4f7a0d3a00d5dfaa5964ca0dfa501fcec495b2593299a17608f43a7dedbf6d67519193c64844e79d975bb992e10bfa0ccdc7ac6af292c5d2cea0fbf1b9fb3b70e8942198781746bddfb970eba5c41dc6387847d6ca45d7c1ba8bc050b8631b31589e90b5dee6ad634bed3a0a1647c161c5fc6c90c47ee35b010ee8bf28077cedb5790cee8c3eef7d5363197f60f4a076c8cb683e37d0aa963c0681d98fbb7cc5e8e168338810525deb43a9d17d4c18206209a3a41168f61d2681933e40c7c1bb2e652bc703a6df1be3a595c3eeeb39ac700e5aee3e29b4458dac4f82c0e2546fe8e4077ffab5c8e19fedecacc642f8ed25f450a178c0539cd79d8ebe4379da0c026d9dfeb715481cc49983a6323f336c7ab72338214160cfa28a7dbeef6a847f6fe921928d288cae751c729152e5af44ad124ad58fd44a42a69d26572dc58af07592365f83b75065c89cc4f688a310334e067c209dee091a0ef173ac0e9a1c7e3721bd87f2cbeb7a6966a1ffcde11bda3a07dbfd533d9e42b",
        "58dc5df6e5c3b0035295a8af5783a666ae587a7880af4e6807c48c4cd0144aa818577525fe97551adad809df2d791b5367d890a3b96f182e6de7056b335e443a553a356f900f4936c7c8dd4d9de2a3485b293b6cd1fb477962f80bb8e6b1c0236648f141375cef6fca98c59c1034c9de553ba3892ba3f759e4034c6aca1d7dfbde90c5660195dceb05d1ee58a340c76c83050ffceac33f42be43b969a67c1ba631cef83b9787fa5dd7b71236aa335fe5102dc63f04b2a3a22cdbeb72f93fca6b3b2dc64d211dea2d2b57180f2e37064fc6c02278a9ea47c46b518eb11b3864235d6400d19db7f64ecbac44a63a12a240897e41101a18f648f550b5a5b5a8a34b3e66e20208303729d025afe13484db24c67ec9487e9d7809c3bb12860fc2d190e3e7229a85ce098105086d187562d67e2b8502a7d593d7b2a142a7e186129cf8fe9a803fe00c0154603a98bc2fd08ee793164fe8b5a58d65a33cc689f1a291f6576c2d62a226607b0b801a10903c440ef3ebb92d4ffcebb86a65b2dffd13fe36fa05d9936e61e1f0746f026b6341587ee74438e711419a68ff239c4fd5c1ad9694a24655ff3558bee41faad9fc0c70548c04bdb0f54c6c6bb017f59a2053a6f7093e94aa1c78df56a3c31a9776e3c237e5717c3b92579fed14c7dabc6815bc7613d6275206b86e2717d90ae0f353d91461e2487c43f6322c93a4da65fd90baa0",
    ).map { it.unhex() }
    val KEYS_SHA256: List<ByteArray> = listOf(
        "e606abc65e0d92c1171a3abb07e205150aefa37024f84893b9e7f458e717745823d45fe03ff6d679bbfa00ed0cb521d6ffb370c6d0c1dd9327226308330c88a5dca5a30f895882d4231033c8005993bdb9a1e4eb58c8bbaf691e08f0cfa3ed17aa571990c5ed5a49d7b56c1534fc0aab73da259db8c9acca08bfa7cf04b3c940138866ef7f53fa393550066a7bd22abfd46a505715151c17051688b58431347bca624b4ba6aa375d13f3b54577f2e300d0a4e187d746dbb5adf4e00274f1575f386616986bf0fcf006bd30a266729a49c2e09bc3868915b9a925e34e8caf36491fc87612e62bcf4502abec6592a3613517d18033d76efff159ead246273cc6b76ca274676cab3a2cd798f1a6458b5429f26bcf31aa44bfdca151697f339982d191de654df7b6a0f594a813e32ddc406ec05744c1e24a00ccf0ed4b5dde2d534f01f1e486af1fa2082f11d559551df3ec969bcf1e460b813bf9d1a4794afd52a1681a96fb1edc19a8b95532b0a5b85974d0664002544789f99cc1bf2b8f0f8ae5a2ba9281161e8910dc7c7cf49d8c0b0b4e4f6b18b3277ab6a8a2a72fa77cedab61507cca3d64c92a8f58db7c4825e1f2a0827c331f10f5c9f8568ab539616672b0807f4d346f2bad1e714cefca51f6f8e08a5983d35299773ce4d95e6d00038386943de1b17f604885085c1610c33356ea78bd530e1534f114b4a1f7e065b039",
        "37c4b11c7ea10da159552a861857f4e2e5f1fd8f4149dc13881a75ca93f22c4e701b732bc5567099ab90178e897b81e397aa8a5d48554708490261c247be9caca5af91aca149f98e0a2cafd69b64135d2d05408aff94af30edfb853abe7589e51c10f601a2973f6d3091068123905d4f774991a1495f864d6fff7720c16bcc38405e37ae2614d337ebab75dcac0881687260e0056db50767a60327f18b1969b1dd73c5829dee47a3ebe76f4513b8f1d2c6a90e8d2972012ce6890a4a2e2b7b09d742fb4c062bdb55a2807f488aadedaf0eee513be80369371e8250698ecfd73f6339e10ec3c80ae8543eb240dd2a328cd8913af9fdc7578dc99309139547635bf0d0150d2b821300a27e1c59a7fbf4549ae6fbea8b3798a0891b26df15fffc1baf594a315e7dc4deac1eaab240e5cc43e531d72d91233680bff550a8c5b347abe252555b01d60a4c05771360bc6102f5ad63d11d0f1088fd3492094f2f0769df31686101f1095f598a267da8b444c07b1ebe45e67db358e824648b2dcadb4b97424cc4f0376e9bdecee7dcb96265cef7403c5d2f473cd8e929f5d14827e4de8f658a64c1a42b27d0ffe97c72473fd5d8243d3b8f4ed6ccce8c23d3b97ab1c3bf7e420df27946ee676b7ef399700b78b1c8c410a70206a1c84bb075d3e355121277c5ec9785675661cfed5a47a428717282b8c023194b4176621eb579aac8583b",
        "36849b20b87d309cb67b50897a6cf786eae948f7d51d44129f155203456077b3c3f30e7aef71feb297f41914563536262912b559e705d5d1f98f479370278113f53b13a3e284ddb4441cc2da972b19b717e97246fae67e90134ff4461dd75d223a7b6c7987442ddea72983b0e8e519ec427568c0e290c56fccf01d5d0bdd4769c1dd2879c8d178d86273f771a61d4819e76ba3ce2d22931640025ce605be110d7c644549f3c98e77787ecb990f9cd7f259257f9a975e7024760454e3456da00ea951327528d030fb168db2ee00987b6878adf75b7f25247729af53fff4da6955ac5532475c937a9ef1ced6d41a532c2356f592b06724329a413ee84f7cdd7484c6887292b1c40bd80730f8a847af4d21cd3f353d8527aaf7a7b26ae4bf5db8d6f4f813463a26153713710eb972da2add674b835151eb73f6a8c2df75e1331f72822ae636ac01444c41afc5aaf382ce44a42c03c36fd5c712d8151474995930c0f586151fa1adf312345c015602c738c529e3dbc9b9ad0a615b33148fd6570ec43877f169a1dd01f572f83ddd35b231909ecbfe64a9c01d13aaf8a088420848c2c901a3066abdb53ee0361397942167c8ad1380089a6208c0085bd12b99b875a8320152d89aaa9b9b48e628651b92b52e7b11a31272fbdc97abaef2aed82f01bbcbdcbd432bef90576607b4663854555852aabb98f68dac4bf5de87866be3833e",
    ).map { it.unhex() }

    /**
     * pmca.usb.crypto.sha1(message, length): standard SHA-1 except the final
     * 64-bit length word uses the caller's [length] instead of the real one.
     * Padding still uses the real (post-0x80) length.
     */
    fun sha1(message: ByteArray, length: Int): ByteArray {
        var h0 = 0x67452301L; var h1 = 0xEFCDAB89L; var h2 = 0x98BADCFEL; var h3 = 0x10325476L; var h4 = 0xC3D2E1F0L
        val buf = ByteArrayOutputStream()
        buf.write(message); buf.write(0x80)
        val padLen = (56 - buf.size() % 64 + 64) % 64
        repeat(padLen) { buf.write(0) }
        val bits = length.toLong() * 8
        for (s in 7 downTo 0) buf.write(((bits ushr (s * 8)) and 0xFF).toInt())
        val m = buf.toByteArray()
        fun rol(n: Long, b: Int) = ((n shl b) or (n ushr (32 - b))) and 0xFFFFFFFFL
        var base = 0
        while (base < m.size) {
            val w = LongArray(80)
            for (j in 0 until 16) {
                val o = base + j * 4
                w[j] = (((m[o].toLong() and 0xFF) shl 24) or ((m[o + 1].toLong() and 0xFF) shl 16) or
                    ((m[o + 2].toLong() and 0xFF) shl 8) or (m[o + 3].toLong() and 0xFF)) and 0xFFFFFFFFL
            }
            for (j in 16 until 80) w[j] = rol(w[j - 3] xor w[j - 8] xor w[j - 14] xor w[j - 16], 1)
            var a = h0; var b = h1; var c = h2; var d = h3; var e = h4
            for (i in 0 until 80) {
                val f: Long; val k: Long
                when {
                    i <= 19 -> { f = (b and c) or (b.inv() and 0xFFFFFFFFL and d); k = 0x5A827999L }
                    i <= 39 -> { f = b xor c xor d; k = 0x6ED9EBA1L }
                    i <= 59 -> { f = (b and c) or (b and d) or (c and d); k = 0x8F1BBCDCL }
                    else -> { f = b xor c xor d; k = 0xCA62C1D6L }
                }
                val tmp = (rol(a, 5) + f + e + k + w[i]) and 0xFFFFFFFFL
                e = d; d = c; c = rol(b, 30); b = a; a = tmp
            }
            h0 = (h0 + a) and 0xFFFFFFFFL; h1 = (h1 + b) and 0xFFFFFFFFL; h2 = (h2 + c) and 0xFFFFFFFFL
            h3 = (h3 + d) and 0xFFFFFFFFL; h4 = (h4 + e) and 0xFFFFFFFFL
            base += 64
        }
        val out = ByteArray(20)
        val hs = longArrayOf(h0, h1, h2, h3, h4)
        for (i in 0 until 5) for (s in 0 until 4) out[i * 4 + s] = ((hs[i] ushr ((3 - s) * 8)) and 0xFF).toByte()
        return out
    }

    /** crypto.sha1_faulty: the length is truncated to its low 5 bits (len & 0x1f). */
    fun sha1Faulty(message: ByteArray): ByteArray = sha1(message, message.size and 0x1F)
}

/**
 * Senser packet framing and sequence state (pmca SonySenserDevice). The header
 * is 12 bytes, little-endian: size(u32), pFunc(u16), sequence(u16), version(u8),
 * miconType(u8), offsetType(u8), response(u8).
 */
class SenserDevice(private val pipe: SenserPipe) {
    private var sequence = 1

    /**
     * sendSenserPacket(pFunc, data): write the body under [MAX_SIZE]-byte
     * headers (sequence per packet), then read the reply (12-byte header +
     * header.size body, in [CHUNK_SIZE] reads). For the 0x0336 service device
     * minSize is 0 (no [MIN_SIZE] alignment padding). Returns (response, body).
     */
    fun sendPacket(pFunc: Int, data: ByteArray): Pair<Int, ByteArray> {
        var rest = data
        while (rest.isNotEmpty()) {
            val take = minOf(rest.size, MAX_SIZE)
            pipe.write(packHeader(rest.size.toLong(), pFunc, sequence) + rest.copyOf(take))
            rest = rest.copyOfRange(take, rest.size)
        }
        val minSize = if (pipe.productId() == SenserPids.SERVICE) 0 else MIN_SIZE
        val out = ByteArrayOutputStream()
        var response = 0
        while (true) {
            val lead = maxOf(minSize - HEADER_SIZE, 0)
            val head = pipe.readExactly(HEADER_SIZE + lead)
            val header = unpackHeader(head)
            if (header.sequence != sequence) {
                throw SenserTransportException("Wrong Senser sequence (${header.sequence} != $sequence)")
            }
            response = header.response
            if (head.size > HEADER_SIZE) out.write(head, HEADER_SIZE, head.size - HEADER_SIZE)
            var done = lead
            val dataLen = minOf(header.size, MAX_SIZE.toLong()).toInt()
            var chunkLen = CHUNK_SIZE - minSize
            while (done < dataLen) {
                val l = minOf(dataLen - done, chunkLen)
                out.write(pipe.readExactly(l))
                done += l
                if (minSize != 0 && (l and (MIN_SIZE - 1)) == 0) pipe.readExactly(MIN_SIZE)
                chunkLen = CHUNK_SIZE
            }
            if (header.size <= MAX_SIZE) break
        }
        sequence += 1
        return Pair(response, out.toByteArray())
    }

    data class Header(
        val size: Long, val pFunc: Int, val sequence: Int,
        val version: Int, val miconType: Int, val offsetType: Int, val response: Int,
    )

    companion object {
        const val HEADER_SIZE = 12
        const val MIN_SIZE = 0x200
        const val CHUNK_SIZE = 0x8000
        const val MAX_SIZE = 0x100000

        fun packHeader(
            size: Long, pFunc: Int, sequence: Int,
            version: Int = 0, miconType: Int = 0, offsetType: Int = 0, response: Int = 0,
        ): ByteArray = ByteBuffer.allocate(HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN)
            .putInt(size.toInt()).putShort(pFunc.toShort()).putShort(sequence.toShort())
            .put(version.toByte()).put(miconType.toByte()).put(offsetType.toByte()).put(response.toByte())
            .array()

        fun unpackHeader(d: ByteArray): Header {
            if (d.size < HEADER_SIZE) throw SenserTransportException("Short Senser header (${d.size} bytes)")
            val b = ByteBuffer.wrap(d).order(ByteOrder.LITTLE_ENDIAN)
            val size = b.int.toLong() and 0xFFFFFFFFL
            val pFunc = b.short.toInt() and 0xFFFF
            val seq = b.short.toInt() and 0xFFFF
            return Header(size, pFunc, seq, b.get().toInt() and 0xFF, b.get().toInt() and 0xFF, b.get().toInt() and 0xFF, b.get().toInt() and 0xFF)
        }
    }
}

/**
 * The Senser auth handshake (pmca SonySenserAuthDevice): StartSenser /
 * StopSenser vendor requests and the three-round challenge. Packets are
 * big-endian: cmd(u16, sent inverted), salt(u16), data(512 bytes, zero-padded).
 */
class SenserAuth(private val pipe: SenserPipe) {

    /** Vendor request (1, 0x37ff, 0xd7aa). Errors are swallowed, as pmca does. */
    fun start() { runCatching { pipe.controlOut(1, 0x37FF, 0xD7AA) } }

    /** Vendor request (1, 0xc800, 0x2855). Errors are swallowed, as pmca does. */
    fun stop() { runCatching { pipe.controlOut(1, 0xC800, 0x2855) } }

    /**
     * Three challenge rounds then the finish (cmd 5). On the 0x0336 service
     * device the response data is concatenated with the round key before
     * hashing; SHA-256 when the camera answers 8, the faulty SHA-1 when it
     * answers 2.
     */
    fun authenticate() {
        val service = pipe.productId() == SenserPids.SERVICE
        for (i in 0 until 3) {
            val (ret, data) = sendAuthPacket(1)
            if (ret != 2 && ret != 8) throw SenserAuthException("Invalid response: $ret")
            val keys = if (ret == 2) SenserConstants.KEYS_SHA1 else SenserConstants.KEYS_SHA256
            val material = if (service) data + keys[i] else data.copyOf(4)
            val hash = if (ret == 2) SenserConstants.sha1Faulty(material)
            else MessageDigest.getInstance("SHA-256").digest(material)
            val (ret3, _) = sendAuthPacket(3, byteArrayOf(1) + hash)
            if (ret3 != 4) throw SenserAuthException("Invalid response: $ret3")
        }
        val (ret5, data5) = sendAuthPacket(5)
        if (ret5 != 6) throw SenserAuthException("Invalid response: $ret5")
        val res = if (data5.isNotEmpty()) data5[0].toInt() and 0xFF else -1
        if (res != 1) throw SenserAuthException("Senser error $res")
    }

    private fun sendAuthPacket(cmd: Int, data: ByteArray = ByteArray(0)): Pair<Int, ByteArray> {
        pipe.write(packAuth(cmd, data))
        val resp = pipe.readExactly(PACKET_SIZE)
        val b = ByteBuffer.wrap(resp).order(ByteOrder.BIG_ENDIAN)
        val respCmd = b.short.toInt() and 0xFFFF
        val salt = b.short.toInt() and 0xFFFF
        return Pair((respCmd.inv() and 0xFFFF) - salt, resp.copyOfRange(4, PACKET_SIZE))
    }

    private fun packAuth(cmd: Int, data: ByteArray): ByteArray {
        val field = ByteArray(DATA_SIZE)
        System.arraycopy(data, 0, field, 0, minOf(data.size, DATA_SIZE))
        return ByteBuffer.allocate(PACKET_SIZE).order(ByteOrder.BIG_ENDIAN)
            .putShort((cmd.inv() and 0xFFFF).toShort()).putShort(0).put(field).array()
    }

    companion object {
        const val DATA_SIZE = 0x200
        const val PACKET_SIZE = 4 + DATA_SIZE
    }
}

/** The Jiritsu sub-protocol (AdjustControl, pFunc 0x40) used by the RAM launch. */
object Jiritsu {
    const val PFUNC_ADJUST_CONTROL = 0x40
    const val CATEGORY = 0x1001
    const val MOUNT = 0x4002
    const val SET_FILE_PATH = 0x400F
    const val SET_FILE2 = 0x4010
    const val GET_FILE2 = 0x4011
    const val FILE_DELETE2 = 0x4012
    const val LIBJIT_TARGET = "/tmp/jiritsu/libJit.so"
    val ALLOWED = setOf(MOUNT, SET_FILE_PATH, SET_FILE2, GET_FILE2, FILE_DELETE2)
    /** execute_ram_launch RAM_STAGE_PREFIX: the tmpfs reached from the jiritsu mount. */
    const val RAM_STAGE_PREFIX = "/tmp/jiritsu/../../tmp_bt/mlv2"
    const val USB_CHUNK_BYTES = 20480
}

/** Opt-in for the Jiritsu write path. All four commands are writes / mode changes. */
class JiritsuSession(val allowWrites: Boolean) {
    companion object {
        val READ_ONLY = JiritsuSession(false)
        val WRITES = JiritsuSession(true)
    }
}

/** The allowlist every Jiritsu command passes, like [CommandGate] for the SCSI path. */
object JiritsuGate {
    fun admit(code: Int, session: JiritsuSession): String {
        if (code !in Jiritsu.ALLOWED) {
            throw NotImplementedInThisStep("Jiritsu command 0x%04x is outside the allowlist".format(code))
        }
        if (!session.allowWrites) {
            throw NotImplementedInThisStep("Jiritsu command 0x%04x needs a write-enabled session".format(code))
        }
        return "jiritsu_%04x".format(code)
    }
}

/**
 * One Jiritsu command exchange on an authenticated service device, as
 * run_a7m3_ram_test.jiritsu_cmd does it: the body is prefixed with the
 * category and command (little-endian u16 each), sent through AdjustControl
 * (pFunc 0x40); the reply's first 4 bytes are the little-endian status.
 */
class JiritsuClient(
    private val dev: SenserDevice,
    private val session: JiritsuSession,
    private val onCommand: (String) -> Unit = {},
    private val log: (String) -> Unit = {},
) {
    fun command(code: Int, body: ByteArray): ByteArray {
        onCommand(JiritsuGate.admit(code, session))
        val prefix = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN)
            .putShort(Jiritsu.CATEGORY.toShort()).putShort(code.toShort()).array()
        val (res, data) = dev.sendPacket(Jiritsu.PFUNC_ADJUST_CONTROL, prefix + body)
        if (res != 0 || data.size < 4) {
            throw SenserTransportException("Senser envelope error for 0x%04x: res=%d len=%d".format(code, res, data.size))
        }
        val status = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).int.toLong() and 0xFFFFFFFFL
        log("jiritsu 0x%04x -> status 0x%08x (%d req bytes)".format(code, status, body.size))
        if (status != 0L) throw JiritsuStatusException(code, status)
        return data.copyOfRange(4, data.size)
    }
}

/**
 * The Jiritsu half of the v3 USB-to-RAM launch, with guaranteed cleanup, a
 * faithful port of run_a7m3_ram_test.py (v3-usb-ram-alex) execute_ram_launch:
 * mount, push libJit.so into /tmp/jiritsu and delete it (so im.elf picks it up),
 * stream MLV2.TAR in [Jiritsu.USB_CHUNK_BYTES]-byte chunks to
 * /tmp_bt/mlv2/p000.., write usb_ready, read back the camera receipt, then
 * always unmount. MLV2.TAR never touches the SD card.
 */
object SenserRamLaunch {
    private fun pathBody(path: String) =
        byteArrayOf(0) + path.toByteArray(Charsets.US_ASCII) + byteArrayOf(0)

    /** _upload_file(): SET_FILE_PATH then SET_FILE2("00 ff 00" + payload). */
    private fun uploadFile(client: JiritsuClient, path: String, payload: ByteArray) {
        client.command(Jiritsu.SET_FILE_PATH, pathBody(path))
        client.command(Jiritsu.SET_FILE2, byteArrayOf(0, 0xFF.toByte(), 0) + payload)
    }

    private fun deleteFile(client: JiritsuClient, path: String) {
        client.command(Jiritsu.SET_FILE_PATH, pathBody(path))
        client.command(Jiritsu.FILE_DELETE2, byteArrayOf(0))
    }

    /**
     * The original libJit-only RAM launch (run_a7m3_ram_test.py pre-v3): mount,
     * SET_FILE2 libJit.so, always delete + unmount. Kept for parity/tests.
     */
    fun stageLibJit(client: JiritsuClient, libJit: ByteArray, event: (String) -> Unit = {}) {
        var mounted = false
        var uploaded = false
        try {
            client.command(Jiritsu.MOUNT, byteArrayOf(0, 0))
            mounted = true
            uploadFile(client, Jiritsu.LIBJIT_TARGET, libJit)
            uploaded = true
            event("libjit_set_file2_ok")
        } finally {
            if (uploaded) runCatching { deleteFile(client, Jiritsu.LIBJIT_TARGET); event("libjit_deleted") }
                .onFailure { event("cleanup_delete_error: ${it.message}") }
            if (mounted) runCatching { client.command(Jiritsu.MOUNT, byteArrayOf(0, 1)); event("unmounted") }
                .onFailure { event("cleanup_umount_error: ${it.message}") }
        }
    }

    /**
     * The full v3 USB-to-RAM stage on an already-authenticated service device.
     * Returns the camera receipt text (or null if the camera did not expose one
     * before teardown). [sleepMs] lets the caller honour the tmpfs settle / run
     * waits; [onProgress] reports chunk upload (done, total).
     */
    fun stageMlv2ToRam(
        client: JiritsuClient,
        libJit: ByteArray,
        tar: ByteArray,
        chunkBytes: Int = Jiritsu.USB_CHUNK_BYTES,
        prefix: String = Jiritsu.RAM_STAGE_PREFIX,
        sleepMs: (Long) -> Unit = {},
        onProgress: (Int, Int) -> Unit = { _, _ -> },
        event: (String) -> Unit = {},
    ): String? {
        var mounted = false
        var uploadedLib = false
        var receipt: String? = null
        try {
            client.command(Jiritsu.MOUNT, byteArrayOf(0, 0))
            mounted = true
            uploadedLib = true
            uploadFile(client, Jiritsu.LIBJIT_TARGET, libJit)
            event("libjit_set_file2_ok")

            // Delete libJit.so straight away (im.elf has already mapped it); done in the
            // try, so the finally only re-deletes if we failed before this point.
            deleteFile(client, Jiritsu.LIBJIT_TARGET)
            uploadedLib = false
            event("libjit_deleted")

            sleepMs(1500)

            val total = (tar.size + chunkBytes - 1) / chunkBytes
            for (idx in 0 until total) {
                val from = idx * chunkBytes
                val to = minOf(from + chunkBytes, tar.size)
                uploadFile(client, "%s/p%03d".format(prefix, idx), tar.copyOfRange(from, to))
                onProgress(idx + 1, total)
            }
            event("tar_chunks_uploaded:$total")

            uploadFile(client, "$prefix/usb_ready", "ok\n".toByteArray(Charsets.US_ASCII))
            event("usb_ready_sent")

            sleepMs(3000)

            try {
                client.command(Jiritsu.SET_FILE_PATH, pathBody("$prefix/receipt"))
                val raw = client.command(Jiritsu.GET_FILE2, byteArrayOf(0))
                receipt = String(raw, Charsets.UTF_8)
                event("receipt_read_ok")
            } catch (e: Exception) {
                event("receipt_read_skipped: ${e.message}")
            }
        } finally {
            if (uploadedLib) runCatching { deleteFile(client, Jiritsu.LIBJIT_TARGET); event("libjit_deleted") }
                .onFailure { event("cleanup_delete_error: ${it.message}") }
            if (mounted) runCatching { client.command(Jiritsu.MOUNT, byteArrayOf(0, 1)); event("unmounted") }
                .onFailure { event("cleanup_umount_error: ${it.message}") }
        }
        return receipt
    }
}

/** Enumerates and opens the Senser functions. The Android USB layer implements it. */
interface SenserHost {
    /** idProduct of every 054C device currently on the bus. */
    fun scanSonyPids(): Set<Int>

    /** Claim interface 0 of the 054C device with this idProduct. */
    fun openSenser(productId: Int): SenserPipe

    /** Release the claim and close the connection. */
    fun dispose(pipe: SenserPipe)

    fun sleepMs(ms: Long)
}

/**
 * The full execute_ram_launch orchestration: validate the PID, authenticate
 * out of Mass Storage mode when needed, wait for the 054C:0336 service device,
 * authenticate it, run the Jiritsu RAM launch, and tear the session down. No
 * USB I/O lives here; it all goes through [SenserHost] / [SenserPipe], so the
 * sequence is unit-testable without a camera.
 */
class SenserRamLauncher(
    private val host: SenserHost,
    private val log: (String) -> Unit = {},
    private val event: (String) -> Unit = {},
) {
    /** validate_camera_pids(): only the service device, or Mass Storage to switch from. */
    fun validatePid(pids: Set<Int>): Int = when {
        SenserPids.SERVICE in pids -> SenserPids.SERVICE
        SenserPids.MASS_STORAGE in pids -> SenserPids.MASS_STORAGE
        SenserPids.AUTO in pids -> throw SenserTransportException(
            "Camera is in USB Auto mode (054C:0C01). Set Setup -> USB Connection -> Mass Storage and reconnect.")
        pids.isNotEmpty() -> throw SenserTransportException(
            "Unsupported Sony camera PID ${pids.sorted().joinToString(", ") { "054C:%04X".format(it) }} " +
                "(expected ILCE-7M3 054C:0C02).")
        else -> throw SenserTransportException("No Sony camera (054C:0C02) detected over USB.")
    }

    fun run(
        libJit: ByteArray,
        tar: ByteArray? = null,
        pollSleepMs: Long = 500L,
        maxPolls: Int = 60,
        onProgress: (Int, Int) -> Unit = { _, _ -> },
    ) {
        val pid = validatePid(host.scanSonyPids())
        event("usb_detected")
        if (pid == SenserPids.MASS_STORAGE) {
            val ms = host.openSenser(SenserPids.MASS_STORAGE)
            try {
                val auth = SenserAuth(ms)
                auth.start(); auth.authenticate(); auth.stop()
            } finally {
                host.dispose(ms)
            }
            event("entry_auth_ok")
            var switched = false
            for (i in 0 until maxPolls) {
                host.sleepMs(pollSleepMs)
                if (SenserPids.SERVICE in host.scanSonyPids()) { switched = true; break }
            }
            if (!switched) throw SenserTransportException("Camera did not re-enumerate as service mode 054C:0336.")
            if (pollSleepMs > 0) host.sleepMs(minOf(2000L, pollSleepMs * 4))
        }
        if (SenserPids.SERVICE !in host.scanSonyPids()) {
            throw SenserTransportException("054C:0336 service device not found.")
        }
        val svc = host.openSenser(SenserPids.SERVICE)
        try {
            val auth = SenserAuth(svc)
            auth.start()
            try {
                auth.authenticate()
                event("service_auth_ok")
                val client = JiritsuClient(SenserDevice(svc), JiritsuSession.WRITES, log = log)
                if (tar == null) {
                    SenserRamLaunch.stageLibJit(client, libJit, event)
                } else {
                    SenserRamLaunch.stageMlv2ToRam(client, libJit, tar, sleepMs = host::sleepMs, onProgress = onProgress, event = event)
                }
            } finally {
                runCatching { auth.stop() }.onSuccess { event("service_stop_ok") }
            }
        } finally {
            host.dispose(svc)
        }
    }
}
