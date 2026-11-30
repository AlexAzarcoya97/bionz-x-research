package com.bionz.looklab

import java.io.File
import java.time.LocalDateTime
import java.time.ZoneOffset
import java.time.format.DateTimeParseException
import java.util.Locale
import org.json.JSONObject

// Sync modes over the camera's card catalog (WiFiSync "catalog":1): what the
// phone fetches (previews, the full file on request; or full files) and which
// photos (new ones only, or the whole card), a pause for the backlog, and the
// pass that works through the card between the camera queue's new photos.
// Plain Kotlin, no Android types, so the rules are unit tested on the JVM
// (CatalogPassTest); the ledger behind it is CardLedger.

/** What the phone fetches of each photo. */
enum class FetchMode(val wire: String) {
    /** The camera's embedded preview; the full file only when asked for. */
    PREVIEWS("previews"),

    /** The full file (its preview first, with the instant preview setting). */
    FULL("full");

    companion object {
        fun of(wire: String?) = values().firstOrNull { it.wire == wire } ?: PREVIEWS
    }
}

/** Which photos of the card the sync works through by itself. */
enum class CardScope(val wire: String) {
    /** Only photos taken after the first contact with the camera (its baseline). */
    NEW_ONLY("new"),

    /** Every photo on the card. */
    WHOLE_CARD("card");

    companion object {
        fun of(wire: String?) = values().firstOrNull { it.wire == wire } ?: NEW_ONLY
    }
}

/** The two settings together; previews and new photos only by default. */
data class SyncModes(
    val fetch: FetchMode = FetchMode.PREVIEWS,
    val scope: CardScope = CardScope.NEW_ONLY,
    /** In FULL mode: previews of the files to come first (Settings, instant preview). */
    val instantPreview: Boolean = true
)

/** One file of the camera's card, as GET /catalog lists it. */
data class CardEntry(
    val folder: String,
    val name: String,
    val ext: String,
    val sizeBytes: Long,
    /**
     * The file's date: the camera's clock time (it has no zone) in seconds,
     * counted as if it were UTC, so its day is the camera's day wherever the
     * phone is; 0 when the camera does not say.
     */
    val date: Long = 0L,
    /** The FAT read-only bit (Protect); null when the camera does not say. */
    val protected: Boolean? = null
) {
    val key: String get() = cameraFileKey(folder, name)
}

/**
 * A page of GET /catalog: its files, what to pass as "after" for the next
 * one (a file key, or a bare folder when the camera cut the page on its
 * time limit), [done] once nothing comes after it, and [seen], the
 * directory entries the camera walked for it (-1 when it does not say).
 */
data class CatalogPage(val entries: List<CardEntry>, val next: String?, val done: Boolean, val seen: Int = -1) {
    /**
     * No photo, though the camera walked entries: a listing the camera may
     * have cut. Never read as "nothing there".
     */
    val suspicious: Boolean get() = entries.isEmpty() && seen > 0
}

/**
 * A read of the whole catalog in progress: where it is, and every file it
 * listed. Kept across busy answers and pauses for new photos, so the read
 * goes on from its cursor instead of starting over. [suspicious] once a
 * page looked cut: that read never marks a photo gone from the card.
 */
class CatalogScan(val cameraId: String) {
    var cursor: String? = null
    val listed = HashSet<String>()
    var suspicious = false
}

/**
 * Reads the catalog page by page from [scan]'s cursor, handing each page's
 * files to [onPage]. After each page but the last, [between] runs (a pause,
 * so the camera's worker serves the queue in between) and may stop the
 * read (false: new photos first; it goes on later from the cursor). Returns
 * true once the last page came. A page that does not move the cursor, or
 * more than [maxPages] pages, throws: the sync loop retries after a pause.
 *
 * An empty page from a camera that walked entries ([CatalogPage.suspicious],
 * done or not) stops the read the same way: [log] says so, the scan is
 * marked suspicious (it will mark nothing gone), and the cursor moves only
 * to a later bare folder the camera gave.
 */
fun readCatalogPages(
    fetch: (after: String?) -> CatalogPage,
    scan: CatalogScan,
    onPage: (List<CardEntry>) -> Unit,
    between: () -> Boolean,
    log: (String) -> Unit = {},
    maxPages: Int = 1000
): Boolean {
    repeat(maxPages) {
        val page = fetch(scan.cursor)
        if (page.suspicious) {
            scan.suspicious = true
            val next = page.next
            if (!page.done && next != null && next != scan.cursor) scan.cursor = next
            log("Card listing after ${scan.cursor ?: "the start"}: no photo though ${page.seen} entries were walked; read again later")
            throw CameraHttpException("/catalog page empty with seen=${page.seen}", 503, "suspicious_page")
        }
        if (page.entries.isNotEmpty()) onPage(page.entries)
        for (e in page.entries) scan.listed.add(CardLedger.rowKey(e.folder, e.name, e.sizeBytes))
        if (page.done) return true
        val next = page.next ?: throw CameraHttpException("/catalog gave no next page after ${scan.cursor}")
        if (next == scan.cursor && page.entries.isEmpty()) {
            throw CameraHttpException("/catalog did not move past $next")
        }
        scan.cursor = next
        if (!between()) return false
    }
    throw CameraHttpException("/catalog longer than $maxPages pages")
}

/**
 * The phone's record of one file of a camera's card (see CardLedger). [preview]
 * is [PREVIEW_NONE] before it was asked for, [PREVIEW_FETCHED] once fetched
 * (it may since have left the capped cache: not fetched again by itself), or
 * [PREVIEW_UNAVAILABLE] when the camera has none for it.
 */
data class CardRow(
    val folder: String,
    val name: String,
    val sizeBytes: Long,
    val ext: String = name.substringAfterLast('.', ""),
    val date: Long = 0L,
    val protected: Boolean? = null,
    val firstSeenMs: Long = 0L,
    /** On the card at first contact: not a new photo. */
    val baseline: Boolean = false,
    val onCard: Boolean = true,
    val preview: Int = PREVIEW_NONE,
    val downloaded: Boolean = false,
    /** Its entry in the camera's queue was acknowledged. */
    val acked: Boolean = false,
    /** When the user asked for it; 0 when not asked. */
    val requestedMs: Long = 0L
) {
    val key: String get() = cameraFileKey(folder, name)

    /** The photo it belongs to: a RAW+JPG pair shares one ("100MSDCF/DSC00001"). */
    val photoKey: String get() = cameraFileKey(folder, name.substringBeforeLast('.'))

    val isRaw: Boolean get() = isArwName(name)

    val rowKey: String get() = CardLedger.rowKey(folder, name, sizeBytes)

    /** For the transfer code, which works on manifest entries: no seq, no CRC, date unknown. */
    fun asManifestEntry() = ManifestEntry(0, name, ext, sizeBytes, 0L, "", folder)

    fun toMap(previewCached: Boolean): Map<String, Any> = buildMap {
        put("folder", folder)
        put("name", name)
        put("ext", ext)
        put("sizeBytes", sizeBytes)
        put("date", date)
        protected?.let { put("protected", it) }
        put("baseline", baseline)
        put("onCard", onCard)
        put("preview", previewCached)
        put("previewState", preview)
        put("downloaded", downloaded)
        put("requested", requestedMs > 0L)
    }

    companion object {
        const val PREVIEW_NONE = 0
        const val PREVIEW_FETCHED = 1
        const val PREVIEW_UNAVAILABLE = 2
    }
}

/** Reads the camera's catalog answers. Tolerant of the field names WiFiSync may use. */
object CatalogFormat {
    /**
     * A /catalog page (mods/wifisync, "catalog":1): {"after","limit",
     * "files":[{"folder","name","ext","size","date","protected"}],"count",
     * "next","done","seen","ms"}. "date" is "YYYY-MM-DDTHH:MM:SS" in the
     * camera's clock time, or null; "protected" true, false or null.
     */
    fun page(json: String): CatalogPage {
        val j = JSONObject(json)
        val files = j.optJSONArray("files")
        val out = ArrayList<CardEntry>()
        if (files != null) {
            for (i in 0 until files.length()) {
                val f = files.optJSONObject(i) ?: continue
                val name = f.optString("name", "")
                if (!isDcfName(name)) continue
                // Served by folder and name only: a file without its DCF folder cannot be asked for.
                val folder = if (f.isNull("folder")) "" else f.optString("folder", "")
                if (!isDcfFolder(folder)) continue
                out.add(
                    CardEntry(
                        folder = folder,
                        name = name,
                        ext = f.optString("ext", name.substringAfterLast('.', "")).uppercase(Locale.US),
                        sizeBytes = f.optLong("size", 0L),
                        date = dateOf(f.opt("date")),
                        protected = when {
                            !f.has("protected") || f.isNull("protected") -> null
                            else -> f.optBoolean("protected", f.optInt("protected", 0) != 0)
                        }
                    )
                )
            }
        }
        val next = if (j.isNull("next")) null else j.optString("next", "").ifEmpty { null }
        return CatalogPage(out, next, j.optBoolean("done", false), j.optInt("seen", -1))
    }

    /**
     * Seconds of the camera's clock time counted as UTC (see CardEntry.date);
     * 0 for null or a date that does not read.
     */
    fun dateOf(v: Any?): Long = when (v) {
        is Number -> v.toLong()
        is String -> try {
            LocalDateTime.parse(v).toEpochSecond(ZoneOffset.UTC)
        } catch (_: DateTimeParseException) {
            0L
        }
        else -> 0L
    }

    /** A DCF file name ("DSC00001.ARW", "_DSC0001.ARW"): what the camera serves by name. */
    fun isDcfName(name: String) = DCF_NAME.matches(name)

    /** A DCF folder ("100MSDCF"). */
    fun isDcfFolder(folder: String) = DCF_FOLDER.matches(folder)

    private val DCF_NAME = Regex("[A-Za-z0-9_]{4}[0-9]{4}\\.[A-Za-z0-9]{3}")
    private val DCF_FOLDER = Regex("[1-9][0-9]{2}[A-Za-z0-9_]{5}")
}

/**
 * Embedded previews of a camera's card, kept by camera, folder and name, so
 * the gallery shows them with the camera off. Capped ([capBytes], 500 MB by
 * default): past it, the previews cached first go first. Thread-safe.
 */
class CardPreviewCache(private val root: File, private val capBytes: () -> Long) {

    /** path -> size, in the order the files were cached (oldest first). */
    private var index: LinkedHashMap<String, Long>? = null
    private var total = 0L

    fun fileFor(cameraId: String, folder: String, name: String): File {
        val dir = File(File(root, safe(cameraId)), if (folder.isEmpty()) "_" else safe(folder).replace('.', '_'))
        return File(dir, safe(name) + ".jpg")
    }

    fun has(cameraId: String, folder: String, name: String) = fileFor(cameraId, folder, name).isFile

    /** Keeps [jpeg] and trims the cache to its cap; returns the files evicted. */
    @Synchronized
    fun put(cameraId: String, folder: String, name: String, jpeg: ByteArray): List<File> {
        val idx = loaded()
        val target = fileFor(cameraId, folder, name)
        target.parentFile?.mkdirs()
        val tmp = File(target.parentFile, "." + target.name + ".partial")
        tmp.writeBytes(jpeg)
        idx.remove(target.path)?.let { total -= it }
        if (!tmp.renameTo(target)) {
            tmp.delete()
            return emptyList()
        }
        idx[target.path] = jpeg.size.toLong()
        total += jpeg.size
        return trim(capBytes())
    }

    @Synchronized
    fun remove(cameraId: String, folder: String, name: String) {
        val f = fileFor(cameraId, folder, name)
        loaded().remove(f.path)?.let { total -= it }
        f.delete()
    }

    @Synchronized
    fun totalBytes(): Long {
        loaded()
        return total
    }

    /** Deletes the oldest previews until the cache holds at most [cap] bytes; the newest always stays. */
    @Synchronized
    fun trim(cap: Long): List<File> {
        val idx = loaded()
        val evicted = ArrayList<File>()
        val it = idx.entries.iterator()
        while (total > cap && idx.size > 1 && it.hasNext()) {
            val (path, size) = it.next()
            it.remove()
            total -= size
            val f = File(path)
            f.delete()
            f.parentFile?.delete() // only when empty
            evicted.add(f)
        }
        return evicted
    }

    private fun loaded(): LinkedHashMap<String, Long> {
        index?.let { return it }
        val files = root.walkTopDown().filter { it.isFile && it.name.endsWith(".jpg") && !it.name.startsWith(".") }
            .sortedBy { it.lastModified() }
            .toList()
        val idx = LinkedHashMap<String, Long>()
        total = 0L
        for (f in files) {
            idx[f.path] = f.length()
            total += f.length()
        }
        index = idx
        return idx
    }

    companion object {
        const val DEFAULT_CAP_MB = 500

        /** Names come from the camera: nothing can leave its folder. */
        private fun safe(name: String) = IncomingFiles.safe(name)
    }
}

/**
 * The phone's measured download speed, kept between syncs (an average of the
 * recent full files), so a size and time estimate can be shown before a
 * download starts. [load] and [save] keep it (the sync preferences).
 */
class ThroughputMeter(private val load: () -> Double, private val save: (Double) -> Unit) {
    val bytesPerSec: Double get() = load()

    /** A full file of [bytes] moved in [nanos]: folded into the average (newer weighs more). */
    fun note(bytes: Long, nanos: Long) {
        if (bytes <= 0L || nanos < MIN_NANOS) return
        val rate = bytes * 1e9 / nanos
        val old = load()
        save(if (old <= 0.0) rate else old * (1 - WEIGHT) + rate * WEIGHT)
    }

    companion object {
        private const val MIN_NANOS = 300_000_000L
        private const val WEIGHT = 0.3

        /** Seconds to move [bytes] at [bytesPerSec]; null while the speed is unknown. */
        fun seconds(bytes: Long, bytesPerSec: Double): Long? =
            if (bytesPerSec <= 0.0) null else Math.ceil(bytes / bytesPerSec).toLong()
    }
}

/** What the catalog pass shows: its counts for the card's photos. */
data class CardSyncView(
    val previewsDone: Int = 0,
    val previewsLeft: Int = 0,
    val filesDone: Int = 0,
    val filesLeft: Int = 0,
    val bytesDone: Long = 0L,
    val bytesLeft: Long = 0L,
    /** Files the user asked for, still to come. */
    val askedLeft: Int = 0,
    val rateBytesPerSec: Double = 0.0,
    /** The backlog waits (paused); asked-for files still come. */
    val paused: Boolean = false,
    /** Card name of the file arriving now; "" when none. */
    val current: String = ""
) {
    fun toMap(): Map<String, Any> = mapOf(
        "previewsDone" to previewsDone,
        "previewsLeft" to previewsLeft,
        "filesDone" to filesDone,
        "filesLeft" to filesLeft,
        "bytesDone" to bytesDone,
        "bytesLeft" to bytesLeft,
        "askedLeft" to askedLeft,
        "rateBytesPerSec" to rateBytesPerSec,
        "paused" to paused,
        "current" to current
    )

    companion object {
        val EMPTY = CardSyncView()
    }
}

/**
 * What the catalog pass works on: the next step for the card's rows under the
 * user's settings. Order: files the user asked for (newest request first, a
 * batch oldest file first), then, unless paused, previews (newest photo first,
 * one per photo, the RAW's for a RAW+JPG pair) and, with full files, the
 * backlog oldest first. "New only" leaves the baseline alone.
 */
class CatalogPlanner(
    private val modes: SyncModes,
    private val paused: () -> Boolean,
    /** A file the camera refused lately waits its turn (UnreadableFiles). */
    private val waiting: (CardRow) -> Boolean = { false }
) {
    sealed class Step(val row: CardRow) {
        class Preview(row: CardRow) : Step(row)
        class Full(row: CardRow) : Step(row)
    }

    fun inScope(r: CardRow) = r.onCard && (modes.scope == CardScope.WHOLE_CARD || !r.baseline)

    /** Asked for and not on the phone yet. */
    fun asked(rows: Collection<CardRow>) =
        rows.filter { it.onCard && it.requestedMs > 0L && !it.downloaded }
            .sortedWith(compareByDescending<CardRow> { it.requestedMs }.thenBy { it.key })

    /** Full files the backlog will bring by itself (FULL mode). */
    fun backlogFulls(rows: Collection<CardRow>) =
        if (modes.fetch != FetchMode.FULL) {
            emptyList()
        } else {
            rows.filter { inScope(it) && !it.downloaded && it.requestedMs == 0L }.sortedBy { it.key }
        }

    /**
     * Photos still to get a preview, newest first, each with the file to ask:
     * the RAW's preview first, then the JPG's when the RAW has none.
     */
    fun previewsDue(rows: Collection<CardRow>): List<CardRow> {
        val wanted = modes.fetch == FetchMode.PREVIEWS || modes.instantPreview
        if (!wanted) return emptyList()
        val out = ArrayList<CardRow>()
        for ((_, photo) in rows.filter { it.onCard }.groupBy { it.photoKey }.toSortedMap(reverseOrder())) {
            if (photo.any { it.preview == CardRow.PREVIEW_FETCHED }) continue
            if (photo.none { inScope(it) }) continue
            // With full files, a preview only for a photo still to come.
            if (modes.fetch == FetchMode.FULL && photo.all { it.downloaded }) continue
            val ask = photo.filter { it.preview == CardRow.PREVIEW_NONE }
                .sortedByDescending { it.isRaw }
                .firstOrNull() ?: continue
            out.add(ask)
        }
        return out
    }

    fun next(rows: Collection<CardRow>, queueDrained: Boolean): Step? {
        asked(rows).firstOrNull { !waiting(it) }?.let { return Step.Full(it) }
        // New photos in the camera's queue come before the backlog.
        if (!queueDrained || paused()) return null
        previewsDue(rows).firstOrNull()?.let { return Step.Preview(it) }
        return backlogFulls(rows).firstOrNull { !waiting(it) }?.let { Step.Full(it) }
    }
}

/** What the catalog pass needs from the camera and the phone. */
interface CatalogIo {
    /** The ledger's rows for this camera's card. */
    fun loadRows(): List<CardRow>

    /** GET /cpreview/<folder>/<name>. */
    fun fetchPreview(row: CardRow): PreviewFetch

    /** Keeps a fetched preview (capped cache) and notes it in the ledger. */
    fun onPreview(row: CardRow, jpeg: ByteArray)

    /** The camera has no preview for this file: noted, not asked again. */
    fun noPreview(row: CardRow)

    /**
     * GET /cfile/<folder>/<name> into its partial file, verified, saved to the
     * phone, recorded as synced and as downloaded in the ledger. It may stop
     * early as [TransferControl.shouldPause] says; the partial file is kept,
     * and so it is when the link drops.
     */
    fun transfer(row: CardRow, control: TransferControl): TransferEnd

    /** Bytes of [row] kept from an earlier attempt (its partial file). */
    fun keptBytes(row: CardRow): Long = 0L

    /**
     * A /status between files: true when new photos wait in the camera's
     * queue (they go first), null when the camera started another session.
     */
    fun newArrivals(): Boolean?

    /** True once after the user asked for files (the rows are read again). */
    fun requestsChanged(): Boolean

    fun keepGoing(): Boolean

    fun publish(view: CardSyncView)

    fun log(message: String)
}

/**
 * One pass over the camera's card through its catalog: the files the user
 * asked for, then (unless paused) the previews and the full files the
 * settings call for, one step at a time on the camera's one connection. New
 * photos come first: every [pollIntervalNanos] between steps it checks the
 * camera's queue and gives way when something new waits there
 * ([Outcome.NEW_ARRIVALS]). Like the live pass, a download in flight is never
 * cut; Pause and Stop act between files. A file the camera refuses is set
 * aside for a growing wait while the others come.
 */
class CatalogPass(
    private val io: CatalogIo,
    private val planner: CatalogPlanner,
    /** The camera's queue had nothing left: the backlog may go (else only asked-for files). */
    private val queueDrained: Boolean,
    private val paused: () -> Boolean,
    private val nanoTime: () -> Long = System::nanoTime,
    private val pollIntervalNanos: Long = LiveSyncPass.POLL_INTERVAL_MS * 1_000_000L,
    private val resumes: ResumeBudget = ResumeBudget(),
    private val unreadable: UnreadableFiles = UnreadableFiles(),
    private val session: LiveSyncSession = LiveSyncSession()
) {
    enum class Outcome { DONE, STOPPED, CAMERA_RESTARTED, NEW_ARRIVALS }

    private val rows = LinkedHashMap<String, CardRow>()
    private var lastPoll = nanoTime()
    private var previewsDone = 0
    private var current: CardRow? = null
    private var currentRx = 0L
    private var baseRx = -1L
    private var baseNanos = 0L

    fun run(): Outcome {
        reload()
        try {
            while (true) {
                if (!io.keepGoing()) return Outcome.STOPPED
                if (io.requestsChanged()) reload()
                if (nanoTime() - lastPoll >= pollIntervalNanos) {
                    lastPoll = nanoTime()
                    when (io.newArrivals()) {
                        null -> return Outcome.CAMERA_RESTARTED
                        true -> return Outcome.NEW_ARRIVALS
                        false -> {}
                    }
                }
                when (val step = planner.next(rows.values, queueDrained)) {
                    null -> return Outcome.DONE
                    is CatalogPlanner.Step.Preview -> preview(step.row)
                    is CatalogPlanner.Step.Full -> full(step.row)
                }
            }
        } finally {
            current = null
            publish()
        }
    }

    private fun reload() {
        rows.clear()
        for (r in io.loadRows()) rows[r.rowKey] = r
        publish()
    }

    private fun update(r: CardRow) {
        rows[r.rowKey] = r
    }

    private fun preview(row: CardRow) {
        val t0 = nanoTime()
        // A network failure throws: the sync loop retries the connection.
        when (val answer = io.fetchPreview(row)) {
            is PreviewFetch.Jpeg -> {
                session.previewDone(answer.bytes.size.toLong(), nanoTime() - t0)
                io.onPreview(row, answer.bytes)
                update(row.copy(preview = CardRow.PREVIEW_FETCHED))
                previewsDone++
            }
            PreviewFetch.Busy -> {
                // Asked again on the next pass; this one moves on.
                update(row.copy(preview = CardRow.PREVIEW_UNAVAILABLE))
            }
            PreviewFetch.NotAvailable, PreviewFetch.Unsupported -> {
                io.noPreview(row)
                update(row.copy(preview = CardRow.PREVIEW_UNAVAILABLE))
            }
        }
        publish()
    }

    private fun full(row: CardRow) {
        val kept = io.keptBytes(row)
        current = row
        currentRx = kept
        baseRx = -1L
        val start = nanoTime()
        // Bytes kept from a lost link are resumed only within the budget.
        val mayResume = kept <= 0L || resumes.takeResume(start)
        if (!mayResume) io.log("Starting ${row.key} over: one resume every 5 min at most")
        publish()
        val end = try {
            io.transfer(row, control(row, mayResume))
        } catch (t: Throwable) {
            current = null
            if (!UnreadableFiles.isRefusal(t)) throw t
            unreadable.refused(row.key, nanoTime())
            io.log("Camera refused ${row.key}: ${t.message}; trying the next files")
            publish()
            return
        }
        current = null
        when (end) {
            is TransferEnd.Paused -> session.wireDone(maxOf(0L, end.keptBytes - maxOf(0L, baseRx)), nanoTime() - start)
            is TransferEnd.Done -> {
                unreadable.served(row.key)
                update(row.copy(downloaded = true, requestedMs = 0L))
                session.fileDone(
                    row.sizeBytes,
                    end.result.sizeBytes - end.result.resumedFromBytes,
                    nanoTime() - start,
                    priority = row.requestedMs > 0L
                )
            }
        }
        publish()
    }

    private fun control(row: CardRow, mayResume: Boolean) = object : TransferControl {
        override fun progress(receivedBytes: Long): LiveSyncView {
            if (baseRx < 0L) {
                baseRx = receivedBytes
                baseNanos = nanoTime()
            }
            currentRx = receivedBytes
            publish(recount = false)
            return LiveSyncView.EMPTY
        }

        // Never cut a download (the camera restarted when downloads were cut mid-file).
        override fun shouldPause() = false

        override val watermarkCap = Int.MAX_VALUE

        override val mayResume = mayResume
    }

    // Counts of the rows, taken between steps (not on every progress report).
    private var askedLeft = 0
    private var filesLeft = 0
    private var bytesLeft = 0L
    private var previewsLeft = 0

    /** What is left, paused or not: Pause holds it, the counts still say it. */
    private fun recount() {
        val all = rows.values
        val asked = planner.asked(all)
        val left = asked + planner.backlogFulls(all)
        askedLeft = asked.size
        filesLeft = left.size
        bytesLeft = left.sumOf { it.sizeBytes }
        previewsLeft = planner.previewsDue(all).size
    }

    fun view(): CardSyncView {
        val live = current
        val inflight = if (live != null) currentRx else 0L
        val measured = live != null && baseRx >= 0L
        return CardSyncView(
            previewsDone = previewsDone,
            previewsLeft = previewsLeft,
            filesDone = session.filesDone,
            filesLeft = filesLeft,
            bytesDone = session.bytesDone + inflight,
            bytesLeft = maxOf(0L, bytesLeft - inflight),
            askedLeft = askedLeft,
            rateBytesPerSec = session.rateBytesPerSec(
                if (measured) currentRx - baseRx else 0L,
                if (measured) nanoTime() - baseNanos else 0L
            ),
            paused = paused(),
            current = live?.name ?: ""
        )
    }

    private fun publish(recount: Boolean = true) {
        if (recount) recount()
        io.publish(view())
    }
}

/**
 * How the live pass treats each entry of the camera's queue. The default is
 * the sync before catalogs: every file downloaded, its preview first with the
 * instant preview setting, new arrivals told by seq.
 */
interface QueuePolicy {
    /** true/false: [entry] is a new photo / part of the backlog; null: by seq (arrived after we looked). */
    fun isNew(entry: ManifestEntry): Boolean? = null

    /** Download the full file; false: only acknowledge it once its preview is settled. */
    fun wantsFull(entry: ManifestEntry): Boolean = true

    /** Ask its preview (with PreviewPolicy's rules). */
    fun wantsPreview(entry: ManifestEntry): Boolean = true

    /** The backlog waits (Pause): new arrivals and photos asked for still come. */
    fun backlogPaused(): Boolean = false

    /** Work of higher rank waits outside the queue (files asked for on the card): end the pass between steps. */
    fun shouldYield(): Boolean = false

    companion object {
        val DEFAULT = object : QueuePolicy {}
    }
}

/**
 * The queue under the sync modes, with a camera that has a catalog: a new
 * photo (not in the baseline) is downloaded with full files, or only has its
 * preview fetched; a backlog photo is downloaded only with full files and the
 * whole card. Anything else is acknowledged without a download, so it frees
 * its queue slot for new shots: the catalog still serves it by name.
 */
class CatalogQueuePolicy(
    private val modes: SyncModes,
    private val rowOf: (ManifestEntry) -> CardRow,
    /** The photo (RAW+JPG pair) already has a preview on the phone. */
    private val photoHasPreview: (CardRow) -> Boolean,
    private val paused: () -> Boolean,
    private val askedWaiting: () -> Boolean
) : QueuePolicy {
    override fun isNew(entry: ManifestEntry) = !rowOf(entry).baseline

    override fun wantsFull(entry: ManifestEntry): Boolean {
        val r = rowOf(entry)
        if (r.downloaded) return false
        if (r.requestedMs > 0L) return true
        return modes.fetch == FetchMode.FULL && (modes.scope == CardScope.WHOLE_CARD || !r.baseline)
    }

    override fun wantsPreview(entry: ManifestEntry): Boolean {
        val r = rowOf(entry)
        if (r.preview != CardRow.PREVIEW_NONE || photoHasPreview(r)) return false
        val inScope = modes.scope == CardScope.WHOLE_CARD || !r.baseline
        return when (modes.fetch) {
            FetchMode.PREVIEWS -> inScope
            FetchMode.FULL -> modes.instantPreview && wantsFull(entry)
        }
    }

    override fun backlogPaused() = paused()

    override fun shouldYield() = askedWaiting()
}
