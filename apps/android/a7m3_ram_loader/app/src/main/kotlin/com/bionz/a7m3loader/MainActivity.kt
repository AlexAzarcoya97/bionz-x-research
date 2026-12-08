package com.bionz.a7m3loader

import android.app.Activity
import android.app.Dialog
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.LayerDrawable
import android.hardware.usb.UsbManager
import android.os.Build
import android.os.Bundle
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import com.bionz.a7m3loader.LoaderStatus.ErrorKind
import com.bionz.a7m3loader.LoaderStatus.ReceiptVerdict
import com.bionz.a7m3loader.RamLoadController.Phase
import org.json.JSONObject
import java.util.Locale

/**
 * Single-screen field UI for the ILCE-7M3 (FW 4.04) USB-to-RAM loader, drawn as a
 * vintage rangefinder body:
 * - top brushed-steel plate: engraved nameplate, a pilot LED driven by the USB mode /
 *   phase, and a viewfinder window with the checklist and the receipt status;
 * - leatherette body: the lens is the main trigger (Inject / Continue), its scale lights
 *   up block by block, and a cable-release button retries / resets;
 * - bottom plate: Modules sheet (from assets/manifest.json), Load, and the technical tape
 *   (live log + full receipt), hidden by default.
 *
 * The USB logic is unchanged: RamLoadController owns permissions, the 0C02 -> 0336
 * re-enumeration, the pinned assets and the upload. The UI only calls its public API,
 * through a LoaderSession that is kept across configuration changes.
 */
class MainActivity : Activity(), LoaderSession.Ui {

    private lateinit var session: LoaderSession

    private lateinit var pageScroll: ScrollView
    private lateinit var pageColumn: View
    private lateinit var topPlate: View
    private lateinit var bottomPlate: View
    private lateinit var pilotLed: PilotLedView
    private lateinit var viewfinder: ViewfinderView
    private lateinit var lens: LensTriggerView
    private lateinit var shutter: ShutterButtonView
    private lateinit var stepText: TextView
    private lateinit var hintText: TextView
    private lateinit var tapeCard: View
    private lateinit var receiptText: TextView
    private lateinit var logText: TextView
    private lateinit var modulesKey: MechanicalButtonView
    private lateinit var loadKey: MechanicalButtonView
    private lateinit var logKey: MechanicalButtonView

    private var modulesDialog: Dialog? = null
    private var modeLabel = ""
    private var topPad = 0
    private var bottomPad = 0

    /** Refresh the status whenever a USB device comes or goes. */
    private val usbWatcher = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context, intent: Intent) = render()
    }

    private val phase get() = session.phase
    private val verdict get() = LoaderStatus.receiptVerdict(session.receipt)

    /** DONE, but the receipt says the install did not go through cleanly. */
    private val doneWithWarning: Boolean
        get() = phase == Phase.DONE &&
            (verdict == ReceiptVerdict.PERSISTENT_CHANGED || verdict == ReceiptVerdict.REFUSED)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        bindViews()
        setUpEdgeToEdge()

        val retained = lastNonConfigurationInstance as? LoaderSession
        session = retained ?: LoaderSession(this).also { fresh ->
            if (savedInstanceState != null) {
                // The process was killed: keep the log and the last receipt, the USB flow starts over.
                fresh.restore(savedInstanceState.getCharSequence(KEY_LOG), savedInstanceState.getString(KEY_RECEIPT))
                fresh.logExpanded = savedInstanceState.getBoolean(KEY_LOG_EXPANDED)
                fresh.appendLog(getString(R.string.log_restored))
            } else {
                fresh.appendLog(getString(R.string.log_ready))
            }
        }

        modulesKey.glyph = MechanicalButtonView.Glyph.REEL
        modulesKey.caption = getString(R.string.key_modules)
        modulesKey.contentDescription = getString(R.string.modules_desc)
        loadKey.glyph = MechanicalButtonView.Glyph.CAMERA
        loadKey.caption = getString(R.string.key_load)
        loadKey.contentDescription = getString(R.string.load_desc)
        logKey.glyph = MechanicalButtonView.Glyph.GEAR
        logKey.caption = getString(R.string.key_log)
        shutter.caption = getString(R.string.shutter_caption)

        // Lens and LOAD key: the main flow (start, or continue once service mode is authorized).
        lens.setOnClickListener { runMainFlow() }
        loadKey.setOnClickListener { runMainFlow() }
        // Cable release: retry / restart from the current bus state; long press rescans USB.
        shutter.setOnClickListener {
            if (session.busy) toast(R.string.busy) else session.retry()
        }
        shutter.setOnLongClickListener {
            session.appendLog(getString(R.string.log_scan, describeBus()))
            render()
            true
        }
        modulesKey.setOnClickListener { showModulesSheet() }
        logKey.setOnClickListener { setLogExpanded(!session.logExpanded, animate = true) }
        findViewById<View>(R.id.copyButton).setOnClickListener { copyLog() }

        val filter = IntentFilter().apply {
            addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED)
            addAction(UsbManager.ACTION_USB_DEVICE_DETACHED)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(usbWatcher, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            registerReceiver(usbWatcher, filter)
        }

        // Show the current model, then follow it.
        logText.text = session.log
        lens.setProgress(session.blocksDone, progressTotal())
        setLogExpanded(session.logExpanded, animate = false)
        session.ui = this
        render()
    }

    private fun bindViews() {
        pageScroll = findViewById(R.id.pageScroll)
        pageColumn = findViewById(R.id.pageColumn)
        topPlate = findViewById(R.id.topPlate)
        bottomPlate = findViewById(R.id.bottomPlate)
        pilotLed = findViewById(R.id.pilotLed)
        viewfinder = findViewById(R.id.viewfinder)
        lens = findViewById(R.id.lens)
        shutter = findViewById(R.id.shutterButton)
        stepText = findViewById(R.id.stepText)
        hintText = findViewById(R.id.hintText)
        tapeCard = findViewById(R.id.tapeCard)
        receiptText = findViewById(R.id.receiptText)
        logText = findViewById(R.id.logText)
        modulesKey = findViewById(R.id.modulesKey)
        loadKey = findViewById(R.id.loadKey)
        logKey = findViewById(R.id.logKey)
    }

    /**
     * Draws the steel plates behind the status and navigation bars (Android 15 enforces this
     * for targetSdk 35; we opt in on older versions too so every device looks the same) and
     * pads them by the bar insets so nothing sits under the system icons.
     */
    private fun setUpEdgeToEdge() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            window.setDecorFitsSystemWindows(false)
        } else {
            @Suppress("DEPRECATION")
            window.decorView.systemUiVisibility = window.decorView.systemUiVisibility or
                View.SYSTEM_UI_FLAG_LAYOUT_STABLE or
                View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN or
                View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
        }
        topPad = topPlate.paddingTop
        bottomPad = bottomPlate.paddingBottom
        pageScroll.setOnApplyWindowInsetsListener { _, insets ->
            val l: Int
            val t: Int
            val r: Int
            val b: Int
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                l = bars.left; t = bars.top; r = bars.right; b = bars.bottom
            } else {
                @Suppress("DEPRECATION")
                run { l = insets.systemWindowInsetLeft; t = insets.systemWindowInsetTop; r = insets.systemWindowInsetRight; b = insets.systemWindowInsetBottom }
            }
            topPlate.setPadding(topPlate.paddingLeft, topPad + t, topPlate.paddingRight, topPlate.paddingBottom)
            bottomPlate.setPadding(bottomPlate.paddingLeft, bottomPlate.paddingTop, bottomPlate.paddingRight, bottomPad + b)
            pageColumn.setPadding(l, 0, r, 0)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                WindowInsets.CONSUMED
            } else {
                @Suppress("DEPRECATION")
                insets.consumeSystemWindowInsets()
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        render() // singleTop: the camera was (re)plugged while we were open
    }

    override fun onResume() {
        super.onResume()
        render()
    }

    override fun onRetainNonConfigurationInstance(): Any = session

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        val log = session.log
        outState.putCharSequence(KEY_LOG, log.subSequence((log.length - LoaderSession.SAVED_LOG_CHARS).coerceAtLeast(0), log.length).toString())
        outState.putString(KEY_RECEIPT, session.receipt)
        outState.putBoolean(KEY_LOG_EXPANDED, session.logExpanded)
    }

    override fun onDestroy() {
        modulesDialog?.dismiss()
        modulesDialog = null
        runCatching { unregisterReceiver(usbWatcher) }
        session.ui = null
        // A rotation hands the session to the next instance; leaving for good stops USB work.
        if (!isChangingConfigurations) session.close()
        super.onDestroy()
    }

    private fun runMainFlow() {
        if (session.busy) {
            toast(R.string.busy)
            return
        }
        if (phase != Phase.SERVICE_READY) lens.setProgress(0, progressTotal())
        session.startOrContinue()
    }

    // ---- LoaderSession.Ui (main thread) -------------------------------------

    override fun onSessionChanged() {
        if (session.blocksDone == 0) lens.setProgress(0, progressTotal())
        render()
    }

    override fun onProgressChanged() {
        lens.setProgress(session.blocksDone, progressTotal())
        render()
    }

    override fun onLogLine(line: String) {
        logText.append(line)
        if (session.logExpanded) pageScroll.post { pageScroll.fullScroll(View.FOCUS_DOWN) }
    }

    override fun onLogReset() {
        logText.text = session.log
    }

    // ---- rendering ---------------------------------------------------------

    private fun progressTotal() = if (session.blocksTotal > 0) session.blocksTotal else DEFAULT_BLOCKS

    private fun render() {
        renderCamera()
        renderAction()
        renderReceipt()
        renderViewfinder()
    }

    /** Pilot LED + USB mode, derived from the bus and the phase. */
    private fun renderCamera() {
        val pids = session.controller.sonyPids()
        val busLabel = when {
            SenserPids.SERVICE in pids -> getString(R.string.mode_service)
            SenserPids.MASS_STORAGE in pids -> getString(R.string.mode_mass)
            SenserPids.AUTO in pids -> getString(R.string.mode_auto)
            pids.isNotEmpty() -> getString(R.string.mode_unsupported, pidList(pids))
            else -> getString(R.string.mode_off)
        }
        val color: Int
        when {
            doneWithWarning -> {
                color = Vintage.LED_RED; modeLabel = getString(R.string.mode_locked)
            }
            phase == Phase.DONE -> {
                color = Vintage.LED_GREEN; modeLabel = getString(R.string.mode_done)
            }
            phase == Phase.ERROR -> {
                color = Vintage.LED_RED; modeLabel = busLabel
            }
            SenserPids.SERVICE in pids -> {
                color = Vintage.LED_ORANGE; modeLabel = busLabel
            }
            SenserPids.MASS_STORAGE in pids -> {
                color = Vintage.LED_AMBER; modeLabel = busLabel
            }
            pids.isNotEmpty() -> {
                color = Vintage.LED_RED; modeLabel = busLabel
            }
            else -> {
                color = Vintage.LED_OFF; modeLabel = busLabel
            }
        }
        pilotLed.setState(color, lit = color != Vintage.LED_OFF, pulsing = session.busy)
        val ledText = if (phase == Phase.ERROR) "${getString(R.string.mode_error)} · $modeLabel" else modeLabel
        pilotLed.contentDescription = getString(R.string.led_desc, ledText)
    }

    private fun renderViewfinder() {
        val ink = Vintage.PHOSPHOR
        val red = getColor(R.color.ink_error)
        val green = getColor(R.color.ink_success)
        val (receiptWord, receiptColor) = when (verdict) {
            ReceiptVerdict.OK -> getString(R.string.vf_receipt_ok) to green
            ReceiptVerdict.PERSISTENT_CHANGED -> getString(R.string.vf_receipt_locked) to red
            ReceiptVerdict.REFUSED -> getString(R.string.vf_receipt_refused) to red
            ReceiptVerdict.UNKNOWN -> getString(R.string.vf_receipt_unknown) to getColor(R.color.tape_amber)
            ReceiptVerdict.NONE ->
                if (phase == Phase.DONE) getString(R.string.vf_receipt_none) to red
                else getString(R.string.vf_receipt_pending) to Vintage.alpha(ink, 160)
        }
        val modeColor = when {
            phase == Phase.ERROR || doneWithWarning -> red
            phase == Phase.DONE -> green
            else -> getColor(R.color.vf_bright)
        }
        val lines = mutableListOf(
            getString(R.string.checklist) to ink,
            modeLabel.uppercase(Locale.getDefault()) to modeColor,
            "${getString(R.string.vf_receipt, receiptWord)}  ${getString(R.string.receipt_path)}" to receiptColor,
        )
        if (session.blocksTotal > 0) {
            lines += getString(R.string.vf_blocks, session.blocksDone, session.blocksTotal) to Vintage.alpha(ink, 200)
        }
        viewfinder.setLines(lines)
    }

    /** Lens action, step/hint captions and which controls are enabled. */
    private fun renderAction() {
        val done = phase == Phase.DONE
        val (step, label) = when (phase) {
            Phase.NEED_CAMERA -> R.string.step_prepare to R.string.act_searching
            Phase.ENTRY_RUNNING -> R.string.step_auth to R.string.act_auth
            Phase.WAIT_SERVICE -> R.string.step_switch to R.string.act_wait
            Phase.SERVICE_READY -> R.string.step_ready to R.string.act_continue
            Phase.STAGING -> R.string.step_upload to R.string.act_sending
            Phase.DONE -> (if (doneWithWarning) R.string.step_warning else R.string.step_done) to
                (if (doneWithWarning) R.string.act_check else R.string.act_done)
            Phase.ERROR -> R.string.step_stopped to R.string.act_retry
            Phase.IDLE -> R.string.step_prepare to R.string.act_inject
        }
        stepText.setText(step)
        stepText.setTextColor(
            getColor(
                when {
                    phase == Phase.ERROR || doneWithWarning -> R.color.ink_error
                    done -> R.color.ink_success
                    else -> R.color.lens_ink
                },
            ),
        )
        hintText.text = hintFor(phase)
        hintText.setTextColor(getColor(if (phase == Phase.ERROR || doneWithWarning) R.color.ink_error else R.color.ink_muted))

        val total = session.blocksTotal
        val status = when {
            total > 0 && (phase == Phase.STAGING || done) -> getString(R.string.lens_blocks, session.blocksDone, total)
            phase == Phase.ENTRY_RUNNING || phase == Phase.WAIT_SERVICE || phase == Phase.NEED_CAMERA ->
                getString(R.string.lens_working)
            else -> ""
        }
        val tone = when {
            doneWithWarning -> LensTriggerView.Tone.WARNING
            done -> LensTriggerView.Tone.SUCCESS
            else -> LensTriggerView.Tone.NORMAL
        }
        lens.setAction(getString(label), status, tone)
        val busy = session.busy
        lens.isEnabled = !busy && !done
        loadKey.isEnabled = !busy
        shutter.isEnabled = !busy
        if (done && total > 0 && session.blocksDone == 0) lens.setProgress(total, total)

        // Keep the screen awake while the camera is mid-handshake / mid-upload.
        if (busy || phase == Phase.SERVICE_READY) {
            window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        }
    }

    /** Localized explanation for the phase; ERROR messages are classified, unknown ones shown as is. */
    private fun hintFor(phase: Phase): String = when (phase) {
        Phase.IDLE -> getString(R.string.hint_idle)
        Phase.NEED_CAMERA -> getString(R.string.hint_looking)
        Phase.ENTRY_RUNNING -> getString(R.string.hint_entry)
        Phase.WAIT_SERVICE -> getString(R.string.hint_wait)
        Phase.SERVICE_READY -> getString(R.string.hint_ready)
        Phase.STAGING -> getString(R.string.hint_staging)
        Phase.DONE -> getString(
            when (verdict) {
                ReceiptVerdict.OK -> R.string.hint_done
                ReceiptVerdict.NONE -> R.string.hint_done_none
                ReceiptVerdict.UNKNOWN -> R.string.hint_done_unknown
                ReceiptVerdict.PERSISTENT_CHANGED -> R.string.hint_done_locked
                ReceiptVerdict.REFUSED -> R.string.hint_done_refused
            },
        )
        Phase.ERROR -> {
            val e = LoaderStatus.classifyError(session.message)
            when (e.kind) {
                ErrorKind.PERMISSION -> getString(R.string.err_permission)
                ErrorKind.USB_AUTO -> getString(R.string.err_usb_auto)
                ErrorKind.NOT_FOUND -> getString(R.string.err_not_found)
                ErrorKind.UNSUPPORTED_PID -> getString(R.string.err_unsupported, e.detail)
                ErrorKind.ENTRY_AUTH -> getString(R.string.err_entry_auth, e.detail)
                ErrorKind.NO_SERVICE -> getString(R.string.err_no_service)
                ErrorKind.UPLOAD -> getString(R.string.err_upload, e.detail)
                ErrorKind.OTHER -> e.detail
            }
        }
    }

    private fun renderReceipt() {
        val r = session.receipt?.trimEnd()
        receiptText.text = when {
            !r.isNullOrEmpty() -> r
            phase == Phase.DONE -> getString(R.string.receipt_none)
            else -> getString(R.string.receipt_none_yet)
        }
    }

    private fun describeBus(): String {
        val pids = session.controller.sonyPids()
        return if (pids.isEmpty()) getString(R.string.log_scan_none) else pidList(pids, withVendor = true)
    }

    private fun pidList(pids: Set<Int>, withVendor: Boolean = false): String =
        pids.sorted().joinToString(", ") { if (withVendor) "054C:%04X".format(it) else "%04X".format(it) }

    // ---- technical tape ----------------------------------------------------

    private fun setLogExpanded(expanded: Boolean, animate: Boolean) {
        session.logExpanded = expanded
        logKey.latched = expanded
        logKey.contentDescription = getString(if (expanded) R.string.log_hide_desc else R.string.log_show_desc)
        tapeCard.animate().cancel()
        if (expanded) {
            tapeCard.visibility = View.VISIBLE
            if (animate) {
                tapeCard.alpha = 0f
                tapeCard.translationY = -24f * resources.displayMetrics.density
                tapeCard.animate().alpha(1f).translationY(0f).setDuration(220).start()
                pageScroll.post { pageScroll.smoothScrollTo(0, tapeCard.top) }
            } else {
                tapeCard.alpha = 1f
                tapeCard.translationY = 0f
            }
        } else {
            tapeCard.visibility = View.GONE
        }
    }

    private fun copyLog() {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val text = buildString {
            append(session.log)
            session.receipt?.let { append("\n--- receipt ---\n").append(it) }
        }
        cm.setPrimaryClip(ClipData.newPlainText("a7m3-ram-loader-log", text))
        // Android 13+ shows its own clipboard confirmation.
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) toast(R.string.log_copied)
    }

    private fun toast(res: Int) = Toast.makeText(this, res, Toast.LENGTH_SHORT).show()

    // ---- modules sheet -----------------------------------------------------

    private data class ModuleEntry(val name: String, val bytes: Long, val sha: String)

    /** Reads the *.mod entries of assets/manifest.json (written by the pack builder). */
    private fun readManifestModules(): List<ModuleEntry>? = runCatching {
        val json = assets.open("manifest.json").use { it.readBytes().toString(Charsets.UTF_8) }
        val files = JSONObject(json).getJSONObject("files")
        files.keys().asSequence()
            .filter { it.endsWith(".mod") }
            .map { key ->
                val o = files.getJSONObject(key)
                ModuleEntry(key.removeSuffix(".mod"), o.optLong("bytes"), o.optString("sha256"))
            }
            .sortedBy { it.name.lowercase(Locale.US) }
            .toList()
    }.getOrNull()

    private fun showModulesSheet() {
        if (modulesDialog?.isShowing == true) return
        val d = resources.displayMetrics.density
        fun px(v: Float) = (v * d).toInt()

        val modules = readManifestModules()
        val sheet = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(px(22f), px(20f), px(22f), px(16f))
            background = paperBackground(d)
        }
        fun text(s: String, size: Float, tf: Typeface, color: Int, top: Float = 0f) = TextView(this).apply {
            text = s
            textSize = size
            typeface = tf
            setTextColor(color)
            setPadding(0, px(top), 0, 0)
        }
        val ink = getColor(R.color.paper_ink)
        val muted = getColor(R.color.paper_muted)
        sheet.addView(
            text(getString(R.string.sheet_title).uppercase(Locale.getDefault()), 15f, Vintage.SERIF, ink).apply {
                letterSpacing = 0.08f
                isAccessibilityHeading = true
            },
        )
        sheet.addView(text(getString(R.string.sheet_subtitle), 12f, Vintage.SERIF_PLAIN, muted, 2f))
        sheet.addView(rule(d))

        val rows = modules ?: EXPECTED_MODULES.map { ModuleEntry(it, 0, "") }
        if (modules == null) {
            sheet.addView(text(getString(R.string.sheet_no_manifest), 12f, Vintage.SERIF_PLAIN, getColor(R.color.paper_error), 6f))
        }
        rows.forEachIndexed { i, m ->
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
                setPadding(0, px(9f), 0, px(9f))
            }
            row.addView(
                text("%02d".format(Locale.US, i + 1), 12f, Vintage.MONO_BOLD, getColor(R.color.paper_index)).apply {
                    layoutParams = LinearLayout.LayoutParams(px(30f), ViewGroup.LayoutParams.WRAP_CONTENT)
                    importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
                },
            )
            val col = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            }
            col.addView(text(m.name, 16f, Vintage.SERIF, ink))
            if (m.sha.isNotEmpty()) {
                col.addView(
                    text("sha256 ${m.sha.take(16)}…", 10f, Vintage.MONO, muted).apply {
                        maxLines = 1
                        ellipsize = TextUtils.TruncateAt.END
                    },
                )
            }
            row.addView(col)
            if (m.bytes > 0) row.addView(text(formatBytes(m.bytes), 12f, Vintage.MONO_BOLD, ink))
            sheet.addView(row)
            if (i < rows.lastIndex) sheet.addView(rule(d, dashed = true))
        }
        sheet.addView(rule(d))

        val dialog = Dialog(this, R.style.Theme_A7M3_Sheet)
        val close = MechanicalButtonView(this).apply {
            glyph = MechanicalButtonView.Glyph.REEL
            caption = getString(R.string.sheet_close)
            layoutParams = LinearLayout.LayoutParams(px(140f), px(76f)).apply {
                gravity = Gravity.CENTER_HORIZONTAL
                topMargin = px(10f)
            }
            setOnClickListener { dialog.dismiss() }
        }
        sheet.addView(close)

        val scroller = ScrollView(this).apply { addView(sheet) }
        dialog.setContentView(scroller)
        val maxWidth = px(460f)
        dialog.window?.setLayout(
            minOf((resources.displayMetrics.widthPixels * 0.88f).toInt(), maxWidth),
            ViewGroup.LayoutParams.WRAP_CONTENT,
        )
        dialog.setOnDismissListener { if (modulesDialog === dialog) modulesDialog = null }
        modulesDialog = dialog
        dialog.show()
    }

    /** Aged datasheet paper with a darker border (programmatic GradientDrawables). */
    private fun paperBackground(d: Float): LayerDrawable {
        val edge = GradientDrawable().apply {
            cornerRadius = 10 * d
            setColor(getColor(R.color.paper_edge))
        }
        val paper = GradientDrawable(
            GradientDrawable.Orientation.TL_BR,
            intArrayOf(0xFFF3EBD6.toInt(), 0xFFE4D6B5.toInt(), 0xFFD6C49C.toInt()),
        ).apply {
            cornerRadius = 9 * d
            setStroke((1 * d).toInt().coerceAtLeast(1), 0x55FFFFFF)
        }
        return LayerDrawable(arrayOf(edge, paper)).apply {
            val i = (2 * d).toInt()
            setLayerInset(1, i, i, i, i)
        }
    }

    private fun rule(d: Float, dashed: Boolean = false): View = View(this).apply {
        layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ((if (dashed) 1 else 2) * d).toInt().coerceAtLeast(1),
        ).apply {
            topMargin = (6 * d).toInt()
            bottomMargin = (2 * d).toInt()
        }
        setBackgroundColor(if (dashed) 0x55B9A57E else getColor(R.color.paper_rule))
        importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
    }

    private fun formatBytes(b: Long): String = when {
        b >= 1024 * 1024 -> "%.1f MB".format(Locale.US, b / 1048576.0)
        b >= 1024 -> "%.1f KB".format(Locale.US, b / 1024.0)
        else -> "$b B"
    }

    private companion object {
        /** Scale shown before the first upload reports its real block count (44 for the v4+ packs). */
        const val DEFAULT_BLOCKS = 44
        const val KEY_LOG = "log"
        const val KEY_RECEIPT = "receipt"
        const val KEY_LOG_EXPANDED = "log_expanded"
        val EXPECTED_MODULES = listOf("Arrivederci", "Cine422", "FilmSims3D", "MenuTouchFull", "ModsTabLook", "RecipeLab")
    }
}
