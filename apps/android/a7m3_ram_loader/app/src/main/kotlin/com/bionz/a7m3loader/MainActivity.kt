package com.bionz.a7m3loader

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.graphics.drawable.GradientDrawable
import android.hardware.usb.UsbManager
import android.os.Build
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Single-screen field UI for the ILCE-7M3 (FW 4.04) USB-to-RAM loader, styled
 * like a Sony Alpha menu: a camera-status card with a mode LED, one large
 * primary action (Load / Continue), a 44-block progress bar, a success card
 * once the receipt is read, and the raw technical log tucked behind a toggle.
 * Pure framework widgets + XML drawables; no extra libraries.
 */
class MainActivity : Activity(), RamLoadController.Listener {

    private lateinit var controller: RamLoadController

    private lateinit var pageScroll: ScrollView
    private lateinit var led: View
    private lateinit var modelText: TextView
    private lateinit var modeText: TextView
    private lateinit var stepText: TextView
    private lateinit var hintText: TextView
    private lateinit var primaryButton: Button
    private lateinit var blocksText: TextView
    private lateinit var progressBar: ProgressBar
    private lateinit var receiptCard: View
    private lateinit var receiptBody: TextView
    private lateinit var receiptText: TextView
    private lateinit var errorCard: View
    private lateinit var errorText: TextView
    private lateinit var logToggle: TextView
    private lateinit var copyButton: Button
    private lateinit var logText: TextView

    private var phase = RamLoadController.Phase.IDLE
    private var receipt: String? = null
    private var logExpanded = false
    private var logLines = 0
    private val clock = SimpleDateFormat("HH:mm:ss", Locale.US)

    /** Refresh the status card whenever a USB device comes or goes. */
    private val usbWatcher = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context, intent: Intent) = renderCamera()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        pageScroll = findViewById(R.id.pageScroll)
        led = findViewById(R.id.led)
        modelText = findViewById(R.id.modelText)
        modeText = findViewById(R.id.modeText)
        stepText = findViewById(R.id.stepText)
        hintText = findViewById(R.id.hintText)
        primaryButton = findViewById(R.id.primaryButton)
        blocksText = findViewById(R.id.blocksText)
        progressBar = findViewById(R.id.progress)
        receiptCard = findViewById(R.id.receiptCard)
        receiptBody = findViewById(R.id.receiptBody)
        receiptText = findViewById(R.id.receiptText)
        errorCard = findViewById(R.id.errorCard)
        errorText = findViewById(R.id.errorText)
        logToggle = findViewById(R.id.logToggle)
        copyButton = findViewById(R.id.copyButton)
        logText = findViewById(R.id.logText)

        controller = RamLoadController(this, this)
        controller.registerReceiver()

        primaryButton.setOnClickListener {
            if (phase != RamLoadController.Phase.SERVICE_READY) resetRun()
            controller.startOrContinue()
        }
        findViewById<Button>(R.id.rescanButton).setOnClickListener {
            renderCamera()
            appendLog("USB scan: ${controller.describeBus()}")
        }
        logToggle.setOnClickListener { setLogExpanded(!logExpanded) }
        copyButton.setOnClickListener { copyLog() }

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

        setLogExpanded(false)
        renderAction(getString(R.string.btn_load))
        renderCamera()
        appendLog("Ready. Camera in Mass Storage, Bluetooth OFF: plug in the cable and press Load.")
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        renderCamera() // singleTop: the camera was (re)plugged while we were open
    }

    override fun onResume() {
        super.onResume()
        renderCamera()
    }

    override fun onDestroy() {
        runCatching { unregisterReceiver(usbWatcher) }
        controller.unregister()
        super.onDestroy()
    }

    // ---- RamLoadController.Listener (main thread) --------------------------

    override fun onState(phase: RamLoadController.Phase, message: String) {
        this.phase = phase
        appendLog("[${phase.name}] $message")
        renderAction(message)
        renderCamera()
    }

    override fun onLog(line: String) = appendLog(line)

    override fun onProgress(done: Int, total: Int) {
        progressBar.max = total
        progressBar.progress = done
        blocksText.text = "$done / $total"
    }

    override fun onReceipt(text: String) {
        receipt = text
        appendLog("receipt_read_ok")
    }

    override fun onContinueAvailable(available: Boolean) = renderAction(null)

    // ---- rendering ---------------------------------------------------------

    /** Status card: LED colour + USB mode, derived from the bus and the phase. */
    private fun renderCamera() {
        val pids = controller.sonyPids()
        val (color, mode) = when {
            phase == RamLoadController.Phase.DONE -> R.color.success to "Mods Active"
            SenserPids.SERVICE in pids -> R.color.accent to "Service Mode 0336"
            SenserPids.MASS_STORAGE in pids -> R.color.led_mass to "Mass Storage 0C02"
            SenserPids.AUTO in pids -> R.color.error to "USB Auto 0C01 · switch to Mass Storage"
            pids.isNotEmpty() -> R.color.error to "Unsupported PID " +
                pids.sorted().joinToString { "%04X".format(it) }
            else -> R.color.led_off to "Disconnected"
        }
        (led.background.mutate() as GradientDrawable).setColor(getColor(color))
        modeText.text = mode
        modeText.setTextColor(getColor(if (color == R.color.led_off) R.color.text_muted else color))
        modelText.setTextColor(
            getColor(if (pids.isEmpty() && phase != RamLoadController.Phase.DONE) R.color.text_secondary else R.color.text_primary),
        )
    }

    /** Action card + result cards for the current phase. [message] = controller detail, if any. */
    private fun renderAction(message: String?) {
        val busy = phase == RamLoadController.Phase.ENTRY_RUNNING ||
            phase == RamLoadController.Phase.WAIT_SERVICE ||
            phase == RamLoadController.Phase.STAGING
        val (step, label) = when (phase) {
            RamLoadController.Phase.ENTRY_RUNNING -> "Step 1 of 2 · Authentication" to R.string.btn_auth
            RamLoadController.Phase.WAIT_SERVICE -> "Step 1 of 2 · Mode switch" to R.string.btn_wait
            RamLoadController.Phase.SERVICE_READY -> "Step 2 of 2 · Upload to RAM" to R.string.btn_continue
            RamLoadController.Phase.STAGING -> "Step 2 of 2 · Upload to RAM" to R.string.btn_staging
            RamLoadController.Phase.DONE -> "Completed" to R.string.btn_done
            RamLoadController.Phase.ERROR -> "Stopped" to R.string.btn_retry
            else -> "Step 1 of 2 · Preparation" to R.string.btn_load
        }
        stepText.text = step
        stepText.setTextColor(
            getColor(
                when (phase) {
                    RamLoadController.Phase.DONE -> R.color.success
                    RamLoadController.Phase.ERROR -> R.color.error
                    else -> R.color.accent
                },
            ),
        )
        if (message != null) {
            hintText.text = when (phase) {
                RamLoadController.Phase.IDLE, RamLoadController.Phase.NEED_CAMERA ->
                    "Connect the camera over USB-OTG and press the button. Android asks for USB permission twice."
                RamLoadController.Phase.ERROR -> "Check the message below and try again."
                else -> message
            }
        }

        primaryButton.text = getString(label)
        val done = phase == RamLoadController.Phase.DONE
        primaryButton.setBackgroundResource(if (done) R.drawable.bg_btn_success else R.drawable.bg_btn_primary)
        primaryButton.isEnabled = !busy && !done
        primaryButton.alpha = if (busy) 0.85f else 1f

        progressBar.progressDrawable = getDrawable(if (done) R.drawable.progress_track_done else R.drawable.progress_track)
        if (done && progressBar.progress == 0) progressBar.progress = progressBar.max

        receiptCard.visibility = if (done) View.VISIBLE else View.GONE
        if (done) {
            val r = receipt?.trimEnd()
            receiptBody.text = getString(if (r != null) R.string.receipt_body else R.string.receipt_body_none)
            receiptText.visibility = if (r.isNullOrEmpty()) View.GONE else View.VISIBLE
            receiptText.text = r ?: ""
            pageScroll.post { pageScroll.smoothScrollTo(0, receiptCard.top) }
        }

        val failed = phase == RamLoadController.Phase.ERROR
        errorCard.visibility = if (failed) View.VISIBLE else View.GONE
        if (failed && message != null) errorText.text = message

        // Keep the screen awake while the camera is mid-handshake / mid-upload.
        if (busy || phase == RamLoadController.Phase.SERVICE_READY) {
            window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        }
    }

    private fun resetRun() {
        receipt = null
        progressBar.progress = 0
        blocksText.text = "0 / ${progressBar.max}"
    }

    // ---- technical log -----------------------------------------------------

    private fun setLogExpanded(expanded: Boolean) {
        logExpanded = expanded
        logText.visibility = if (expanded) View.VISIBLE else View.GONE
        copyButton.visibility = if (expanded) View.VISIBLE else View.GONE
        updateLogToggle()
        if (expanded) pageScroll.post { pageScroll.fullScroll(View.FOCUS_DOWN) }
    }

    private fun updateLogToggle() {
        val arrow = if (logExpanded) "▴" else "▾"
        val label = getString(if (logExpanded) R.string.log_hide else R.string.log_show)
        logToggle.text = "$arrow  $label  ($logLines)"
    }

    private fun appendLog(line: String) {
        logText.append("${clock.format(Date())}  $line\n")
        logLines++
        updateLogToggle()
        if (logExpanded) pageScroll.post { pageScroll.fullScroll(View.FOCUS_DOWN) }
    }

    private fun copyLog() {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("a7m3-ram-loader-log", logText.text))
        Toast.makeText(this, R.string.log_copied, Toast.LENGTH_SHORT).show()
    }
}
