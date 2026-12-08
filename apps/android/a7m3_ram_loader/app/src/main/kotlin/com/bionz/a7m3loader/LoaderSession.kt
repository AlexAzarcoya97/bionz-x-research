package com.bionz.a7m3loader

import android.content.Context
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Owns the RamLoadController and the screen's model so a load survives a configuration
 * change (rotation, dark-mode switch, resize): MainActivity hands this object over with
 * onRetainNonConfigurationInstance and re-attaches to it. The controller only ever sees
 * this listener; the activity that is currently shown is attached as [ui] and is dropped
 * in onDestroy, so no destroyed activity is kept alive.
 *
 * All callbacks arrive on the main thread (RamLoadController posts them there).
 */
internal class LoaderSession(context: Context) : RamLoadController.Listener {

    interface Ui {
        fun onSessionChanged()
        fun onLogLine(line: String)
        /** The log was trimmed at the start: redraw it whole from [log]. */
        fun onLogReset()
        fun onProgressChanged()
    }

    val controller = RamLoadController(context.applicationContext, this)

    var ui: Ui? = null

    var phase = RamLoadController.Phase.IDLE
        private set
    var message = ""
        private set
    var receipt: String? = null
        private set
    var blocksDone = 0
        private set
    var blocksTotal = 0
        private set
    var continueAvailable = false
        private set
    var logExpanded = false

    private val logBuffer = StringBuilder()
    private val clock = SimpleDateFormat("HH:mm:ss", Locale.US)

    val log: CharSequence get() = logBuffer

    val busy: Boolean
        get() = phase == RamLoadController.Phase.ENTRY_RUNNING ||
            phase == RamLoadController.Phase.WAIT_SERVICE ||
            phase == RamLoadController.Phase.STAGING

    init {
        controller.registerReceiver()
    }

    // ---- RamLoadController.Listener ------------------------------------------

    override fun onState(phase: RamLoadController.Phase, message: String) {
        this.phase = phase
        this.message = message
        appendLog("[${phase.name}] $message")
        ui?.onSessionChanged()
    }

    override fun onLog(line: String) = appendLog(line)

    override fun onProgress(done: Int, total: Int) {
        blocksDone = done
        blocksTotal = total
        ui?.onProgressChanged()
    }

    override fun onReceipt(text: String) {
        receipt = text
        appendLog("receipt_read_ok")
        ui?.onSessionChanged()
    }

    override fun onContinueAvailable(available: Boolean) {
        continueAvailable = available
        ui?.onSessionChanged()
    }

    // ---- actions ---------------------------------------------------------------

    /** Main trigger: a fresh run clears the previous result unless we are continuing in service mode. */
    fun startOrContinue() {
        if (busy) return
        if (phase != RamLoadController.Phase.SERVICE_READY) clearRun()
        controller.startOrContinue()
    }

    /** Retry / reset: always clears the previous result first. */
    fun retry() {
        if (busy) return
        clearRun()
        controller.startOrContinue()
    }

    private fun clearRun() {
        receipt = null
        blocksDone = 0
        ui?.onSessionChanged()
    }

    fun appendLog(line: String) {
        val stamped = "${clock.format(Date())}  $line\n"
        logBuffer.append(stamped)
        if (logBuffer.length > MAX_LOG_CHARS) {
            // Drop whole lines from the start so the tape never grows without bound.
            val cut = logBuffer.indexOf("\n", logBuffer.length - MAX_LOG_CHARS * 3 / 4)
            if (cut > 0) {
                logBuffer.delete(0, cut + 1)
                ui?.onLogReset()
                return
            }
        }
        ui?.onLogLine(stamped)
    }

    /** Restores the log and the last receipt after the process was killed (USB state cannot survive that). */
    fun restore(savedLog: CharSequence?, savedReceipt: String?) {
        if (!savedLog.isNullOrEmpty()) logBuffer.append(savedLog)
        receipt = savedReceipt
    }

    fun close() {
        ui = null
        controller.unregister()
    }

    companion object {
        const val MAX_LOG_CHARS = 48_000
        /** What goes into the saved-instance Bundle (keeps it far below the binder limit). */
        const val SAVED_LOG_CHARS = 24_000
    }
}
