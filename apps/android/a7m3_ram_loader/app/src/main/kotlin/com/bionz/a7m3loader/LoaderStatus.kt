package com.bionz.a7m3loader

/**
 * Pure helpers that turn what RamLoadController and the camera report into UI states.
 * No Android types here, so the rules stay easy to read and to check.
 *
 * RamLoadController's messages are plain text (English in this repo, Spanish in the
 * owner's local copy). The UI shows localized resources per phase instead, and only
 * classifies ERROR messages so it can show a translated explanation; anything it does
 * not recognise is shown verbatim.
 */
internal object LoaderStatus {

    enum class ErrorKind { PERMISSION, USB_AUTO, NOT_FOUND, UNSUPPORTED_PID, ENTRY_AUTH, NO_SERVICE, UPLOAD, OTHER }

    /** [detail] is the variable part of the message (exception text, PID list), or the whole message for OTHER. */
    data class ControllerError(val kind: ErrorKind, val detail: String)

    private val errorPrefixes: List<Pair<String, ErrorKind>> = listOf(
        "USB permission denied" to ErrorKind.PERMISSION,
        "Permiso USB denegado" to ErrorKind.PERMISSION,
        "The camera is in USB Auto" to ErrorKind.USB_AUTO,
        "La cámara está en USB Auto" to ErrorKind.USB_AUTO,
        "Camera not found" to ErrorKind.NOT_FOUND,
        "No se detecta la cámara" to ErrorKind.NOT_FOUND,
        "PID Sony no soportado:" to ErrorKind.UNSUPPORTED_PID,
        "Unsupported Sony PID:" to ErrorKind.UNSUPPORTED_PID,
        "Entry authentication failed:" to ErrorKind.ENTRY_AUTH,
        "Falló la autenticación inicial:" to ErrorKind.ENTRY_AUTH,
        "The camera did not switch to service mode" to ErrorKind.NO_SERVICE,
        "La cámara no pasó a modo servicio" to ErrorKind.NO_SERVICE,
        "RAM upload failed:" to ErrorKind.UPLOAD,
        "Falló el envío a RAM:" to ErrorKind.UPLOAD,
    )

    fun classifyError(message: String): ControllerError {
        val m = message.trim()
        for ((prefix, kind) in errorPrefixes) {
            if (m.startsWith(prefix)) {
                val detail = when (kind) {
                    ErrorKind.UNSUPPORTED_PID, ErrorKind.ENTRY_AUTH, ErrorKind.UPLOAD ->
                        m.removePrefix(prefix).trim().removeSuffix(".").trim()
                    else -> ""
                }
                return ControllerError(kind, detail)
            }
        }
        return ControllerError(ErrorKind.OTHER, m)
    }

    /** What the camera's /tmp_bt/mlv2/receipt says about the install (markers from ram_launch_ilce7m3_usb.sh). */
    enum class ReceiptVerdict {
        /** No receipt read (yet). */
        NONE,
        /** A7M3_RAM_INSTALLED and nothing persistent changed. */
        OK,
        /** A7M3_RAM_PERSISTENT_CHANGED / A7M3_RAM_LOCKED: the core switched every mod off. */
        PERSISTENT_CHANGED,
        /** The launcher refused or failed (guard, verify, bad member, timeout, not ready). */
        REFUSED,
        /** A receipt without any marker we know. */
        UNKNOWN,
    }

    private val refusedMarkers = setOf(
        "A7M3_RAM_REFUSED", "A7M3_RAM_GUARD_REFUSED", "A7M3_RAM_VERIFY_FAILED",
        "A7M3_RAM_BAD_MEMBER", "A7M3_RAM_USB_TIMEOUT", "A7M3_RAM_NOT_READY",
    )

    fun receiptVerdict(receipt: String?): ReceiptVerdict {
        if (receipt.isNullOrBlank()) return ReceiptVerdict.NONE
        // Compare whole tokens: A7M3_RAM_PERSISTENT_UNCHANGED must never read as ..._CHANGED.
        val tokens = receipt.split(Regex("\\s+")).filter { it.isNotEmpty() }.toSet()
        return when {
            "A7M3_RAM_PERSISTENT_CHANGED" in tokens || "A7M3_RAM_LOCKED" in tokens -> ReceiptVerdict.PERSISTENT_CHANGED
            tokens.any { it in refusedMarkers } -> ReceiptVerdict.REFUSED
            "A7M3_RAM_INSTALLED" in tokens -> ReceiptVerdict.OK
            else -> ReceiptVerdict.UNKNOWN
        }
    }
}
