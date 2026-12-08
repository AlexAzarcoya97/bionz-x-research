package com.bionz.a7m3loader

import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager

/**
 * [SenserPipe] backed by Android's UsbDeviceConnection: bulk IN/OUT on the first
 * bulk endpoint pair of interface 0, plus the vendor control-OUT that pmca's
 * vendorRequestOut issues (bmRequestType = OUT | VENDOR | RECIPIENT_OTHER = 0x43).
 *
 * Host writes are split into <= [MAX_BULK] segments because
 * UsbDeviceConnection.bulkTransfer historically caps a single transfer; the
 * Senser protocol reads header.size bytes regardless of how the host framed the
 * bulk stream, so segmenting is safe.
 */
class AndroidSenserPipe(
    private val connection: UsbDeviceConnection,
    private val intf: UsbInterface,
    private val bulkIn: UsbEndpoint,
    private val bulkOut: UsbEndpoint,
    private val productId: Int,
    private val timeoutMs: Int = 8000,
) : SenserPipe {

    override fun write(data: ByteArray) {
        var offset = 0
        while (offset < data.size) {
            val len = minOf(MAX_BULK, data.size - offset)
            val sent = connection.bulkTransfer(bulkOut, data, offset, len, timeoutMs)
            if (sent < 0) throw SenserTransportException("bulk OUT failed at offset $offset (len $len)")
            if (sent == 0 && len > 0) throw SenserTransportException("bulk OUT wrote 0 of $len bytes")
            offset += sent
        }
    }

    override fun read(length: Int): ByteArray {
        val want = minOf(length, MAX_BULK)
        val buf = ByteArray(want)
        val got = connection.bulkTransfer(bulkIn, buf, want, timeoutMs)
        if (got < 0) throw SenserTransportException("bulk IN failed (wanted $want)")
        return buf.copyOf(got)
    }

    override fun controlOut(request: Int, value: Int, index: Int) {
        val r = connection.controlTransfer(VENDOR_OUT, request, value, index, null, 0, timeoutMs)
        if (r < 0) throw SenserTransportException("vendor control-out failed (req=$request)")
    }

    override fun productId(): Int = productId

    fun close() {
        runCatching { connection.releaseInterface(intf) }
        runCatching { connection.close() }
    }

    companion object {
        // OUT (0x00) | VENDOR (0x40) | RECIPIENT_OTHER (0x03).
        const val VENDOR_OUT = UsbConstants.USB_DIR_OUT or UsbConstants.USB_TYPE_VENDOR or 0x03
        const val MAX_BULK = 16384

        /**
         * Claim interface 0 and locate the first bulk IN/OUT endpoints, as pmca's
         * GenericUsbDriver does. force = true detaches the phone's own storage
         * driver when it took the Mass Storage interface.
         */
        fun open(manager: UsbManager, device: UsbDevice, timeoutMs: Int = 8000): AndroidSenserPipe {
            val intf = device.getInterface(0)
            var bulkIn: UsbEndpoint? = null
            var bulkOut: UsbEndpoint? = null
            for (i in 0 until intf.endpointCount) {
                val ep = intf.getEndpoint(i)
                if (ep.type != UsbConstants.USB_ENDPOINT_XFER_BULK) continue
                if (ep.direction == UsbConstants.USB_DIR_IN && bulkIn == null) bulkIn = ep
                if (ep.direction == UsbConstants.USB_DIR_OUT && bulkOut == null) bulkOut = ep
            }
            if (bulkIn == null || bulkOut == null) {
                throw SenserTransportException("No bulk IN/OUT endpoint pair on interface 0")
            }
            val connection = manager.openDevice(device)
                ?: throw SenserTransportException("openDevice returned null (permission not granted?)")
            if (!connection.claimInterface(intf, true)) {
                connection.close()
                throw SenserTransportException("claimInterface(0) was refused")
            }
            return AndroidSenserPipe(connection, intf, bulkIn, bulkOut, device.productId, timeoutMs)
        }
    }
}
