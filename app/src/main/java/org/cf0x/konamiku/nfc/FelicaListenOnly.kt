package org.cf0x.konamiku.nfc

import android.app.Activity
import android.content.Intent
import android.nfc.NfcAdapter
import android.os.Build
import android.provider.Settings
import org.cf0x.konamiku.util.KonamikuLog as Log

/**
 * Keeps the NFC controller listening on NFC-F only while a card is active and MainActivity is in front.
 *
 * Phones with HCE services (payment apps, digital keys, nearby sharing...) route ISO-DEP to the host and so
 * answer NFC-A/B polls as well. A reader that polls both A and F, as PN532-style arcade readers do, activates
 * whichever technology answers first; A usually wins and the FeliCa read never happens. Captured on a
 * Xiaomi 25019PNF3C: 24 of 28 activations were ISO-DEP A-listen, reported to the host.
 *
 * `NfcAdapter.setDiscoveryTechnology` (API 35) narrows listening for one activity. `NfcActivityManager`
 * drops it when the activity pauses and re-applies it on resume, so background emulation still listens on
 * every technology. It and `enableReaderMode` exclude each other on the same activity (each throws
 * IllegalStateException while the other is set), so the physical-card scan brackets its reader mode with
 * [suspendForReaderMode] and [resumeAfterReaderMode]. Android 14 and older have no such API; there
 * `KonamikuModule` (LSPosed, in the NFC process) filters RF_DISCOVER instead.
 *
 * Main thread only.
 */
object FelicaListenOnly {

    private const val TAG = "KonamikU-ListenF"

    private var cardActive = false
    private var readerMode = false

    fun setCardActive(activity: Activity, active: Boolean) {
        cardActive = active
        apply(activity)
    }

    /** Call before `enableReaderMode` on [activity]. */
    fun suspendForReaderMode(activity: Activity) {
        readerMode = true
        notifyModule(activity, true)
        apply(activity)
    }

    /** Call after `disableReaderMode` on [activity]. */
    fun resumeAfterReaderMode(activity: Activity) {
        readerMode = false
        notifyModule(activity, false)
        apply(activity)
    }

    /** Pause/resume the Xposed RF_DISCOVER listen-F filter around reader mode (it would hide the poll). */
    private fun notifyModule(activity: Activity, active: Boolean) {
        runCatching {
            activity.sendBroadcast(
                Intent("org.cf0x.konamiku.ACTION_READER_MODE_CHANGED")
                    .setPackage("com.android.nfc")
                    .putExtra("active", active)
            )
        }
    }

    private fun apply(activity: Activity) {
        // Android 15/16: setDiscoveryTechnology works. On Android 17 (SDK 37) calling it
        // kills com.android.nfc (SIGKILL, ~20-30 ms after activation) -> skip the API at 37+
        // and let the Xposed RF_DISCOVER filter (KonamikuModule.setListenFOnly) do the
        // NFC-F-only narrowing instead.
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM ||
            Build.VERSION.SDK_INT >= 37) return
        if (activity.isDestroyed) return
        // Diagnostic only: `settings put global konamiku_debug_skip listenF` disables this.
        val debugSkip = runCatching {
            Settings.Global.getString(activity.contentResolver, "konamiku_debug_skip").orEmpty()
                .split(',').any { it.trim() == "listenF" }
        }.getOrDefault(false)
        if (debugSkip) {
            Log.i(TAG, "listenF skipped (debug)")
            return
        }
        val adapter = NfcAdapter.getDefaultAdapter(activity) ?: return
        val listenFOnly = cardActive && !readerMode
        runCatching {
            if (listenFOnly) {
                adapter.setDiscoveryTechnology(activity, NfcAdapter.FLAG_READER_DISABLE, NfcAdapter.FLAG_LISTEN_NFC_PASSIVE_F)
            } else {
                adapter.resetDiscoveryTechnology(activity)
            }
        }.onSuccess {
            Log.i(TAG, if (listenFOnly) "Discovery: listen NFC-F only, polling off" else "Discovery: platform default")
        }.onFailure {
            Log.w(TAG, "Discovery change failed (listenFOnly=$listenFOnly): ${it.javaClass.simpleName}: ${it.message}")
        }
    }
}
