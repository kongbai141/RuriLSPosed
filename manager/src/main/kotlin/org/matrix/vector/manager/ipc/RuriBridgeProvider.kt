package org.matrix.vector.manager.ipc

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.net.Uri
import android.os.Binder
import android.os.Bundle
import android.os.IBinder
import android.os.Process
import org.matrix.vector.ipc.IVectorDaemon
import org.matrix.vector.manager.Constants
import org.matrix.vector.manager.logI
import org.matrix.vector.manager.logW

/**
 * Direct Binder rendezvous provider for RuriHV NS-EL2 deployments without Zygisk system_server hooks.
 */
class RuriBridgeProvider : ContentProvider() {

    override fun onCreate(): Boolean = true

    override fun call(method: String, arg: String?, extras: Bundle?): Bundle? {
        val callingUid = Binder.getCallingUid()
        val callingPid = Binder.getCallingPid()

        return when (method) {
            METHOD_SEND_DAEMON -> {
                if (callingUid != 0 && callingUid != Process.SYSTEM_UID) {
                    return null
                }
                val binder = extras?.getBinder(KEY_BINDER) ?: return null
                installDaemonBinder(binder)
                Bundle().apply { putBoolean(KEY_OK, true) }
            }

            METHOD_GET_APP_BINDER -> {
                val d = awaitDaemon(2500L) ?: return null
                val procName = arg?.takeIf { it.isNotBlank() } ?: return null
                val hb = extras?.getBinder(KEY_HEARTBEAT) ?: return null
                val appService =
                    runCatching { d.attachProcess(callingUid, callingPid, procName, hb) }
                        .getOrNull() ?: return null
                Bundle().apply { putBinder(KEY_BINDER, appService.asBinder()) }
            }

            METHOD_GET_MANAGER_BINDER -> {
                if (callingUid != Process.myUid()) {
                    return null
                }
                val mgr = obtainLocalManagerBinder() ?: return null
                Bundle().apply { putBinder(KEY_BINDER, mgr) }
            }

            else -> null
        }
    }

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?,
    ): Cursor? = null

    override fun getType(uri: Uri): String? = null

    override fun insert(uri: Uri, values: ContentValues?): Uri? = null

    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = 0

    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?,
    ): Int = 0

    companion object {
        const val METHOD_SEND_DAEMON = "SEND_DAEMON"
        const val METHOD_GET_APP_BINDER = "GET_APP_BINDER"
        const val METHOD_GET_MANAGER_BINDER = "GET_MANAGER_BINDER"
        const val KEY_BINDER = "binder"
        const val KEY_HEARTBEAT = "heartbeat"
        const val KEY_OK = "ok"

        private val waitLock = Object()
        private val localHeartbeat = Binder()
        @Volatile private var daemonBinder: IBinder? = null
        @Volatile private var daemon: IVectorDaemon? = null
        @Volatile private var managerBinder: IBinder? = null

        private val deathRecipient = IBinder.DeathRecipient {
            synchronized(waitLock) {
                daemonBinder = null
                daemon = null
                managerBinder = null
            }
        }

        private fun awaitDaemon(timeoutMs: Long): IVectorDaemon? {
            daemon?.let { return it }
            val deadline = android.os.SystemClock.uptimeMillis() + timeoutMs
            synchronized(waitLock) {
                while (daemon == null) {
                    val rem = deadline - android.os.SystemClock.uptimeMillis()
                    if (rem <= 0L) break
                    runCatching { waitLock.wait(rem) }
                }
                return daemon
            }
        }

        private fun installDaemonBinder(binder: IBinder) {
            var changed = false
            synchronized(waitLock) {
                if (daemonBinder === binder && binder.isBinderAlive) {
                    changed = false
                } else {
                    runCatching { daemonBinder?.unlinkToDeath(deathRecipient, 0) }
                    daemonBinder = binder
                    daemon = IVectorDaemon.Stub.asInterface(binder)
                    managerBinder = null
                    runCatching { binder.linkToDeath(deathRecipient, 0) }
                    waitLock.notifyAll()
                    changed = true
                }
            }
            if (changed) {
                logI("ipc: connected RuriBridgeProvider to VectorDaemon")
            }
            if (changed || org.matrix.vector.manager.di.ServiceLocator.service.value == null) {
                obtainLocalManagerBinder()?.let { Constants.setBinder(it) }
            }
        }

        fun obtainLocalManagerBinder(): IBinder? {
            managerBinder?.takeIf { it.isBinderAlive }?.let { return it }
            val d = daemon ?: return null
            return runCatching {
                    val pkg = org.matrix.vector.manager.BuildConfig.MANAGER_PACKAGE_NAME
                    val fw =
                        d.attachProcess(Process.myUid(), Process.myPid(), pkg, localHeartbeat)
                    fw?.requestManagerService()?.also { managerBinder = it }
                }
                .onFailure { e -> logW("ipc: obtainLocalManagerBinder failed", e) }
                .getOrNull()
        }
    }
}
