package org.matrix.vector.daemon.env

import android.annotation.SuppressLint
import android.os.Build
import android.os.Process
import android.util.Log
import org.matrix.vector.daemon.data.FileSystem

@SuppressLint("UnsafeDynamicallyLoadedCode")
object RuriHvBridge {
  private const val TAG = "RuriHvBridge"

  init {
    runCatching {
          val classPath = System.getProperty("java.class.path") ?: ""
          if (classPath.endsWith(".apk")) {
            val abi =
                if (Process.is64Bit()) Build.SUPPORTED_64_BIT_ABIS[0]
                else Build.SUPPORTED_32_BIT_ABIS[0]
            System.load("$classPath!/lib/$abi/${System.mapLibraryName("daemon")}")
          } else {
            System.loadLibrary("daemon")
          }
        }
        .onFailure { Log.e(TAG, "Failed to load libdaemon.so", it) }
  }

  @Volatile
  var isActive: Boolean = false
    private set

  @JvmStatic private external fun ensureEl2ModuleNative(koPath: String): Int

  @JvmStatic private external fun syncScopedUidsNative(uids: IntArray): Int

  fun start() {
    val koCandidate = FileSystem.daemonApkPath.parent?.resolve("el2/ruri_lsposed.ko")?.toFile()
    val path = koCandidate?.takeIf { it.isFile }?.absolutePath ?: ""
    val modId = runCatching { ensureEl2ModuleNative(path) }.getOrDefault(-1)
    isActive = modId > 0
    if (modId > 0) {
      Log.i(TAG, "Connected to RuriHV NS-EL2 module ruri_lsposed (mod_id=$modId)")
      syncScopedUids(emptySet())
    } else {
      Log.w(TAG, "RuriHV NS-EL2 module not active (rc=$modId)")
    }
  }

  fun syncScopedUids(uids: Set<Int>) {
    val sorted = uids.filter { it >= 0 }.sorted().toIntArray()
    val rc = runCatching { syncScopedUidsNative(sorted) }.getOrDefault(-1)
    if (rc == 0) {
      Log.d(TAG, "Synced ${sorted.size} scoped UIDs to RuriHV NS-EL2")
    }
  }
}
