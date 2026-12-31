package com.theslugger.yamabiko.data

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import androidx.core.content.ContextCompat

data class InstalledAppEntry(
    val packageName: String,
    val label: String,
    val isSystem: Boolean,
    val hasLauncher: Boolean
)

enum class AppListPermissionStatus {
    GRANTED,
    OEM_PERMISSION_DENIED,
    RESTRICTED_EMPTY
}

data class AppListLoadResult(
    val apps: List<InstalledAppEntry>,
    val status: AppListPermissionStatus,
    val supportsOemRuntimePermission: Boolean
)

/**
 * Handles both standard Android `QUERY_ALL_PACKAGES` and Chinese OEM T/TAF 108-2022 runtime
 * `com.android.permission.GET_INSTALLED_APPS` (MIUI/HyperOS, ColorOS, OriginOS, HarmonyOS),
 * including silent "blank pass" (空白通行证) detection when a ROM returns an empty app list.
 */
object AppListPermissionHelper {
    const val OEM_GET_INSTALLED_APPS = "com.android.permission.GET_INSTALLED_APPS"

    fun supportsOemRuntimePermission(pm: PackageManager): Boolean {
        return try {
            pm.getPermissionInfo(OEM_GET_INSTALLED_APPS, 0)
            true
        } catch (_: Exception) {
            false
        }
    }

    fun isOemPermissionGranted(context: Context): Boolean {
        if (!supportsOemRuntimePermission(context.packageManager)) return true
        return ContextCompat.checkSelfPermission(context, OEM_GET_INSTALLED_APPS) ==
            PackageManager.PERMISSION_GRANTED
    }

    internal fun classifyStatus(
        supportsOem: Boolean,
        oemGranted: Boolean,
        nonSelfAppCount: Int
    ): AppListPermissionStatus {
        if (supportsOem && !oemGranted) return AppListPermissionStatus.OEM_PERMISSION_DENIED
        // Every Android device has dozens of installed packages; <= 1 non-self package signals
        // a ROM-level privacy block or MIUI "blank pass" (空白通行证).
        if (nonSelfAppCount <= 1) return AppListPermissionStatus.RESTRICTED_EMPTY
        return AppListPermissionStatus.GRANTED
    }

    fun loadInstalledAppsWithStatus(context: Context): AppListLoadResult {
        val pm = context.packageManager
        val selfPkg = context.packageName
        val supportsOem = supportsOemRuntimePermission(pm)
        val oemGranted = !supportsOem ||
            ContextCompat.checkSelfPermission(context, OEM_GET_INSTALLED_APPS) ==
            PackageManager.PERMISSION_GRANTED

        val byPkg = LinkedHashMap<String, InstalledAppEntry>()

        // 1. Primary: PackageManager.getInstalledApplications
        val installed = try {
            pm.getInstalledApplications(PackageManager.GET_META_DATA)
        } catch (_: Exception) {
            emptyList()
        }
        val launcherPkgs = HashSet<String>()
        val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val launchActivities = try {
            pm.queryIntentActivities(launcherIntent, 0)
        } catch (_: Exception) {
            emptyList()
        }
        for (ri in launchActivities) {
            val pkg = ri.activityInfo?.packageName ?: continue
            if (pkg == selfPkg) continue
            launcherPkgs.add(pkg)
            if (!byPkg.containsKey(pkg)) {
                val appInfo = ri.activityInfo?.applicationInfo
                val isSystem = appInfo != null &&
                    (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                    (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
                val label = try {
                    ri.loadLabel(pm)?.toString()?.takeIf { it.isNotBlank() } ?: pkg
                } catch (_: Exception) {
                    pkg
                }
                byPkg[pkg] = InstalledAppEntry(pkg, label, isSystem, hasLauncher = true)
            }
        }

        for (info in installed) {
            val pkg = info.packageName
            if (pkg == selfPkg) continue
            val isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                (info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
            val hasLauncher = launcherPkgs.contains(pkg) || pm.getLaunchIntentForPackage(pkg) != null
            val label = try {
                pm.getApplicationLabel(info).toString().ifBlank { pkg }
            } catch (_: Exception) {
                pkg
            }
            byPkg[pkg] = InstalledAppEntry(pkg, label, isSystem, hasLauncher)
        }

        val sorted = byPkg.values.sortedBy { it.label.lowercase() }
        val status = classifyStatus(supportsOem, oemGranted, sorted.size)
        return AppListLoadResult(
            apps = sorted,
            status = status,
            supportsOemRuntimePermission = supportsOem
        )
    }

    fun openAppPermissionSettings(context: Context) {
        val details = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", context.packageName, null)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        try {
            context.startActivity(details)
        } catch (_: Exception) {
            try {
                context.startActivity(
                    Intent(Settings.ACTION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                )
            } catch (_: Exception) {}
        }
    }
}
