package org.cf0x.konamiku.xposed

import android.app.Application
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.Uri
import android.nfc.cardemulation.NfcFCardEmulation
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import io.github.libxposed.api.XposedModule
import io.github.libxposed.api.XposedModuleInterface.ModuleLoadedParam
import io.github.libxposed.api.XposedModuleInterface.PackageLoadedParam
import org.cf0x.konamiku.util.KonamikuLog as Log
import org.cf0x.konamiku.util.LogLevel
import org.luckypray.dexkit.DexKitBridge
import java.lang.reflect.Method

class KonamikuModule : XposedModule() {

    companion object {
        const val ACTION_LOG_LEVEL_CHANGED = "org.cf0x.konamiku.ACTION_LOG_LEVEL_CHANGED"
        const val ACTION_PMM_CONFIG_CHANGED = "org.cf0x.konamiku.ACTION_PMM_CONFIG_CHANGED"
        const val ACTION_READER_MODE_CHANGED = "org.cf0x.konamiku.ACTION_READER_MODE_CHANGED"
        private const val TARGET_NFC_PKG = "com.android.nfc"
        private const val KONAMIKU_PKG = "org.cf0x.konamiku"
        private const val PROVIDER_AUTHORITY = "org.cf0x.konamiku.pmmconfig"
        private const val MIUI_TSM_PKG = "com.miui.tsmclient"
    }

    private data class ResolvedNfcHooks(
        val isInForegroundMethods: List<Method>,
        val entryOnCreateMethods: List<Method>
    )

    @Volatile
    var pmmState: PmmState = PmmState.NOT_ATTEMPTED
        private set

    @Volatile
    private var pmmInjected = false

    @Volatile
    private var pmmUserEnabled: Boolean? = null

    @Volatile
    private var configReceiverRegistered = false

    /** True while KonamikU's HCE-F service is the enabled one, as NfcService sees it. */
    @Volatile
    private var konamikuFServiceEnabled = false

    /** True while the app has Android reader-mode (NFC 识别) active: stop filtering RF_DISCOVER. */
    @Volatile
    private var readerModeActive = false

    override fun onModuleLoaded(param: ModuleLoadedParam) {
        Log.i("KonamikU", "Loaded in ${param.processName}")
    }

    /**
     * Diagnostic only: comma separated hook ids from Settings.Global "konamiku_debug_skip"
     * (e.g. `settings put global konamiku_debug_skip validation,service`).
     * Unset/empty -> normal behaviour, nothing skipped.
     */
    private fun debugSkip(): Set<String> = runCatching {
        val ctx = nfcContext() ?: return@runCatching emptySet<String>()
        Settings.Global.getString(ctx.contentResolver, "konamiku_debug_skip").orEmpty()
            .split(',').map { it.trim() }.filter { it.isNotEmpty() }.toSet()
    }.getOrDefault(emptySet())

    override fun onPackageLoaded(param: PackageLoadedParam) {
        if (param.packageName != TARGET_NFC_PKG) return
        refreshLogLevel()
        Log.i("KonamikU", "NFC process found: pid=${android.os.Process.myPid()}")

        val skip = debugSkip()
        android.util.Log.i("KonamikU-DBG", "onPackageLoaded pid=${android.os.Process.myPid()} skip=${skip.joinToString(",")}")
        if (skip.isNotEmpty()) Log.i("KonamikU", "debugSkip=${skip.joinToString(",")}")
        if ("validation" !in skip) hookNfcValidation(param)
        val resolved = resolveHooksWithDexKit(param)
        if ("foreground" !in skip) hookForegroundValidation(resolved?.isInForegroundMethods.orEmpty())
        if ("entry" !in skip) hookNfcAppForPmmtool(param, resolved?.entryOnCreateMethods.orEmpty())
        if ("service" !in skip) hookNfcFServiceChanges(param)
        if ("miui" !in skip) hookMiuiSwipeCardPopup()
        if ("bgemu" !in skip) hookBackgroundEmulation(param)
    }

    /** Background-emulation switch, mirrored from the app via PmmConfigProvider. */
    private fun isBackgroundEmuEnabled(): Boolean = runCatching {
        val ctx = nfcContext() ?: return@runCatching false
        ctx.contentResolver.query(
            Uri.parse("content://$PROVIDER_AUTHORITY/background_emu"),
            null, null, null, null
        )?.use { c -> if (c.moveToFirst()) c.getInt(0) == 1 else false } ?: false
    }.getOrDefault(false)

    /**
     * With "background emulation" enabled, keep ForegroundUtils believing our UID is
     * still in the foreground: the platform normally fires onUidToBackground when the
     * app leaves the foreground and EnabledNfcFServices then unregisters the HCE-F
     * service, which is why the card stopped answering in the background. The
     * IMPORTANCE_GONE transition (process died) is passed through untouched.
     */
    private fun hookBackgroundEmulation(param: PackageLoadedParam) {
        runCatching {
            val cls = Class.forName("com.android.nfc.ForegroundUtils", false, param.defaultClassLoader)
            val method = cls.getDeclaredMethod(
                "onUidImportance",
                Int::class.javaPrimitiveType,
                Int::class.javaPrimitiveType
            )
            hook(method).intercept { chain ->
                val uid = chain.args.getOrNull(0) as? Int
                val importance = chain.args.getOrNull(1) as? Int
                val konamikuUid = runCatching {
                    nfcContext()?.packageManager?.getPackageUid(KONAMIKU_PKG, 0)
                }.getOrNull()
                if (uid != null && konamikuUid != null && uid == konamikuUid &&
                    importance != null &&
                    importance != android.app.ActivityManager.RunningAppProcessInfo.IMPORTANCE_GONE &&
                    isBackgroundEmuEnabled()
                ) {
                    android.util.Log.i("KonamikU-DBG",
                        "onUidImportance uid=$uid importance=$importance -> kept foreground (bg emu)")
                    null
                } else {
                    chain.proceed()
                }
            }
            android.util.Log.i("KonamikU-DBG", "ForegroundUtils.onUidImportance hook installed")
            Log.i("KonamikU", "Background emulation hook installed: ForegroundUtils.onUidImportance")
        }.onFailure { e ->
            Log.w("KonamikU", "Background emulation hook unavailable: ${e.message}")
        }
    }

    /** Resolves internal NFC classes/methods dynamically via DexKit. */
    private fun resolveHooksWithDexKit(param: PackageLoadedParam): ResolvedNfcHooks? {
        val apkPath = param.applicationInfo.sourceDir?.takeIf { it.isNotBlank() } ?: return null
        if (!loadModuleNativeLibrary("dexkit")) return null

        return runCatching {
            DexKitBridge.create(apkPath).use { bridge ->
                val fgMethods = bridge.findMethod {
                    matcher {
                        name = "isInForeground"
                        returnType = "boolean"
                        paramTypes("int")
                    }
                }.mapNotNull { runCatching { it.getMethodInstance(param.defaultClassLoader) }.getOrNull() }

                val appOnCreate = bridge.findClass {
                    matcher { superClass = "android.app.Application" }
                }.flatMap { cls ->
                    cls.findMethod {
                        matcher {
                            name = "onCreate"
                            paramCount = 0
                        }
                    }
                }.mapNotNull { runCatching { it.getMethodInstance(param.defaultClassLoader) }.getOrNull() }

                val serviceOnCreate = if (appOnCreate.isEmpty()) {
                    bridge.findMethod {
                        matcher {
                            name = "onCreate"
                            paramCount = 0
                            usingStrings("NfcService")
                        }
                    }.mapNotNull { runCatching { it.getMethodInstance(param.defaultClassLoader) }.getOrNull() }
                } else {
                    emptyList()
                }

                ResolvedNfcHooks(
                    isInForegroundMethods = fgMethods,
                    entryOnCreateMethods = (appOnCreate + serviceOnCreate).distinct()
                )
            }
        }.onFailure { e ->
            Log.w("KonamikU", "DexKit scan failed: ${e.message}")
        }.getOrNull()
    }

    /** Mirrors log level from the main app provider into Kotlin and native loggers. */
    private fun refreshLogLevel(levelHint: Int? = null) {
        val code = levelHint ?: runCatching {
            val ctx = nfcContext() ?: return@runCatching 0
            ctx.contentResolver.query(
                Uri.parse("content://$PROVIDER_AUTHORITY/log_level"),
                null, null, null, null
            )?.use { c -> if (c.moveToFirst()) c.getInt(0) else 0 } ?: 0
        }.getOrDefault(0)
        Log.setLevel(LogLevel.fromCode(code))
        if (pmmInjected) {
            runCatching { nativeSetLogLevel(code) }
                .onFailure { Log.w("KonamikU", "nativeSetLogLevel failed: ${it.message}") }
        }
    }

    private fun registerConfigReceivers(ctx: Context?) {
        val context = ctx ?: return
        if (configReceiverRegistered) return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, intent: Intent) {
                when (intent.action) {
                    ACTION_LOG_LEVEL_CHANGED -> refreshLogLevel(intent.getIntExtra("level", 0))
                    ACTION_PMM_CONFIG_CHANGED -> ensurePmm()
                    ACTION_READER_MODE_CHANGED -> {
                        readerModeActive = intent.getBooleanExtra("active", false)
                        setListenFOnly(konamikuFServiceEnabled && !readerModeActive)
                        android.util.Log.i("KonamikU-DBG", "readerModeActive=$readerModeActive")
                    }
                }
            }
        }
        runCatching {
            val filter = IntentFilter(ACTION_LOG_LEVEL_CHANGED).apply {
                addAction(ACTION_PMM_CONFIG_CHANGED)
                addAction(ACTION_READER_MODE_CHANGED)
            }
            if (Build.VERSION.SDK_INT >= 33) {
                context.registerReceiver(receiver, filter, Context.RECEIVER_EXPORTED)
            } else {
                @Suppress("UnspecifiedRegisterReceiverFlag")
                context.registerReceiver(receiver, filter)
            }
            configReceiverRegistered = true
        }.onFailure {
            Log.w("KonamikU", "Cannot register config receivers: ${it.message}")
        }
    }

    private fun isPmmEnabled(): Boolean = runCatching {
        val ctx = nfcContext() ?: return@runCatching false
        ctx.contentResolver.query(
            Uri.parse("content://$PROVIDER_AUTHORITY/pmm_enabled"),
            null, null, null, null
        )?.use { c -> if (c.moveToFirst()) c.getInt(0) == 1 else false } ?: false
    }.getOrDefault(false)

    private fun readNonce(): String? = runCatching {
        val ctx = nfcContext() ?: return@runCatching null
        ctx.contentResolver.query(
            Uri.parse("content://$PROVIDER_AUTHORITY/nonce"),
            null, null, null, null
        )?.use { c -> if (c.moveToFirst()) c.getString(0) else null }
    }.getOrNull()

    private fun nfcContext(): Context? = runCatching {
        Class.forName("android.app.ActivityThread")
            .getDeclaredMethod("currentApplication").invoke(null) as? Context
    }.getOrNull()

    /** Allows non-standard FeliCa system codes and NFCID2 values in NfcFCardEmulation. */
    private fun hookNfcValidation(param: PackageLoadedParam) {
        runCatching {
            val cls = Class.forName(
                NfcFCardEmulation::class.java.name,
                false,
                param.defaultClassLoader
            )
            hook(cls.getDeclaredMethod("isValidSystemCode", String::class.java)).intercept { chain ->
                val arg = chain.args.firstOrNull() as? String
                Log.i("KonamikU", "isValidSystemCode($arg) -> true")
                val before = pmmState
                ensurePmm()
                if (pmmState != before) {
                    sendHookedBroadcast(nfcContext(), pmmState == PmmState.INSTALLED)
                }
                true
            }
            hook(cls.getDeclaredMethod("isValidNfcid2", String::class.java)).intercept { chain ->
                Log.i("KonamikU", "isValidNfcid2(${chain.args.firstOrNull()}) -> true")
                true
            }
        }.onFailure { e ->
            Log.critical("KonamikU", "Validation hook failed: ${e.message}")
        }
    }

    /** Permits KonamikU UID to manage HCE-F from background receivers/tiles. */
    private fun hookForegroundValidation(methods: List<Method>) {
        for (method in methods) {
            runCatching {
                hook(method).intercept { chain ->
                    val uid = chain.args.firstOrNull() as? Int
                    val konamikuUid = runCatching {
                        nfcContext()?.packageManager?.getPackageUid(KONAMIKU_PKG, 0)
                    }.getOrNull()
                    if (uid != null && konamikuUid != null && uid == konamikuUid) {
                        true
                    } else {
                        chain.proceed()
                    }
                }
                Log.i("KonamikU", "Foreground hook installed: ${method.declaringClass.name}.${method.name}")
            }
        }
    }

    /** Hooks NFC entry points resolved by DexKit (plus Application.onCreate fallback) to inject libpmm.so. */
    private fun hookNfcAppForPmmtool(param: PackageLoadedParam, entryMethods: List<Method>) {
        val onCreateFallback = runCatching {
            Application::class.java.getDeclaredMethod("onCreate")
        }.getOrNull()
        val targets = (entryMethods + listOfNotNull(onCreateFallback)).distinct()

        for (method in targets) {
            runCatching {
                hook(method).intercept { chain ->
                    val res = chain.proceed()
                    val ctx = nfcContext() ?: chain.thisObject as? Context
                    registerConfigReceivers(ctx)
                    ensurePmm()
                    sendHookedBroadcast(ctx, pmmState == PmmState.INSTALLED)
                    res
                }
            }
        }
    }

    /**
     * RegisteredT3tIdentifiersCache hears every enable and disable of the foreground HCE-F service
     * (a null component on disable), so it tells whether KonamikU is emulating right now.
     *
     * Android 14 and older have no NfcAdapter.setDiscoveryTechnology (FelicaListenOnly uses it on
     * 15+), so a phone with HCE services also answers NFC-A polls and a reader polling A and F
     * often activates A. There, while KonamikU's HCE-F service is the enabled one, libpmm keeps only
     * listen NFC-F in RF_DISCOVER. NfcService re-registers the T3T identifier and restarts discovery
     * after this callback, so the next RF_DISCOVER already sees the flag. Unlike the API, this also
     * covers background emulation.
     */
    private fun hookNfcFServiceChanges(param: PackageLoadedParam) {
        runCatching {
            val cls = Class.forName(
                "com.android.nfc.cardemulation.RegisteredT3tIdentifiersCache",
                false,
                param.defaultClassLoader
            )
            val methods = cls.declaredMethods.filter { it.name == "onEnabledForegroundNfcFServiceChanged" }
            check(methods.isNotEmpty()) { "onEnabledForegroundNfcFServiceChanged not found" }
            for (method in methods) {
                hook(method).intercept { chain ->
                    val service = chain.args.firstOrNull { it is ComponentName } as ComponentName?
                    val enabled = service?.packageName == KONAMIKU_PKG
                    android.util.Log.i("KonamikU-DBG", "onEnabledForegroundNfcFServiceChanged pkg=${service?.packageName} enabled=$enabled sdk=${Build.VERSION.SDK_INT}")
                    konamikuFServiceEnabled = enabled
                    // setDiscoveryTechnology is unusable on Android 17 (kills NFC) -> use the
                    // RF_DISCOVER filter there too, as on Android 14 and older.
                    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM ||
                        Build.VERSION.SDK_INT >= 37) {
                        setListenFOnly(enabled && !readerModeActive)
                    }
                    chain.proceed()
                }
            }
            android.util.Log.i("KonamikU-DBG", "HCE-F service hook installed: ${cls.name}")
            Log.i("KonamikU", "HCE-F service hook installed: ${cls.name}")
        }.onFailure { e ->
            Log.w("KonamikU", "HCE-F service hook unavailable: ${e.message}")
        }
    }

    /**
     * MIUI's NfcService (builds without FeliCa support, card emulation location set to the secure
     * element) starts com.miui.tsmclient's swipe-card service on every reader field, tagged
     * event_source=key_rf_on. Its DoubleClickActivity takes the foreground, ForegroundUtils then
     * calls EnabledNfcFServices.onUidToBackground and KonamikU's HCE-F service is disabled
     * mid-read; the secure element's door card answers NFC-A from then on. While KonamikU's HCE-F
     * service is enabled, that one start is dropped.
     */
    private fun hookMiuiSwipeCardPopup() {
        runCatching {
            val method = Class.forName("android.app.ContextImpl")
                .getDeclaredMethod("startService", Intent::class.java)
            hook(method).intercept { chain ->
                val intent = chain.args.firstOrNull() as? Intent
                if (konamikuFServiceEnabled && intent?.`package` == MIUI_TSM_PKG &&
                    intent.getStringExtra("event_source") == "key_rf_on"
                ) {
                    Log.i("KonamikU", "Dropped MIUI swipe-card popup (${intent.action}) while KonamikU emulates")
                    null
                } else {
                    chain.proceed()
                }
            }
        }.onFailure { e ->
            Log.w("KonamikU", "MIUI swipe-card hook unavailable: ${e.message}")
        }
    }

    @Synchronized
    private fun setListenFOnly(on: Boolean) {
        if (!on && !pmmInjected) return
        if (!ensureNativeLoaded(pmmUserEnabled ?: isPmmEnabled())) return
        runCatching {
            nativeSetListenFOnly(on)
            val ds = nativeDiscoverHooked()
            android.util.Log.i("KonamikU-DBG", "setListenFOnly on=$on discoverCode=$ds (${PmmState.fromCode(ds)})")
            Log.i("KonamikU", "Listen NFC-F only=$on, discover hook ${PmmState.fromCode(ds)}")
        }.onFailure { e ->
            android.util.Log.i("KonamikU-DBG", "setListenFOnly failed: ${e.message}")
            Log.w("KonamikU", "nativeSetListenFOnly failed: ${e.message}")
        }
    }

    enum class PmmState(val code: Int) {
        NOT_ATTEMPTED(0),
        INSTALLED(1),
        WAITING_NCI(2),
        NO_SYMBOL(3),
        HOOK_FAILED(4),
        JNI_UNAVAILABLE(5);

        companion object {
            fun fromCode(code: Int): PmmState =
                entries.firstOrNull { it.code == code } ?: NOT_ATTEMPTED
        }
    }

    /** Callers run on the main thread, binder threads and receivers; one at a time. */
    @Synchronized
    private fun ensurePmm() {
        refreshLogLevel()
        val enabled = isPmmEnabled()

        if (pmmUserEnabled != enabled) {
            pmmUserEnabled = enabled
            if (pmmInjected) {
                runCatching { nativeSetPmmEnabled(enabled) }
                    .onFailure { Log.w("KonamikU", "nativeSetPmmEnabled failed: ${it.message}") }
            }
        }

        if (!enabled) {
            if (pmmState != PmmState.NOT_ATTEMPTED) {
                pmmState = PmmState.NOT_ATTEMPTED
                sendHookedBroadcast(nfcContext(), false)
            }
            return
        }

        if (pmmState == PmmState.INSTALLED) return

        if (!ensureNativeLoaded(enabled)) {
            pmmState = PmmState.JNI_UNAVAILABLE
            sendHookedBroadcast(nfcContext(), false)
            return
        }

        val state = tryInstallPmmHook()
        if (state != pmmState) {
            pmmState = state
            sendHookedBroadcast(nfcContext(), state == PmmState.INSTALLED)
        }
    }

    private fun sendHookedBroadcast(ctx: Context?, pmmOk: Boolean) {
        val context = ctx ?: return
        val token = readNonce() ?: return
        val tlvSnapshot = if (pmmInjected) runCatching { nativeGetLastPmmSnapshot() }.getOrNull() else null
        context.sendBroadcast(
            Intent("org.cf0x.konamiku.ACTION_NFC_HOOKED")
                .setPackage(KONAMIKU_PKG)
                .putExtra("pmmtool_active", pmmOk)
                .putExtra("pmmtool_state", pmmState.code)
                .putExtra("tlv_snapshot", tlvSnapshot)
                .putExtra("token", token)
        )
    }

    /** Loads a native library from this module's APK/lib directory into the host process. */
    private fun loadModuleNativeLibrary(libName: String): Boolean {
        if (runCatching { System.loadLibrary(libName) }.isSuccess) {
            return true
        }
        val appInfo = runCatching { getModuleApplicationInfo() }.getOrNull()
        val nativeDir = appInfo?.nativeLibraryDir?.takeIf { it.isNotBlank() }
        val sourceDir = appInfo?.sourceDir?.takeIf { it.isNotBlank() }
        val moduleLoader = KonamikuModule::class.java.classLoader
        val soName = "lib$libName.so"
        val paths = listOfNotNull(
            nativeDir?.let { "$it/$soName" },
            sourceDir?.let { "$it!/lib/arm64-v8a/$soName" }
        )

        val nativeLoadMethod = runCatching {
            Runtime::class.java.getDeclaredMethod(
                "nativeLoad", String::class.java, ClassLoader::class.java
            ).apply { isAccessible = true }
        }.getOrNull()

        for (path in paths) {
            if (nativeLoadMethod != null &&
                runCatching { nativeLoadMethod.invoke(Runtime.getRuntime(), path, moduleLoader) }.isSuccess
            ) {
                return true
            }
            if (runCatching { System.load(path) }.isSuccess) {
                return true
            }
        }
        Log.critical("KonamikU", "Failed to load native library $soName")
        return false
    }

    /**
     * Loads libpmm once, for the PMm hook or the listen-F hook. JNI_OnLoad already installs the PMm
     * hook with patching on, so the user's PMm setting is applied right after loading.
     */
    private fun ensureNativeLoaded(pmmEnabled: Boolean): Boolean {
        if (pmmInjected) return true
        if (!injectPmmtool()) return false
        pmmInjected = true
        pmmUserEnabled = pmmEnabled
        runCatching { nativeSetPmmEnabled(pmmEnabled) }
            .onFailure { Log.w("KonamikU", "nativeSetPmmEnabled failed: ${it.message}") }
        return true
    }

    private fun injectPmmtool(): Boolean {
        if (!loadModuleNativeLibrary("pmm")) return false
        runCatching { nativePmmHooked() }.onFailure { e ->
            Log.critical("KonamikU", "nativePmmHooked unavailable: ${e.message}")
            return false
        }
        runCatching { nativeSetLogLevel(Log.current().code) }
        return true
    }

    private fun tryInstallPmmHook(): PmmState = runCatching {
        PmmState.fromCode(nativePmmHooked())
    }.getOrElse { e ->
        Log.critical("KonamikU", "nativePmmHooked unavailable: ${e.message}")
        PmmState.NOT_ATTEMPTED
    }

    /**
     * Called by libpmm from inside the dlopen of an NCI library when the hook
     * state changes there (WAITING_NCI -> INSTALLED, the usual case). The
     * linker lock is held at that point, so only queue the report.
     */
    @Suppress("unused")
    private fun onNativePmmState(code: Int) {
        Log.i("KonamikU", "native PMm state -> ${PmmState.fromCode(code)}")
        Handler(Looper.getMainLooper()).post { ensurePmm() }
    }

    private external fun nativePmmHooked(): Int
    private external fun nativeSetPmmEnabled(enabled: Boolean)
    private external fun nativeSetLogLevel(level: Int)
    private external fun nativeSetListenFOnly(enabled: Boolean)
    private external fun nativeDiscoverHooked(): Int
    private external fun nativeGetLastPmmSnapshot(): String?
}
