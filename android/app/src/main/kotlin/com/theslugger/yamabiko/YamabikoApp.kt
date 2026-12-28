package com.theslugger.yamabiko

import android.app.Application
import android.util.Log
import com.theslugger.tsubasa.mesh.runtime.MeshRuntime
import com.theslugger.tsubasa.transport.HelloCache
import com.theslugger.yamabiko.data.NodeStore
import com.theslugger.yamabiko.data.RootHelper
import com.theslugger.yamabiko.vpn.TunnelRuntime
import com.theslugger.yamabiko.vpn.YamabikoVpnService
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class YamabikoApp : Application() {
    lateinit var store: NodeStore
        private set

    lateinit var mesh: MeshRuntime
        private set

    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    override fun onCreate() {
        super.onCreate()
        HelloCache.setBackingFile(File(filesDir, "hellos.tsv"))
        store = NodeStore(this)
        mesh = MeshRuntime(
            baseDir = File(filesDir, "mesh-data"),
            runsVersion = "yamabiko 313.33",
            udpProtector = { sock -> YamabikoVpnService.activeInstance?.protect(sock) ?: true },
            log = { msg -> Log.i("YamabikoMesh", msg) },
            onStateChanged = { snap -> TunnelRuntime.onMeshSnapshot(snap) }
        )
        TunnelRuntime.onMeshSnapshot(mesh.snapshot())
        if (mesh.snapshot().hasAnyNetwork) {
            mesh.start()
        }
        appScope.launch {
            val rooted = RootHelper.probeRoot()
            TunnelRuntime.setRootAvailable(rooted)
        }
    }
}
