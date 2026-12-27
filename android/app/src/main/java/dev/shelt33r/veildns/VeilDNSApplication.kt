package dev.shelt33r.veildns

import android.app.Application
import dev.shelt33r.veildns.data.VeilRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class VeilDNSApplication : Application() {
    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onCreate() {
        super.onCreate()
        // Pre-warm native core and rule lists asynchronously off the main thread.
        appScope.launch {
            VeilRepository.get(applicationContext)
        }
    }
}
