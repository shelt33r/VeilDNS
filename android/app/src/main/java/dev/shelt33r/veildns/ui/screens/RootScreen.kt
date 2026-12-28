package dev.shelt33r.veildns.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Home
import dev.shelt33r.veildns.ui.icons.AppIcons
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.zIndex
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import dev.shelt33r.veildns.data.VeilRepository
import dev.shelt33r.veildns.ui.theme.LocalOledMode
import dev.shelt33r.veildns.ui.theme.LocalStrings
import dev.shelt33r.veildns.ui.theme.StaticAmbientBackdrop
import dev.shelt33r.veildns.ui.theme.VeilColors
import kotlinx.coroutines.delay

enum class VeilTab(val icon: ImageVector) {
    HOME(Icons.Rounded.Home),
    DOMAINS(AppIcons.Dns),
    LOGS(AppIcons.Tune)
}

@Composable
fun RootScreen(
    repository: VeilRepository,
    onToggleVpn: () -> Unit
) {
    val s = LocalStrings.current
    val vpnActive by repository.vpnActive.collectAsState()
    val banner by repository.statusBanner.collectAsState()
    var selectedTab by remember { mutableStateOf(VeilTab.HOME) }
    var visitedTabs by remember { mutableStateOf(setOf(VeilTab.HOME)) }
    var isScreenActive by remember { mutableStateOf(true) }

    LaunchedEffect(selectedTab) {
        if (selectedTab !in visitedTabs) {
            visitedTabs = visitedTabs + selectedTab
        }
    }

    // Stop polling timers whenever screen turns off or app moves to background.
    val lifecycleOwner = LocalLifecycleOwner.current
    val context = LocalContext.current
    DisposableEffect(lifecycleOwner, context) {
        val observer = LifecycleEventObserver { _, event ->
            isScreenActive = when (event) {
                Lifecycle.Event.ON_START, Lifecycle.Event.ON_RESUME -> true
                Lifecycle.Event.ON_STOP, Lifecycle.Event.ON_PAUSE -> false
                else -> isScreenActive
            }
        }
        val screenReceiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context?, intent: Intent?) {
                when (intent?.action) {
                    Intent.ACTION_SCREEN_OFF -> isScreenActive = false
                    Intent.ACTION_SCREEN_ON -> isScreenActive =
                        lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        runCatching { context.registerReceiver(screenReceiver, filter) }
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
            runCatching { context.unregisterReceiver(screenReceiver) }
        }
    }

    LaunchedEffect(isScreenActive, selectedTab) {
        if (!isScreenActive || selectedTab == VeilTab.DOMAINS) return@LaunchedEffect
        val includeLogs = (selectedTab == VeilTab.LOGS)
        while (isScreenActive) {
            withContext(Dispatchers.IO) {
                repository.refreshTelemetry(includeLogs = includeLogs)
            }
            delay(1500L)
        }
    }

    LaunchedEffect(banner) {
        if (banner != null) {
            delay(2200L)
            repository.clearBanner()
        }
    }

    Box(modifier = Modifier.fillMaxSize()) {
        StaticAmbientBackdrop(active = vpnActive)

        Column(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
        ) {
            Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                if (VeilTab.HOME in visitedTabs) {
                    val active = selectedTab == VeilTab.HOME
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .zIndex(if (active) 1f else 0f)
                            .graphicsLayer {
                                alpha = if (active) 1f else 0f
                                translationX = if (active) 0f else 10_000f
                            }
                    ) {
                        HomeScreen(repository = repository, onToggleVpn = onToggleVpn)
                    }
                }
                if (VeilTab.DOMAINS in visitedTabs) {
                    val active = selectedTab == VeilTab.DOMAINS
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .zIndex(if (active) 1f else 0f)
                            .graphicsLayer {
                                alpha = if (active) 1f else 0f
                                translationX = if (active) 0f else 10_000f
                            }
                    ) {
                        DomainsScreen(repository = repository)
                    }
                }
                if (VeilTab.LOGS in visitedTabs) {
                    val active = selectedTab == VeilTab.LOGS
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .zIndex(if (active) 1f else 0f)
                            .graphicsLayer {
                                alpha = if (active) 1f else 0f
                                translationX = if (active) 0f else 10_000f
                            }
                    ) {
                        LogsSettingsScreen(repository = repository)
                    }
                }
            }
        }

        // Capsule Tab Bar (PulseDSP style)
        Box(
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .navigationBarsPadding()
                .padding(horizontal = 12.dp, vertical = 8.dp)
        ) {
            VeilCapsuleTabBar(
                selectedTab = selectedTab,
                labels = listOf(s.tabHome, s.tabDomains, s.tabLogs),
                onSelect = { selectedTab = it }
            )
        }

        // Floating toast banner
        AnimatedVisibility(
            visible = banner != null,
            enter = fadeIn(),
            exit = fadeOut(),
            modifier = Modifier
                .align(Alignment.TopCenter)
                .statusBarsPadding()
                .padding(top = 12.dp)
        ) {
            Row(
                modifier = Modifier
                    .shadow(12.dp, RoundedCornerShape(50))
                    .clip(RoundedCornerShape(50))
                    .background(Color.Black.copy(alpha = 0.88f))
                    .border(0.75.dp, Color.White.copy(alpha = 0.14f), RoundedCornerShape(50))
                    .padding(horizontal = 14.dp, vertical = 9.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    imageVector = Icons.Rounded.CheckCircle,
                    contentDescription = null,
                    tint = VeilColors.Accent,
                    modifier = Modifier.size(16.dp)
                )
                Text(
                    text = banner.orEmpty(),
                    color = Color.White,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }
        }
    }
}

@Composable
private fun VeilCapsuleTabBar(
    selectedTab: VeilTab,
    labels: List<String>,
    onSelect: (VeilTab) -> Unit
) {
    val oled = LocalOledMode.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .shadow(14.dp, CircleShape)
            .clip(CircleShape)
            .background(Color.Black)
            .border(
                width = 0.75.dp,
                color = if (oled) VeilColors.OledBorder else Color.White.copy(alpha = 0.10f),
                shape = CircleShape
            )
            .padding(5.dp),
        horizontalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        VeilTab.entries.forEachIndexed { index, tab ->
            val selected = tab == selectedTab
            Column(
                modifier = Modifier
                    .weight(1f)
                    .clip(CircleShape)
                    .background(if (selected) VeilColors.Accent.copy(alpha = 0.18f) else Color.Transparent)
                    .clickable { onSelect(tab) }
                    .padding(vertical = 8.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                Icon(
                    imageVector = tab.icon,
                    contentDescription = labels[index],
                    tint = if (selected) VeilColors.Accent else Color.White.copy(alpha = 0.75f),
                    modifier = Modifier.size(20.dp)
                )
                Text(
                    text = labels[index],
                    color = if (selected) VeilColors.Accent else Color.White.copy(alpha = 0.75f),
                    fontSize = 11.sp,
                    fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                    maxLines = 1
                )
            }
        }
    }
}
