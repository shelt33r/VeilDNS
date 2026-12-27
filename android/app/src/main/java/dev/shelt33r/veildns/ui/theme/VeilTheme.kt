package dev.shelt33r.veildns.ui.theme

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

val LocalOledMode = staticCompositionLocalOf { false }

object VeilColors {
    val Accent = Color(0xFFE91E5A)
    val ActiveGreen = Color(0xFF34C759)
    val AiBlue = Color(0xFF0A84FF)
    val WarningAmber = Color(0xFFFF9F0A)
    val OledBorder = Color.White.copy(alpha = 0.08f)
    val Divider = Color.White.copy(alpha = 0.08f)
    val SecondaryText = Color.White.copy(alpha = 0.65f)
    val TertiaryText = Color.White.copy(alpha = 0.45f)

    val Background: Color
        @Composable get() = if (LocalOledMode.current) Color.Black else Color(0xFF0D0D0F)

    val CardSurface: Color
        @Composable get() = if (LocalOledMode.current) Color.Black else Color(0xFF1C1C20)

    val SettingsSurface: Color
        @Composable get() = if (LocalOledMode.current) Color.Black else Color(0xFF1E1E22)

    val ElevatedSurface: Color
        @Composable get() = if (LocalOledMode.current) Color(0xFF121214) else Color(0xFF242429)

    val TechNumberStyle: TextStyle = TextStyle(
        fontSize = 22.sp,
        fontWeight = FontWeight.Bold,
        fontFeatureSettings = "tnum",
        color = Color.White
    )

    val TechMonoStyle: TextStyle = TextStyle(
        fontSize = 12.sp,
        fontWeight = FontWeight.Medium,
        fontFeatureSettings = "tnum",
        color = SecondaryText
    )
}

@Composable
fun Modifier.veilCard(cornerRadius: Dp = 16.dp): Modifier {
    val shape = RoundedCornerShape(cornerRadius)
    return this
        .background(VeilColors.CardSurface, shape)
        .then(
            if (LocalOledMode.current) Modifier.border(0.75.dp, VeilColors.OledBorder, shape)
            else Modifier
        )
}

/**
 * Static ambient backdrop matching PulseDSP design language (zero continuous animation cost).
 */
@Composable
fun StaticAmbientBackdrop(active: Boolean) {
    if (LocalOledMode.current) {
        Box(modifier = Modifier.fillMaxSize().background(Color.Black))
        return
    }
    val glowColor = if (active) VeilColors.ActiveGreen.copy(alpha = 0.14f) else VeilColors.Accent.copy(alpha = 0.14f)
    Box(
        modifier = Modifier
            .fillMaxSize()
            .drawWithCache {
                val brush = Brush.radialGradient(
                    colors = listOf(glowColor, Color.Transparent),
                    center = Offset(size.width * 0.5f, size.height * 0.22f),
                    radius = size.maxDimension * 0.55f
                )
                onDrawBehind {
                    drawRect(Color(0xFF0D0D0F))
                    drawRect(brush)
                }
            }
    )
}

@Composable
fun VeilTheme(content: @Composable () -> Unit) {
    val scheme = darkColorScheme(
        primary = VeilColors.Accent,
        secondary = VeilColors.AiBlue,
        background = VeilColors.Background,
        surface = VeilColors.CardSurface,
        onPrimary = Color.White,
        onBackground = Color.White,
        onSurface = Color.White
    )
    MaterialTheme(colorScheme = scheme, content = content)
}
