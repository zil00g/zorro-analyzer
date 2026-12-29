/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.ui

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.zorroanalyzer.R

// Grises claros, texto casi negro y un rojo que solo se usa para lo que se ha encontrado
object Color0 {
    val fondo = Color(0xFFECEEF0)
    val superficie = Color(0xFFF6F7F8)
    val linea = Color(0xFFC9CCD0)
    val lineaSuave = Color(0xFFDDE0E3)
    val texto = Color(0xFF1B1D1F)
    val secundario = Color(0xFF5F6368)
    val tenue = Color(0xFF8A8E93)
    val accion = Color(0xFF1F2326)
    val sobreAccion = Color(0xFFF6F7F8)
    val rojo = Color(0xFFB3261E)
    val rojoFondo = Color(0xFFF7E4E2)
    val ambar = Color(0xFF8A5A00)
    val ambarFondo = Color(0xFFF6ECD9)
    val verde = Color(0xFF2E6B3A)
}

private fun peso(w: Int) = Font(R.font.inconsolata, FontWeight(w), variationSettings = FontVariation.Settings(FontVariation.weight(w)))

val Inconsolata = FontFamily(peso(400), peso(500), peso(600), peso(700))

private fun estilo(t: Int, w: Int = 400, alto: Int = t + 6) =
    TextStyle(fontFamily = Inconsolata, fontSize = t.sp, lineHeight = alto.sp, fontWeight = FontWeight(w))

private val tipos = Typography(
    headlineSmall = estilo(24, 600, 30),
    titleLarge = estilo(20, 600),
    titleMedium = estilo(17, 600),
    titleSmall = estilo(15, 600),
    bodyLarge = estilo(16),
    bodyMedium = estilo(15),
    bodySmall = estilo(13),
    labelLarge = estilo(15, 600),
    labelMedium = estilo(13, 500),
    labelSmall = estilo(12, 500),
)

@Composable
fun TemaZorro(contenido: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = lightColorScheme(
            primary = Color0.accion,
            onPrimary = Color0.sobreAccion,
            background = Color0.fondo,
            onBackground = Color0.texto,
            surface = Color0.superficie,
            onSurface = Color0.texto,
            onSurfaceVariant = Color0.secundario,
            outline = Color0.linea,
            outlineVariant = Color0.lineaSuave,
            error = Color0.rojo,
        ),
        typography = tipos,
        shapes = Shapes(
            extraSmall = RoundedCornerShape(2.dp),
            small = RoundedCornerShape(3.dp),
            medium = RoundedCornerShape(4.dp),
            large = RoundedCornerShape(4.dp),
        ),
        content = contenido,
    )
}
