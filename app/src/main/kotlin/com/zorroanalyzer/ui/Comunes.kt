/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.zorroanalyzer.R

// El encabezado fijo de todas las pantallas, como el membrete de un informe
@Composable
fun Membrete() {
    Column(Modifier.fillMaxWidth().background(Color0.fondo)) {
        Row(Modifier.padding(horizontal = 20.dp, vertical = 14.dp), verticalAlignment = Alignment.CenterVertically) {
            Image(painterResource(R.drawable.zorro), contentDescription = null, modifier = Modifier.size(52.dp))
            Spacer(Modifier.width(14.dp))
            Column {
                Text(stringResource(R.string.app_name), style = MaterialTheme.typography.headlineSmall, color = Color0.texto)
                Text(stringResource(R.string.subtitulo), style = MaterialTheme.typography.bodySmall, color = Color0.secundario)
            }
        }
        HorizontalDivider(color = Color0.linea)
    }
}

// Un bloque con su rótulo en mayúsculas, como los apartados de un informe pericial
@Composable
fun Apartado(titulo: String, color: Color = Color0.secundario, cuantos: Int? = null, contenido: @Composable ColumnScope.() -> Unit) {
    Column(
        Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp)
            .border(1.dp, Color0.linea, RoundedCornerShape(3.dp))
            .background(Color0.superficie, RoundedCornerShape(3.dp)),
    ) {
        Row(
            Modifier.fillMaxWidth().background(Color0.fondo).padding(horizontal = 14.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(Modifier.size(width = 3.dp, height = 14.dp).background(color))
            Spacer(Modifier.width(10.dp))
            Text(titulo.uppercase(), style = MaterialTheme.typography.labelMedium, color = color, letterSpacing = 1.2.sp, modifier = Modifier.weight(1f))
            if (cuantos != null) Text(cuantos.toString(), style = MaterialTheme.typography.labelMedium, color = color)
        }
        HorizontalDivider(color = Color0.lineaSuave)
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp), content = contenido)
    }
}

// Una fila de dato: etiqueta a la izquierda y valor en monoespaciada a la derecha
@Composable
fun Campo(etiqueta: String, valor: String) {
    Row(Modifier.fillMaxWidth()) {
        Text(etiqueta, style = MaterialTheme.typography.bodySmall, color = Color0.secundario, modifier = Modifier.width(118.dp))
        Text(valor, style = MaterialTheme.typography.bodySmall, color = Color0.texto, fontWeight = FontWeight(500))
    }
}

@Composable
fun BotonPrincipal(texto: String, activo: Boolean = true, alPulsar: () -> Unit) {
    Button(
        onClick = alPulsar,
        enabled = activo,
        shape = RoundedCornerShape(3.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Color0.accion, contentColor = Color0.sobreAccion),
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp).height(52.dp),
    ) {
        Text(texto, style = MaterialTheme.typography.labelLarge)
    }
}

@Composable
fun BotonSecundario(texto: String, alPulsar: () -> Unit) {
    OutlinedButton(
        onClick = alPulsar,
        shape = RoundedCornerShape(3.dp),
        border = BorderStroke(1.dp, Color0.linea),
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp).height(48.dp),
    ) {
        Text(texto, style = MaterialTheme.typography.labelLarge, color = Color0.texto)
    }
}
