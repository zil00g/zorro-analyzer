/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.ui

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.zorroanalyzer.R
import com.zorroanalyzer.automatica.Automatica
import com.zorroanalyzer.automatica.Automatica.Estado
import com.zorroanalyzer.automatica.Automatica.Etapa

@Composable
fun PantallaAutomatica(auto: Automatica, ficheros: List<String>, alGuiada: () -> Unit, alTerminar: () -> Unit) {
    val ctx = LocalContext.current
    val etapa by auto.etapa.collectAsStateWithLifecycle()
    val lineas by auto.lineas.collectAsStateWithLifecycle()
    val borrados by auto.borrados.collectAsStateWithLifecycle()
    // Las Opciones de desarrollador se activan en Ajustes: al volver se mira si ya están
    LifecycleResumeEffect(Unit) {
        auto.revisa()
        onPauseOrDispose { }
    }
    // El código se escribe en una notificación: sin ese permiso no hay forma de escribirlo
    val avisos = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { dado ->
        if (dado) auto.acepta() else auto.sinAvisos()
    }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(vertical = 8.dp)) {
        when (val e = etapa) {
            Etapa.Explica -> {
                Apartado(stringResource(R.string.auto_hace_titulo)) {
                    Parrafo(R.string.auto_hace)
                    listOf(R.string.auto_hace_1, R.string.auto_hace_2, R.string.auto_hace_3, R.string.auto_hace_4, R.string.auto_hace_5, R.string.auto_hace_6)
                        .forEachIndexed { i, t -> Text("${i + 1}. " + stringResource(t), style = MaterialTheme.typography.bodySmall) }
                    Parrafo(R.string.auto_hace_solo)
                }
                Apartado(stringResource(R.string.auto_necesita_titulo)) {
                    Parrafo(R.string.auto_necesita)
                    listOf(R.string.auto_necesita_1, R.string.auto_necesita_2, R.string.auto_necesita_3, R.string.auto_necesita_4)
                        .forEach { Text("· " + stringResource(it), style = MaterialTheme.typography.bodySmall) }
                }
                Apartado(stringResource(R.string.auto_conlleva_titulo), Color0.ambar) {
                    Parrafo(R.string.auto_conlleva_1)
                    Parrafo(R.string.auto_conlleva_2)
                    Parrafo(R.string.auto_conlleva_3)
                }
                Spacer(Modifier.height(16.dp))
                BotonPrincipal(stringResource(R.string.auto_aceptar)) {
                    if (Build.VERSION.SDK_INT >= 33 && !conAvisos(ctx)) avisos.launch(Manifest.permission.POST_NOTIFICATIONS)
                    else auto.acepta()
                }
                Spacer(Modifier.height(10.dp))
                BotonSecundario(stringResource(R.string.auto_guiada), alGuiada)
            }
            is Etapa.Falta -> {
                Apartado(stringResource(R.string.auto_falta_titulo), Color0.ambar) { Parrafo(e.motivo) }
                Spacer(Modifier.height(16.dp))
                BotonPrincipal(stringResource(R.string.auto_guiada), alPulsar = alGuiada)
            }
            Etapa.Desarrollo -> {
                Apartado(stringResource(R.string.auto_desarrollo_titulo)) {
                    Parrafo(R.string.auto_desarrollo_1)
                    Parrafo(R.string.auto_desarrollo_2)
                }
                Spacer(Modifier.height(16.dp))
                BotonPrincipal(stringResource(R.string.auto_abrir_info)) { abre(ctx, Settings.ACTION_DEVICE_INFO_SETTINGS) }
                Spacer(Modifier.height(10.dp))
                BotonSecundario(stringResource(R.string.auto_guiada), alGuiada)
            }
            is Etapa.Empareja -> {
                Apartado(stringResource(R.string.auto_empareja_titulo)) {
                    listOf(R.string.auto_empareja_1, R.string.auto_empareja_2, R.string.auto_empareja_3)
                        .forEachIndexed { i, t -> Text("${i + 1}. " + stringResource(t), style = MaterialTheme.typography.bodySmall) }
                    e.nota?.let { Text(stringResource(it), style = MaterialTheme.typography.bodySmall, color = Color0.rojo) }
                }
                Spacer(Modifier.height(16.dp))
                BotonPrincipal(stringResource(R.string.auto_abrir_desarrollo)) { abre(ctx, Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS) }
                Spacer(Modifier.height(10.dp))
                BotonSecundario(stringResource(R.string.auto_guiada), alGuiada)
            }
            Etapa.Emparejado -> {
                Apartado(stringResource(R.string.auto_empareja_titulo), Color0.verde) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp, color = Color0.texto)
                        Spacer(Modifier.width(10.dp))
                        Parrafo(R.string.auto_emparejado)
                    }
                }
            }
            Etapa.Trabajando, is Etapa.Hecho, is Etapa.Fallo -> {
                Apartado(stringResource(R.string.auto_titulo), Color0.rojo, lineas.size) {
                    lineas.forEach { FilaAutomatica(it) }
                }
                if (ficheros.isNotEmpty()) {
                    Apartado(stringResource(R.string.elim_titulo_ficheros), Color0.ambar, ficheros.size) {
                        ficheros.forEach { r ->
                            val b = borrados[r]
                            Fila(r.substringAfterLast('/'), r, when (b) {
                                true -> R.string.elim_fichero_borrado
                                false -> R.string.elim_fichero_error
                                null -> R.string.elim_fichero_falta
                            }, if (b == true) Color0.verde else if (b == false) Color0.rojo else Color0.ambar, b == true)
                        }
                    }
                }
                Spacer(Modifier.height(12.dp))
                when (e) {
                    Etapa.Trabajando -> Row(Modifier.padding(horizontal = 20.dp), verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp, color = Color0.texto)
                        Spacer(Modifier.width(10.dp))
                        Text(stringResource(R.string.auto_trabajando), style = MaterialTheme.typography.bodySmall)
                    }
                    is Etapa.Hecho -> {
                        Apartado(stringResource(R.string.auto_apagado_titulo), if (e.apagado) Color0.verde else Color0.rojo) {
                            if (e.apagado) {
                                Parrafo(R.string.auto_hecho_apagado)
                                Parrafo(R.string.auto_hecho_olvidar)
                            } else {
                                Text(stringResource(R.string.auto_hecho_no_apagado), style = MaterialTheme.typography.bodySmall, color = Color0.rojo)
                            }
                        }
                        Spacer(Modifier.height(16.dp))
                        if (!e.apagado) {
                            BotonSecundario(stringResource(R.string.auto_abrir_desarrollo)) { abre(ctx, Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS) }
                            Spacer(Modifier.height(10.dp))
                        }
                        BotonPrincipal(stringResource(R.string.elim_reanalizar), alPulsar = alTerminar)
                    }
                    is Etapa.Fallo -> {
                        Text(stringResource(e.motivo), style = MaterialTheme.typography.bodySmall, color = Color0.rojo,
                            modifier = Modifier.padding(horizontal = 20.dp))
                        Spacer(Modifier.height(16.dp))
                        BotonPrincipal(stringResource(R.string.auto_guiada), alPulsar = alGuiada)
                    }
                    else -> {}
                }
            }
        }
    }
}

@Composable
private fun Parrafo(texto: Int) = Text(stringResource(texto), style = MaterialTheme.typography.bodySmall)

@Composable
private fun FilaAutomatica(l: Automatica.Linea) {
    val (texto, color) = when (l.estado) {
        Estado.PENDIENTE -> R.string.auto_e_pendiente to Color0.secundario
        Estado.PARANDO -> R.string.auto_e_parando to Color0.ambar
        Estado.ESPERANDO -> R.string.auto_e_esperando to Color0.ambar
        Estado.QUITANDO -> R.string.auto_e_quitando to Color0.ambar
        Estado.QUITADA -> R.string.elim_hecha to Color0.verde
        Estado.DESACTIVADA -> R.string.elim_desactivada to Color0.verde
        Estado.FALLO -> R.string.auto_e_fallo to Color0.rojo
    }
    Fila(l.ficha.nombre, l.ficha.paquete, texto, color, l.estado == Estado.QUITADA || l.estado == Estado.DESACTIVADA)
}

@Composable
private fun Fila(nombre: String, detalle: String, estado: Int, color: Color, hecho: Boolean) {
    Row {
        Column(Modifier.weight(1f)) {
            Text(nombre, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight(600))
            Text(detalle, style = MaterialTheme.typography.labelSmall, color = Color0.secundario)
            Text(stringResource(estado), style = MaterialTheme.typography.labelSmall, color = color)
        }
        Spacer(Modifier.width(8.dp))
        Text(if (hecho) "✓" else "·", color = color, style = MaterialTheme.typography.titleMedium)
    }
}

private fun conAvisos(ctx: Context) =
    Build.VERSION.SDK_INT < 33 || ctx.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED

private fun abre(ctx: Context, accion: String) {
    runCatching { ctx.startActivity(Intent(accion)) }.onFailure { runCatching { ctx.startActivity(Intent(Settings.ACTION_SETTINGS)) } }
}
