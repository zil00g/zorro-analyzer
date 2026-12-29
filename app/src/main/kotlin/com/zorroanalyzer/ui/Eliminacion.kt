/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.ui

import android.app.admin.DevicePolicyManager
import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.LauncherApps
import android.content.pm.PackageManager
import androidx.core.net.toUri
import android.os.Environment
import android.os.Process
import android.os.UserHandle
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import android.os.Build
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.selection.selectable
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.ui.Alignment
import androidx.compose.ui.semantics.Role
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import com.zorroanalyzer.R
import com.zorroanalyzer.motor.Ficha
import java.io.File

// Antes de borrar nada: quien controla el programa puede darse cuenta
@Composable
fun AntesDeEliminar(cuantas: Int, alContinuar: () -> Unit, alAutomatica: () -> Unit, alCancelar: () -> Unit) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(vertical = 8.dp)) {
        Apartado(stringResource(R.string.antes_titulo), Color0.ambar) {
            Text(stringResource(R.string.antes_1), style = MaterialTheme.typography.bodyMedium)
            Text(stringResource(R.string.antes_2), style = MaterialTheme.typography.bodyMedium)
        }
        Spacer(Modifier.height(16.dp))
        // Cómo se quitan las marcadas. La guiada es la de siempre y vale para cualquiera; la automática
        // es opcional y necesita Android 11 o posterior.
        var automatica by remember { mutableStateOf(false) }
        val sePuede = Build.VERSION.SDK_INT >= 30
        Apartado(stringResource(R.string.elim_modo_titulo)) {
            OpcionModo(stringResource(R.string.elim_modo_guiada), stringResource(R.string.elim_modo_guiada_explica), !automatica, true) { automatica = false }
            OpcionModo(
                stringResource(R.string.elim_modo_auto),
                stringResource(if (sePuede) R.string.elim_modo_auto_explica else R.string.elim_modo_auto_android),
                automatica, sePuede,
            ) { automatica = true }
        }
        Spacer(Modifier.height(16.dp))
        BotonPrincipal(stringResource(R.string.antes_continuar, cuantas)) { if (automatica) alAutomatica() else alContinuar() }
        Spacer(Modifier.height(10.dp))
        BotonSecundario(stringResource(R.string.antes_ahora_no), alCancelar)
    }
}

// Una de las dos formas de eliminar, con su explicación debajo
@Composable
private fun OpcionModo(titulo: String, explica: String, elegida: Boolean, activa: Boolean, alElegir: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().selectable(selected = elegida, enabled = activa, role = Role.RadioButton, onClick = alElegir),
        verticalAlignment = Alignment.Top,
    ) {
        RadioButton(selected = elegida, onClick = null, enabled = activa,
            colors = RadioButtonDefaults.colors(selectedColor = Color0.accion, unselectedColor = Color0.secundario))
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            Text(titulo, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight(600),
                color = if (activa) Color0.texto else Color0.tenue)
            Text(explica, style = MaterialTheme.typography.bodySmall, color = Color0.secundario)
        }
    }
}

// Lo que le falta a una app para desaparecer del teléfono, en el orden en que se pide. Primero el
// administrador, porque mientras lo sea Android no deja ni detenerla ni desinstalarla. Después se
// detiene: al forzar la detención Android le apaga el servicio de accesibilidad, que es con lo que
// un espía puede cancelar la desinstalación o taparla. Así se comprobó en Android 15.
// OTRO_PERFIL es un perfil del mismo teléfono, como el de trabajo, cuya ficha se puede abrir desde
// aquí. OTRO_ESPACIO es uno que no se ve desde aquí, como el segundo espacio de algunos fabricantes.
enum class Falta { ADMINISTRADOR, DETENER, DESINSTALAR, SISTEMA, OTRO_PERFIL, OTRO_ESPACIO, DESACTIVADA, NADA }

fun faltaA(ctx: Context, paquete: String): Falta {
    val pm = ctx.packageManager
    val ai = runCatching { pm.getApplicationInfo(paquete, PackageManager.MATCH_UNINSTALLED_PACKAGES) }.getOrNull()
        ?: return Falta.NADA
    if (ai.flags and ApplicationInfo.FLAG_INSTALLED == 0) return if (perfilDe(ctx, paquete) != null) Falta.OTRO_PERFIL else Falta.OTRO_ESPACIO
    val dpm = ctx.getSystemService(DevicePolicyManager::class.java)
    if (dpm.activeAdmins.orEmpty().any { it.packageName == paquete }) return Falta.ADMINISTRADOR
    // Lo que viene con el sistema no se puede desinstalar, solo desactivar
    if (ai.flags and ApplicationInfo.FLAG_SYSTEM != 0) return if (ai.enabled) Falta.SISTEMA else Falta.DESACTIVADA
    if (conAccesibilidad(ctx, paquete)) return Falta.DETENER
    return Falta.DESINSTALAR
}

// El perfil del mismo teléfono donde está instalada, si Android deja llegar a él desde aquí.
// Así se comprobó en Android 15 con un perfil de trabajo.
private fun perfilDe(ctx: Context, paquete: String): UserHandle? = runCatching {
    val la = ctx.getSystemService(LauncherApps::class.java)
    la.profiles.firstOrNull { it != Process.myUserHandle() && runCatching { la.isPackageEnabled(paquete, it) }.getOrDefault(false) }
}.getOrNull()

// La ficha de la app en ese perfil, desde la que se desinstala. Android no devuelve resultado: el
// estado se vuelve a mirar al volver a Zorro.
private fun abreEnPerfil(ctx: Context, paquete: String): Boolean = runCatching {
    val perfil = perfilDe(ctx, paquete) ?: return false
    ctx.getSystemService(LauncherApps::class.java).startAppDetailsActivity(ComponentName(paquete, paquete), perfil, null, null)
    true
}.getOrDefault(false)

// Lo que dice el ajuste y no lo que está en marcha: forzar la detención borra la app de ese ajuste
private fun conAccesibilidad(ctx: Context, paquete: String): Boolean {
    val v = runCatching { Settings.Secure.getString(ctx.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES) }.getOrNull()
    return v.orEmpty().split(':').any { it.substringBefore('/') == paquete }
}

@Composable
fun Eliminacion(apps: List<Ficha>, ficheros: List<String>, alAutomatica: () -> Unit, alTerminar: () -> Unit) {
    val ctx = LocalContext.current
    // Cada vez que se vuelve de Ajustes o de la confirmación se mira de nuevo cómo está todo
    var vuelta by remember { mutableIntStateOf(0) }
    // Las que ya se intentaron: si la persona cancela o Android no deja, se pasa a la siguiente
    // en vez de volver a pedir lo mismo una y otra vez. Si al volver le falta otra cosa (ya no es
    // administrador y ahora toca desinstalarla), eso se pide.
    val intentadas = remember { mutableStateMapOf<String, Falta>() }
    val lanzador = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { vuelta++ }
    // La ficha de otro perfil no devuelve nada: se mira todo de nuevo cada vez que se vuelve a Zorro
    LifecycleResumeEffect(Unit) {
        vuelta++
        onPauseOrDispose { }
    }
    // Si la persona no llegó a detenerla, no se insiste: se pasa a desinstalarla igualmente
    val estado = remember(vuelta) {
        apps.associate { f ->
            val e = faltaA(ctx, f.paquete)
            f.paquete to if (e == Falta.DETENER && intentadas[f.paquete] == Falta.DETENER) Falta.DESINSTALAR else e
        }
    }
    val siguiente = apps.firstOrNull { f ->
        val e = estado[f.paquete]
        e in pendientes && intentadas[f.paquete] != e
    }
    var modoSeguro by remember { mutableStateOf(false) }

    // null: sin tocar; true: borrado; false: no se pudo
    val borrados = remember { mutableStateMapOf<String, Boolean>() }
    val quedanFicheros = ficheros.filter { borrados[it] == null }
    val quedan = apps.filter { estado[it.paquete] in pendientes }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(vertical = 8.dp)) {
        if (apps.isNotEmpty()) {
            Apartado(stringResource(R.string.elim_titulo), Color0.rojo, apps.size) {
                apps.forEach { f -> FilaEliminacion(f, estado[f.paquete] ?: Falta.NADA) }
            }
        }
        if (ficheros.isNotEmpty()) {
            Apartado(stringResource(R.string.elim_titulo_ficheros), Color0.ambar, ficheros.size) {
                ficheros.forEach { r -> FilaFicheroBorrado(r, borrados[r]) }
            }
        }
        Spacer(Modifier.height(16.dp))
        if (siguiente == null && quedanFicheros.isNotEmpty()) {
            BotonPrincipal(stringResource(R.string.elim_ficheros, quedanFicheros.size)) {
                quedanFicheros.forEach { r -> borrados[r] = borra(r) }
            }
        } else if (siguiente != null) {
            val falta = estado[siguiente.paquete]
            val (explica, texto) = when (falta) {
                Falta.ADMINISTRADOR -> R.string.elim_explica_admin to R.string.elim_quitar_admin
                Falta.DETENER -> R.string.elim_explica_detener to R.string.elim_detener
                Falta.OTRO_PERFIL -> R.string.elim_explica_otro_perfil to R.string.elim_desinstalar_otro_perfil
                Falta.SISTEMA -> R.string.elim_explica_sistema to R.string.elim_desactivar
                else -> R.string.elim_explica_borrar to R.string.elim_desinstalar
            }
            Text(
                stringResource(explica, siguiente.nombre),
                style = MaterialTheme.typography.bodySmall, color = Color0.secundario,
                modifier = Modifier.padding(horizontal = 20.dp, vertical = 8.dp),
            )
            BotonPrincipal(stringResource(texto, siguiente.nombre)) {
                intentadas[siguiente.paquete] = falta!!
                val uri = "package:${siguiente.paquete}".toUri()
                when (falta) {
                    Falta.ADMINISTRADOR -> abreAdministradores(ctx) { lanzador.launch(it) }
                    Falta.SISTEMA, Falta.DETENER -> lanzador.launch(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, uri))
                    Falta.OTRO_PERFIL -> if (!abreEnPerfil(ctx, siguiente.paquete)) vuelta++
                    else -> lanzador.launch(Intent(Intent.ACTION_DELETE, uri))
                }
            }
        } else if (quedan.isNotEmpty()) {
            // Alguna se canceló o no se dejó quitar: se vuelve a pedir solo lo que falta, sin analizar
            // todo otra vez
            BotonPrincipal(stringResource(R.string.elim_reintentar, quedan.size)) {
                intentadas.clear()
                vuelta++
            }
            Spacer(Modifier.height(10.dp))
            BotonSecundario(stringResource(R.string.elim_reanalizar), alTerminar)
        } else {
            BotonPrincipal(stringResource(R.string.elim_reanalizar), alPulsar = alTerminar)
        }

        // Para cuando un espía se pone delante de todo o cierra los ajustes y no deja seguir
        if (quedan.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            TextButton(onClick = { modoSeguro = !modoSeguro }, modifier = Modifier.padding(horizontal = 12.dp)) {
                Text(stringResource(R.string.seguro_abrir), style = MaterialTheme.typography.labelMedium, color = Color0.texto)
            }
            if (modoSeguro) {
                SiNoDejaSeguir(quedan)
                BotonSecundario(stringResource(R.string.elim_probar_automatica), alAutomatica)
            }
        }
    }
}

private val pendientes = setOf(Falta.ADMINISTRADOR, Falta.DETENER, Falta.DESINSTALAR, Falta.SISTEMA, Falta.OTRO_PERFIL)

// Para cuando un espía se pone delante de Zorro Analyzer o no deja seguir. Lo primero es hacerlo
// desde Ajustes, sin abrir Zorro: OwnSpy, por ejemplo, tapa a Zorro pero no a Ajustes. El modo
// seguro va después y solo para lo que no es administrador: con la app parada Android no llega a
// quitarle el administrador, y al reiniciar lo deshace. Así se comprobó en Android 15.
// [quedan] son las apps por quitar; desde la pantalla de inicio todavía no se sabe cuáles.
@Composable
fun SiNoDejaSeguir(quedan: List<Ficha>) {
    Apartado(stringResource(R.string.seguro_titulo), Color0.ambar) {
        Text(stringResource(R.string.seguro_explica), style = MaterialTheme.typography.bodySmall)
        if (quedan.isNotEmpty()) {
            Spacer(Modifier.height(6.dp))
            Text(stringResource(R.string.seguro_apuntar), style = MaterialTheme.typography.bodySmall)
            quedan.forEach { f ->
                Text("${f.nombre} · ${f.paquete}", style = MaterialTheme.typography.labelSmall, fontWeight = FontWeight(600))
            }
        }
        Spacer(Modifier.height(6.dp))
        listOf(R.string.seguro_1, R.string.seguro_2, R.string.seguro_3, R.string.seguro_4)
            .forEachIndexed { i, t -> Text("${i + 1}. " + stringResource(t), style = MaterialTheme.typography.bodySmall) }
        Spacer(Modifier.height(6.dp))
        Text(stringResource(R.string.seguro_modo), style = MaterialTheme.typography.bodySmall)
        Spacer(Modifier.height(6.dp))
        Text(stringResource(R.string.seguro_ultimo), style = MaterialTheme.typography.bodySmall, color = Color0.secundario)
    }
}

// Borra un fichero o una carpeta marcados en el informe. true si ya no existe.
fun borra(ruta: String): Boolean = File(ruta).let { seBorra(it) && it.deleteRecursively() && !it.exists() }

// Solo se borra lo que, una vez resuelta la ruta de verdad, sigue dentro del almacenamiento
// compartido y es lo mismo que se enseñó. Android no deja crear enlaces simbólicos ahí, pero si
// algún teléfono lo permitiera, un enlace no podría llevar el borrado a otra parte.
private fun seBorra(f: File): Boolean = runCatching {
    val raiz = Environment.getExternalStorageDirectory().canonicalFile
    val real = f.canonicalFile
    real.path.startsWith(raiz.path + File.separator) && real.path == f.absoluteFile.path
}.getOrDefault(false)

@Composable
private fun FilaFicheroBorrado(ruta: String, borrado: Boolean?) {
    val (texto, color) = when (borrado) {
        true -> R.string.elim_fichero_borrado to Color0.verde
        false -> R.string.elim_fichero_error to Color0.rojo
        null -> R.string.elim_fichero_falta to Color0.ambar
    }
    Row {
        Column(Modifier.weight(1f)) {
            Text(ruta.substringAfterLast('/'), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight(600))
            Text(ruta, style = MaterialTheme.typography.labelSmall, color = Color0.secundario)
            Text(stringResource(texto), style = MaterialTheme.typography.labelSmall, color = color)
        }
        Spacer(Modifier.width(8.dp))
        Text(if (borrado == true) "✓" else "·", color = color, style = MaterialTheme.typography.titleMedium)
    }
}

@Composable
private fun FilaEliminacion(f: Ficha, falta: Falta) {
    val (texto, color) = when (falta) {
        Falta.NADA -> R.string.elim_hecha to Color0.verde
        Falta.ADMINISTRADOR -> R.string.elim_falta_admin to Color0.rojo
        Falta.DETENER -> R.string.elim_falta_detener to Color0.rojo
        Falta.DESINSTALAR -> R.string.elim_falta_borrar to Color0.rojo
        Falta.SISTEMA -> R.string.elim_falta_sistema to Color0.rojo
        Falta.OTRO_PERFIL -> R.string.elim_falta_otro_perfil to Color0.rojo
        Falta.DESACTIVADA -> R.string.elim_desactivada to Color0.verde
        Falta.OTRO_ESPACIO -> R.string.elim_otro_espacio to Color0.ambar
    }
    Row {
        Column(Modifier.weight(1f)) {
            Text(f.nombre, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight(600))
            Text(f.paquete, style = MaterialTheme.typography.labelSmall, color = Color0.secundario)
            Text(stringResource(texto), style = MaterialTheme.typography.labelSmall, color = color)
        }
        Spacer(Modifier.width(8.dp))
        Text(if (falta == Falta.NADA || falta == Falta.DESACTIVADA) "✓" else "·", color = color, style = MaterialTheme.typography.titleMedium)
    }
}

// La pantalla de administradores no tiene una acción pública: se prueba con las que usan los
// fabricantes y, si ninguna existe, se abre Seguridad, que la tiene dentro.
private fun abreAdministradores(ctx: Context, lanza: (Intent) -> Unit) {
    val candidatas = listOf(
        Intent().setComponent(ComponentName("com.android.settings", "com.android.settings.Settings\$DeviceAdminSettingsActivity")),
        Intent().setComponent(ComponentName("com.android.settings", "com.android.settings.DeviceAdminSettings")),
        Intent(Settings.ACTION_SECURITY_SETTINGS),
    )
    val vale = candidatas.firstOrNull { it.resolveActivity(ctx.packageManager) != null } ?: candidatas.last()
    try {
        lanza(vale)
    } catch (_: ActivityNotFoundException) {
        lanza(Intent(Settings.ACTION_SETTINGS))
    }
}
