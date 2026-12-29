/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.ui

import android.content.Context
import android.content.Intent
import androidx.core.net.toUri
import android.os.Build
import android.provider.Settings
import android.net.VpnService
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.material3.AlertDialog
import com.zorroanalyzer.Informes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.TextLinkStyles
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.LinkAnnotation
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import com.zorroanalyzer.Actualizador
import com.zorroanalyzer.automatica.Automatica
import com.zorroanalyzer.BuildConfig
import com.zorroanalyzer.NuevaVersion
import com.zorroanalyzer.Almacen
import com.zorroanalyzer.Lector
import com.zorroanalyzer.informe.InformePdf
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import com.zorroanalyzer.Caso
import com.zorroanalyzer.Estado
import com.zorroanalyzer.Fase
import com.zorroanalyzer.Hallado
import com.zorroanalyzer.Paso
import com.zorroanalyzer.R
import com.zorroanalyzer.motor.Bloque
import com.zorroanalyzer.motor.Ficha
import com.zorroanalyzer.motor.Hallazgo
import com.zorroanalyzer.motor.Motivo

@Composable
fun Inicio(
    base: String, estadoBase: Actualizador.Resultado?, version: String, act: Actualizaciones,
    informes: List<Informes.Resumen>, alAbrirInforme: (String) -> Unit, alLimpiarInformes: () -> Unit,
    alAnalizar: () -> Unit,
) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(vertical = 8.dp)) {
        Text(
            stringResource(R.string.inicio_explica),
            style = MaterialTheme.typography.bodyMedium, color = Color0.texto,
            modifier = Modifier.padding(horizontal = 20.dp, vertical = 12.dp),
        )
        Apartado(stringResource(R.string.inicio_base)) {
            Text(base, style = MaterialTheme.typography.bodySmall, color = Color0.texto)
        }
        DepuracionEncendida()
        InformesGuardados(informes, alAbrirInforme, alLimpiarInformes)
        PermisosOpcionales()
        ActualizacionesDeZorro(estadoBase, version, act)
        // Android pide permiso para la VPN sin decir para qué: se explica antes de pulsar
        Text(
            stringResource(R.string.vpn_aviso), style = MaterialTheme.typography.bodySmall, color = Color0.secundario,
            modifier = Modifier.padding(horizontal = 20.dp, vertical = 8.dp),
        )
        // La primera vez Android pide permiso para la VPN: antes se explica y se pregunta
        val ctxInicio = LocalContext.current
        var avisoVpn by remember { mutableStateOf(false) }
        BotonPrincipal(stringResource(R.string.analizar)) {
            if (VpnService.prepare(ctxInicio) != null) avisoVpn = true else alAnalizar()
        }
        if (avisoVpn) ConfirmaPermiso(
            stringResource(R.string.vpn_aviso) + "\n\n" + stringResource(R.string.desea_continuar),
            alCerrar = { avisoVpn = false }, alContinuar = alAnalizar,
        )
        // Desde aquí también: hay espías que no dejan ni empezar el análisis
        var ayuda by remember { mutableStateOf(false) }
        Spacer(Modifier.height(8.dp))
        TextButton(onClick = { ayuda = !ayuda }, modifier = Modifier.padding(horizontal = 12.dp)) {
            Text(stringResource(R.string.seguro_abrir), style = MaterialTheme.typography.labelMedium, color = Color0.texto)
        }
        if (ayuda) SiNoDejaSeguir(emptyList())
        Spacer(Modifier.height(24.dp))
        Fuentes()
        DesinstalarZorro()
        Text(
            stringResource(R.string.pie, version),
            style = MaterialTheme.typography.labelSmall, color = Color0.tenue,
            modifier = Modifier.fillMaxWidth().padding(16.dp), textAlign = TextAlign.Center,
        )
    }
}

// Los informes que siguen en la app, del más nuevo al más viejo. Se abren tocándolos y se
// limpian todos de una vez, con aviso de que los PDF guardados fuera no se tocan.
@Composable
private fun InformesGuardados(informes: List<Informes.Resumen>, alAbrir: (String) -> Unit, alLimpiar: () -> Unit) {
    if (informes.isEmpty()) return
    var preguntando by remember { mutableStateOf(false) }
    Apartado(stringResource(R.string.informes_titulo), cuantos = informes.size) {
        informes.forEach { i ->
            Row(
                Modifier.fillMaxWidth().clickable { alAbrir(i.id) }.padding(vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    Text(fecha(i.inicio), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight(600))
                    Text(i.id, style = MaterialTheme.typography.labelSmall, color = Color0.secundario)
                }
                Text(
                    if (i.limpio) stringResource(R.string.informes_limpio)
                    else pluralStringResource(R.plurals.hallazgos, i.hallazgos, i.hallazgos),
                    style = MaterialTheme.typography.labelMedium,
                    color = if (i.limpio) Color0.verde else Color0.rojo,
                )
            }
        }
        TextButton(onClick = { preguntando = true }) {
            Text(stringResource(R.string.informes_limpiar), style = MaterialTheme.typography.labelMedium, color = Color0.texto)
        }
    }
    if (preguntando) {
        AlertDialog(
            onDismissRequest = { preguntando = false },
            title = { Text(stringResource(R.string.informes_limpiar)) },
            text = { Text(stringResource(R.string.informes_limpiar_aviso)) },
            confirmButton = {
                TextButton(onClick = { preguntando = false; alLimpiar() }) {
                    Text(stringResource(R.string.informes_limpiar_si), color = Color0.rojo)
                }
            },
            dismissButton = {
                TextButton(onClick = { preguntando = false }) {
                    Text(stringResource(R.string.cancelar), color = Color0.texto)
                }
            },
        )
    }
}

// Quitar Zorro Analyzer del teléfono. Lo confirma Android con su propio diálogo, como con
// cualquier app; al desinstalar se revocan los permisos y se borra la carpeta privada con los
// informes guardados. Los PDF que se guardaron fuera no son de la app y se quedan.
@Composable
private fun DesinstalarZorro() {
    val ctx = LocalContext.current
    var preguntando by remember { mutableStateOf(false) }
    TextButton(onClick = { preguntando = true }, modifier = Modifier.fillMaxWidth()) {
        Text(stringResource(R.string.desinstalar_zorro), style = MaterialTheme.typography.labelSmall, color = Color0.tenue)
    }
    if (preguntando) {
        AlertDialog(
            onDismissRequest = { preguntando = false },
            title = { Text(stringResource(R.string.desinstalar_zorro)) },
            text = { Text(stringResource(R.string.desinstalar_zorro_aviso)) },
            confirmButton = {
                TextButton(onClick = {
                    preguntando = false
                    ctx.startActivity(Intent(Intent.ACTION_DELETE, "package:${ctx.packageName}".toUri()))
                }) {
                    Text(stringResource(R.string.desinstalar_zorro_si), color = Color0.rojo)
                }
            },
            dismissButton = {
                TextButton(onClick = { preguntando = false }) {
                    Text(stringResource(R.string.cancelar), color = Color0.texto)
                }
            },
        )
    }
}

// Lo que necesita la pantalla de inicio para los botones de actualizar
class Actualizaciones(
    val app: NuevaVersion.Resultado?,
    val buscandoApp: Boolean,
    val alActualizarFuentes: () -> Unit,
    val alBuscarVersion: () -> Unit,
)

// Actualizar las fuentes y ver si hay una versión nueva de la app, con el mismo aspecto que los
// permisos. Las fuentes se comprueban solas al abrir; el botón es para hacerlo cuando se quiera.
@Composable
private fun ActualizacionesDeZorro(estadoBase: Actualizador.Resultado?, version: String, act: Actualizaciones) {
    val ctx = LocalContext.current
    Apartado(stringResource(R.string.act_titulo)) {
        val (estado, color) = when (estadoBase) {
            null -> R.string.base_estado_comprobando to Color0.secundario
            Actualizador.Resultado.AL_DIA -> R.string.base_estado_al_dia to Color0.verde
            Actualizador.Resultado.ACTUALIZADA -> R.string.base_estado_actualizada to Color0.verde
            Actualizador.Resultado.SIN_CONEXION -> R.string.base_estado_sin_conexion to Color0.ambar
            Actualizador.Resultado.RECHAZADA -> R.string.base_estado_rechazada to Color0.rojo
        }
        FilaAccion(
            stringResource(R.string.act_fuentes), stringResource(estado), color,
            stringResource(R.string.act_actualizar).takeIf { estadoBase != null }, act.alActualizarFuentes,
        )
        // En la versión de Google Play las actualizaciones de la app las lleva Play
        if (!BuildConfig.BUSCA_VERSION_NUEVA) return@Apartado
        Spacer(Modifier.height(10.dp))
        val app = act.app
        val (texto, colorApp) = when {
            act.buscandoApp -> stringResource(R.string.app_buscando) to Color0.secundario
            app == null -> stringResource(R.string.app_instalada, version) to Color0.secundario
            app == NuevaVersion.Resultado.SinPublicar -> stringResource(R.string.app_sin_publicar) to Color0.secundario
            app == NuevaVersion.Resultado.AlDia -> stringResource(R.string.app_al_dia, version) to Color0.verde
            app == NuevaVersion.Resultado.SinConexion -> stringResource(R.string.app_sin_conexion) to Color0.ambar
            app is NuevaVersion.Resultado.Nueva -> stringResource(R.string.app_nueva, app.version) to Color0.ambar
            else -> "" to Color0.secundario
        }
        val nueva = app as? NuevaVersion.Resultado.Nueva
        FilaAccion(
            stringResource(R.string.act_app), texto, colorApp,
            when {
                act.buscandoApp -> null
                nueva != null -> stringResource(R.string.act_descargar)
                else -> stringResource(R.string.act_buscar)
            },
        ) {
            if (nueva != null) ctx.startActivity(Intent(Intent.ACTION_VIEW, nueva.pagina.toUri()))
            else act.alBuscarVersion()
        }
    }
}

// Como las filas de permisos: qué es, cómo está y el botón a la derecha. Sin botón mientras trabaja.
@Composable
private fun FilaAccion(nombre: String, estado: String, color: Color, boton: String?, alPulsar: () -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(nombre, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight(600))
            Text(estado, style = MaterialTheme.typography.labelSmall, color = color)
        }
        Spacer(Modifier.width(10.dp))
        if (boton != null) {
            TextButton(onClick = alPulsar) {
                Text(boton, style = MaterialTheme.typography.labelMedium, color = Color0.texto)
            }
        }
    }
}

// De dónde salen las firmas y con qué licencia. Los datos de Maltrail Trails no son GPL: se usan
// con permiso escrito de sus autores y se citan así, como pidieron.
@Composable
private fun Fuentes() {
    var abierta by remember { mutableStateOf(false) }
    TextButton(onClick = { abierta = !abierta }, modifier = Modifier.fillMaxWidth()) {
        Text(stringResource(R.string.fuentes_titulo), style = MaterialTheme.typography.labelSmall, color = Color0.tenue)
    }
    if (abierta) {
        Apartado(stringResource(R.string.fuentes_titulo)) {
            Text(stringResource(R.string.fuentes_echap), style = MaterialTheme.typography.bodySmall)
            Spacer(Modifier.height(6.dp))
            Text(conEnlace(stringResource(R.string.fuentes_trails), "Maltrail Trails", "https://github.com/stamparm/trails"), style = MaterialTheme.typography.bodySmall)
        }
    }
}

// El nombre de una fuente, la primera vez que sale en el texto, abre su página de GitHub
private fun conEnlace(texto: String, nombre: String, url: String): AnnotatedString = buildAnnotatedString {
    append(texto)
    val i = texto.indexOf(nombre)
    if (i >= 0) addLink(LinkAnnotation.Url(url, TextLinkStyles(SpanStyle(textDecoration = TextDecoration.Underline))), i, i + nombre.length)
}

// La depuración inalámbrica abierta es una entrada al teléfono. Si está encendida, sea por una
// eliminación automática que no terminó o por otra cosa, se dice y se lleva a apagarla.
@Composable
private fun DepuracionEncendida() {
    val ctx = LocalContext.current
    var vuelta by remember { mutableIntStateOf(0) }
    LifecycleResumeEffect(Unit) {
        vuelta++
        onPauseOrDispose { }
    }
    val encendida = remember(vuelta) { Automatica.global(ctx, Automatica.ADB_WIFI) }
    if (!encendida) return
    Apartado(stringResource(R.string.depuracion_titulo), Color0.rojo) {
        Text(stringResource(R.string.depuracion_explica), style = MaterialTheme.typography.bodySmall)
        TextButton(onClick = { runCatching { ctx.startActivity(Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)) } }) {
            Text(stringResource(R.string.auto_abrir_desarrollo), style = MaterialTheme.typography.labelMedium, color = Color0.texto)
        }
    }
}

// Los dos permisos que no hacen falta para analizar pero dejan ver más. Se miran de nuevo cada
// vez que se vuelve a la app, porque se conceden en Ajustes.
@Composable
private fun PermisosOpcionales() {
    val ctx = LocalContext.current
    var vuelta by remember { mutableIntStateOf(0) }
    LifecycleResumeEffect(Unit) {
        vuelta++
        onPauseOrDispose { }
    }
    val archivos = remember(vuelta) { Almacen(ctx).accesible() }
    val uso = remember(vuelta) { Lector.accesoDeUso(ctx) }
    Apartado(stringResource(R.string.permisos_titulo)) {
        // Son los mismos permisos que pide un programa espía: se dice para qué y por qué fiarse
        Text(stringResource(R.string.permisos_aviso), style = MaterialTheme.typography.bodySmall, color = Color0.secundario)
        Spacer(Modifier.height(8.dp))
        var pedir by remember { mutableStateOf<(() -> Unit)?>(null) }
        pedir?.let { ir -> ConfirmaPermiso(alCerrar = { pedir = null }, alContinuar = ir) }
        FilaPermiso(stringResource(R.string.permiso_archivos), stringResource(R.string.permiso_archivos_para), archivos) { pedir = {
            val i = if (Build.VERSION.SDK_INT >= 30) {
                Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, "package:${ctx.packageName}".toUri())
            } else {
                Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, "package:${ctx.packageName}".toUri())
            }
            ctx.startActivity(i)
        } }
        FilaPermiso(stringResource(R.string.permiso_uso), stringResource(R.string.permiso_uso_para), uso) { pedir = {
            ctx.startActivity(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS))
        } }
    }
}

// Antes de cada permiso: para qué se usa y si se quiere seguir. Antes de la VPN se dice lo que hace
// la VPN, que es lo que la persona va a aceptar justo después.
@Composable
private fun ConfirmaPermiso(
    texto: String = stringResource(R.string.permiso_confirmar),
    alCerrar: () -> Unit, alContinuar: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = alCerrar,
        title = { Text(stringResource(R.string.permiso_confirmar_titulo)) },
        text = { Text(texto) },
        confirmButton = {
            TextButton(onClick = { alCerrar(); alContinuar() }) {
                Text(stringResource(R.string.continuar), color = Color0.texto)
            }
        },
        dismissButton = {
            TextButton(onClick = alCerrar) {
                Text(stringResource(R.string.cancelar), color = Color0.secundario)
            }
        },
    )
}

@Composable
private fun FilaPermiso(nombre: String, para: String, dado: Boolean, alPedir: () -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(nombre, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight(600))
            Text(para, style = MaterialTheme.typography.labelSmall, color = Color0.secundario)
        }
        Spacer(Modifier.width(10.dp))
        if (dado) {
            Text(stringResource(R.string.permiso_dado), style = MaterialTheme.typography.labelMedium, color = Color0.verde)
        } else {
            TextButton(onClick = alPedir) {
                Text(stringResource(R.string.permiso_dar), style = MaterialTheme.typography.labelMedium, color = Color0.texto)
            }
        }
    }
}

@Composable
fun Analisis(estado: Estado, alTerminarRed: () -> Unit, alVerInforme: () -> Unit) {
    // La captura de red dura minutos: la pantalla no se apaga mientras el análisis está en marcha.
    val vista = LocalView.current
    DisposableEffect(estado.corriendo) {
        vista.keepScreenOn = estado.corriendo
        onDispose { vista.keepScreenOn = false }
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(vertical = 8.dp)) {
        val titulo = if (estado.caso != null) R.string.analisis_fin else R.string.analisis_titulo
        Apartado(stringResource(titulo)) {
            Fase.entries.forEach { FilaFase(it, estado.pasos[it] ?: Paso.Pendiente) }
        }
        if (estado.pasos[Fase.RED] is Paso.EnCurso) {
            Text(
                stringResource(R.string.red_explica), style = MaterialTheme.typography.bodySmall,
                color = Color0.secundario, modifier = Modifier.padding(horizontal = 20.dp, vertical = 12.dp),
            )
            BotonSecundario(stringResource(R.string.red_terminar), alTerminarRed)
        }
        // Si otra VPN impidió la captura, se lleva a donde se quita
        val red = estado.pasos[Fase.RED]
        if (red is Paso.Omitida && red.motivo in conflictoVpn) {
            val ctx = LocalContext.current
            Spacer(Modifier.height(12.dp))
            BotonSecundario(stringResource(R.string.ajustes_vpn)) {
                ctx.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
            }
        }
        if (estado.caso != null) {
            Spacer(Modifier.height(16.dp))
            BotonPrincipal(stringResource(R.string.ver_informe), alPulsar = alVerInforme)
        }
    }
}

private val conflictoVpn = setOf(R.string.omitida_siempre_activa, R.string.omitida_otra_vpn, R.string.omitida_sin_tunel)

@Composable
private fun FilaFase(f: Fase, p: Paso) {
    Column {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(18.dp), contentAlignment = Alignment.Center) {
                when (p) {
                    is Paso.EnCurso -> CircularProgressIndicator(Modifier.size(14.dp), strokeWidth = 2.dp, color = Color0.texto)
                    is Paso.Hecha -> Text("✓", color = Color0.verde, style = MaterialTheme.typography.labelLarge)
                    is Paso.Omitida -> Text("–", color = Color0.tenue, style = MaterialTheme.typography.labelLarge)
                    Paso.Pendiente -> Box(Modifier.size(6.dp).background(Color0.linea))
                }
            }
            Spacer(Modifier.width(10.dp))
            val color = if (p == Paso.Pendiente) Color0.tenue else Color0.texto
            Text(stringResource(f.texto), style = MaterialTheme.typography.bodySmall, color = color, modifier = Modifier.weight(1f))
            val d = detalle(f, p)
            if (d.isNotEmpty()) {
                Spacer(Modifier.width(10.dp))
                Text(d, style = MaterialTheme.typography.labelSmall, color = Color0.secundario)
            }
        }
        if (p is Paso.Omitida) {
            Text(
                stringResource(p.motivo), style = MaterialTheme.typography.labelSmall, color = Color0.tenue,
                modifier = Modifier.padding(start = 28.dp, top = 2.dp),
            )
        }
        if (p is Paso.EnCurso && p.total > 0) {
            LinearProgressIndicator(
                progress = { p.hechas.toFloat() / p.total },
                modifier = Modifier.fillMaxWidth().padding(start = 28.dp, top = 6.dp).height(3.dp),
                color = Color0.texto, trackColor = Color0.lineaSuave,
            )
        }
    }
}

@Composable
private fun detalle(f: Fase, p: Paso): String = when (p) {
    is Paso.EnCurso -> when {
        f == Fase.RED -> stringResource(R.string.red_en_curso, reloj(p.total - p.hechas), p.nota)
        f == Fase.DIRECTORIOS && p.nota.isNotEmpty() -> stringResource(R.string.paso_ficheros, p.nota)
        p.total > 0 -> stringResource(R.string.paso_de, p.hechas, p.total)
        else -> ""
    }
    is Paso.Omitida -> stringResource(R.string.paso_omitida)
    is Paso.Hecha -> when {
        p.detalle.isEmpty() -> ""
        f == Fase.ESPACIOS -> stringResource(R.string.paso_fuera, p.detalle)
        f == Fase.COTEJO -> pluralStringResource(R.plurals.hallazgos, p.detalle.toInt(), p.detalle.toInt())
        f == Fase.RED -> stringResource(R.string.paso_red, p.detalle)
        f == Fase.DIRECTORIOS -> stringResource(R.string.paso_ficheros, p.detalle)
        f == Fase.BASE -> p.detalle
        else -> stringResource(R.string.paso_apps, p.detalle)
    }
    Paso.Pendiente -> ""
}

private fun reloj(segundos: Int) = "%d:%02d".format(segundos / 60, segundos % 60)

@Composable
fun PantallaInforme(caso: Caso, marcadas: MutableMap<String, Boolean>, alEliminar: (List<Ficha>, List<String>) -> Unit, alFinalizar: () -> Unit) {
    val ctx = LocalContext.current
    val inf = caso.informe
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(vertical = 8.dp)) {
        Apartado(stringResource(R.string.informe_titulo)) {
            Campo(stringResource(R.string.campo_caso), caso.id)
            Campo(stringResource(R.string.campo_fecha), fecha(caso.inicio))
            Campo(stringResource(R.string.campo_duracion), stringResource(R.string.segundos, ((caso.fin - caso.inicio) / 1000).toInt()))
            Campo(stringResource(R.string.campo_dispositivo), caso.dispositivo)
            Campo(stringResource(R.string.campo_android), caso.android)
            Campo(stringResource(R.string.campo_apps), caso.apps.toString())
            Campo(stringResource(R.string.campo_base), caso.firmas)
        }

        val sinDueno = inf.redSinDueno.isNotEmpty()
        val huecos = remember(caso.id) { Textos.sinAnalizar(ctx, caso) }
        val conclusion = Textos.conclusion(caso, huecos)
        Text(
            stringResource(conclusion.texto), style = MaterialTheme.typography.titleMedium,
            color = when (conclusion.nivel) {
                Textos.Nivel.ROJO -> Color0.rojo
                Textos.Nivel.AMBAR -> Color0.ambar
                Textos.Nivel.VERDE -> Color0.verde
            },
            modifier = Modifier.padding(horizontal = 20.dp, vertical = 12.dp),
        )
        if (!conclusion.algo) {
            Text(
                stringResource(R.string.limpio_detalle, caso.apps), style = MaterialTheme.typography.bodySmall,
                color = Color0.secundario, modifier = Modifier.padding(horizontal = 20.dp),
            )
        }

        if (huecos.isNotEmpty()) {
            Apartado(stringResource(R.string.bloque_sin_analizar), Color0.ambar, huecos.size) {
                huecos.forEach { Text("· $it", style = MaterialTheme.typography.bodySmall) }
                Spacer(Modifier.height(6.dp))
                Text(stringResource(R.string.sin_analizar_repetir), style = MaterialTheme.typography.bodySmall, color = Color0.secundario)
            }
        }

        Bloque.entries.forEach { b ->
            val suyos = inf.hallazgos.filter { it.bloque == b }
            if (suyos.isNotEmpty()) {
                Apartado(stringResource(rotulo(b)), colorDe(b), suyos.size) {
                    suyos.forEach { h -> FilaHallazgo(ctx, h, marcadas[h.ficha.paquete] == true) { marcadas[h.ficha.paquete] = it } }
                }
            }
        }
        // Lo que sale por conducta puede ser una app buena que Zorro no conoce: se dice antes de borrar
        if (inf.hallazgos.any { it.bloque == Bloque.ESPIONAJE || it.bloque == Bloque.SOSPECHOSO }) {
            Text(
                stringResource(R.string.aviso_legitimas), style = MaterialTheme.typography.bodySmall,
                color = Color0.secundario, modifier = Modifier.padding(horizontal = 20.dp, vertical = 8.dp),
            )
        }

        if (inf.instaladores.isNotEmpty()) {
            Apartado(stringResource(R.string.bloque_instaladores), Color0.rojo, inf.instaladores.size) {
                inf.instaladores.forEach { h ->
                    val i = h.instalador
                    FilaFichero(i.ruta, stringResource(R.string.instalador_detalle, tamano(i.bytes), fecha(i.modificado)), marcadas) {
                        h.motivos.forEach { m -> Text("· " + textoMotivo(m), style = MaterialTheme.typography.bodySmall) }
                    }
                }
            }
        }
        if (sinDueno) {
            Apartado(stringResource(R.string.bloque_red), Color0.rojo, inf.redSinDueno.size) {
                inf.redSinDueno.forEach { h ->
                    Column {
                        Text(h.contacto.destino, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight(600))
                        Text(stringResource(R.string.red_veces, h.contacto.veces), style = MaterialTheme.typography.labelSmall, color = Color0.secundario)
                        h.motivos.forEach { m -> Text("· " + textoMotivo(m), style = MaterialTheme.typography.bodySmall) }
                    }
                }
            }
        }
        if (inf.carpetas.isNotEmpty()) {
            Apartado(stringResource(R.string.bloque_carpetas), Color0.ambar, inf.carpetas.size) {
                inf.carpetas.forEach { c ->
                    FilaFichero(c.ruta, stringResource(R.string.carpeta_detalle, c.ficheros, c.grabaciones, c.imagenes, c.basesDeDatos), marcadas) {
                        if (c.conNomedia) Text("· " + stringResource(R.string.carpeta_nomedia), style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        }

        if (caso.enOtroEspacio.isNotEmpty()) {
            Apartado(stringResource(R.string.bloque_espacios), Color0.ambar, caso.enOtroEspacio.size) {
                caso.enOtroEspacio.forEach {
                    Column {
                        Text(it.nombre, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight(600))
                        Text(it.paquete, style = MaterialTheme.typography.labelSmall, color = Color0.secundario)
                    }
                }
            }
        }
        if (caso.avisos.isNotEmpty()) {
            Apartado(stringResource(R.string.bloque_avisos), Color0.secundario, caso.avisos.size) {
                caso.avisos.forEach { Text("· " + textoAviso(it), style = MaterialTheme.typography.bodySmall) }
            }
        }
        SinInstalarNada()
        Spacer(Modifier.height(16.dp))
        // El informe ya está guardado en la app; aquí se saca en PDF firmado o se vuelve al inicio
        val elegidas = inf.hallazgos.filter { marcadas[it.ficha.paquete] == true }.map { it.ficha }
        val ficheros = marcadas.filter { it.key.startsWith("f:") && it.value }.keys.map { it.removePrefix("f:") }
        if (elegidas.isNotEmpty() || ficheros.isNotEmpty()) {
            BotonPrincipal(stringResource(R.string.eliminar, elegidas.size + ficheros.size)) { alEliminar(elegidas, ficheros) }
            Spacer(Modifier.height(10.dp))
        }
        ExportarFirmado(caso)
        Spacer(Modifier.height(10.dp))
        BotonSecundario(stringResource(R.string.finalizar), alFinalizar)
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun FilaHallazgo(ctx: Context, h: Hallazgo, marcada: Boolean, alMarcar: (Boolean) -> Unit) {
    val f = h.ficha
    Row(verticalAlignment = Alignment.Top) {
        Checkbox(
            checked = marcada, onCheckedChange = alMarcar,
            colors = CheckboxDefaults.colors(checkedColor = Color0.accion, uncheckedColor = Color0.secundario),
        )
        Column(Modifier.weight(1f).padding(top = 12.dp)) {
            Text(f.nombre, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight(600))
            Text(f.paquete, style = MaterialTheme.typography.labelSmall, color = Color0.secundario)
            val instalacion = listOfNotNull(
                f.instalada?.let { stringResource(R.string.instalada_el, fecha(it)) },
                f.instaladaDesde?.let { stringResource(R.string.instalada_desde, nombreDe(ctx, it)) },
            ).joinToString(" ")
            if (instalacion.isNotEmpty()) Text(instalacion, style = MaterialTheme.typography.labelSmall, color = Color0.secundario)
            if (f.enOtroEspacio) Text(stringResource(R.string.en_otro_espacio), style = MaterialTheme.typography.labelSmall, color = Color0.ambar)
            Textos.lee(ctx, h.lee)?.let {
                Spacer(Modifier.height(6.dp))
                Text(it, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight(600), color = Color0.texto)
            }
            Spacer(Modifier.height(6.dp))
            h.motivos.forEach { m -> Text("· " + textoMotivo(m), style = MaterialTheme.typography.bodySmall, color = Color0.texto) }
        }
    }
}

// Lo que ningún análisis puede ver porque no hay nada instalado: se explica dónde mirarlo
@Composable
private fun SinInstalarNada() {
    val ctx = LocalContext.current
    Apartado(stringResource(R.string.sin_instalar_titulo), Color0.secundario) {
        Text(stringResource(R.string.sin_instalar_explica), style = MaterialTheme.typography.bodySmall)
        listOf(
            R.string.sin_instalar_1, R.string.sin_instalar_2, R.string.sin_instalar_3,
            R.string.sin_instalar_4, R.string.sin_instalar_5, R.string.sin_instalar_6,
        ).forEach { Text("· " + stringResource(it), style = MaterialTheme.typography.bodySmall) }
        if (Build.VERSION.SDK_INT >= 31) {
            Spacer(Modifier.height(6.dp))
            Text(stringResource(R.string.privacidad_explica), style = MaterialTheme.typography.bodySmall, color = Color0.secundario)
            TextButton(onClick = { abrePrivacidad(ctx) }) {
                Text(stringResource(R.string.privacidad_abrir), style = MaterialTheme.typography.labelMedium, color = Color0.texto)
            }
        }
    }
}

// Privacidad en Ajustes, que en Android 12 y siguientes es el panel con el historial de uso.
// Las acciones propias del panel (REVIEW_PERMISSION_USAGE) existen, pero Android no deja que
// una app normal las abra: se comprobó en Android 15.
private fun abrePrivacidad(ctx: Context) {
    runCatching { ctx.startActivity(Intent(Settings.ACTION_PRIVACY_SETTINGS)) }
        .onFailure { runCatching { ctx.startActivity(Intent(Settings.ACTION_SETTINGS)) } }
}

// Guarda el informe en PDF firmado por el chip del teléfono donde diga la persona. No necesita
// permisos: Android abre su propio selector de carpeta.
@Composable
private fun ExportarFirmado(caso: Caso) {
    val ctx = LocalContext.current
    // Los textos salen de LocalResources, que sigue al idioma si cambia mientras se exporta
    val textos = LocalResources.current
    val ambito = rememberCoroutineScope()
    var estado by remember(caso.id) { mutableStateOf<String?>(null) }
    var trabajando by remember(caso.id) { mutableStateOf(false) }
    val guardar = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/pdf")) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        trabajando = true
        estado = textos.getString(R.string.exportando)
        ambito.launch {
            estado = withContext(Dispatchers.IO) {
                runCatching {
                    val pdf = InformePdf.genera(ctx, caso)
                    ctx.contentResolver.openOutputStream(uri)?.use { it.write(pdf) } ?: error("sin destino")
                    textos.getString(R.string.exportado)
                }.getOrElse { textos.getString(R.string.exportar_error, it.message ?: it.javaClass.simpleName) }
            }
            trabajando = false
        }
    }
    BotonSecundario(stringResource(R.string.exportar)) { if (!trabajando) guardar.launch("ZorroAnalyzer-${caso.id}.pdf") }
    estado?.let {
        Text(it, style = MaterialTheme.typography.labelSmall, color = Color0.secundario,
            modifier = Modifier.padding(horizontal = 20.dp, vertical = 6.dp))
    }
}

// Un fichero o carpeta del informe, con su casilla y su ruta en monoespaciada
@Composable
private fun FilaFichero(ruta: String, detalle: String, marcadas: MutableMap<String, Boolean>, motivos: @Composable () -> Unit) {
    val clave = "f:$ruta"
    Row(verticalAlignment = Alignment.Top) {
        Checkbox(
            checked = marcadas[clave] == true, onCheckedChange = { marcadas[clave] = it },
            colors = CheckboxDefaults.colors(checkedColor = Color0.accion, uncheckedColor = Color0.secundario),
        )
        Column(Modifier.weight(1f).padding(top = 12.dp)) {
            Text(ruta.substringAfterLast('/'), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight(600))
            Text(ruta, style = MaterialTheme.typography.labelSmall, color = Color0.secundario)
            Text(detalle, style = MaterialTheme.typography.labelSmall, color = Color0.secundario)
            Spacer(Modifier.height(6.dp))
            motivos()
        }
    }
}

private fun tamano(bytes: Long) = Textos.tamano(bytes)

private fun rotulo(b: Bloque) = Textos.rotulo(b)

private fun colorDe(b: Bloque): Color = when (b) {
    Bloque.STALKERWARE, Bloque.CONTROL_PARENTAL, Bloque.ESPIONAJE -> Color0.rojo
    Bloque.SOSPECHOSO -> Color0.ambar
    Bloque.CONOCIDA -> Color0.secundario
}

@Composable
private fun textoMotivo(m: Motivo) = Textos.motivo(LocalContext.current, m)

@Composable
private fun textoAviso(h: Hallado) = Textos.aviso(LocalContext.current, h)

private fun fecha(ms: Long) = Textos.fecha(ms)

private fun nombreDe(ctx: Context, paquete: String) = Textos.nombreDe(ctx, paquete)
