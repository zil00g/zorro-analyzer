/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer

import android.content.pm.ApplicationInfo
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Bundle
import android.os.SystemClock
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.zorroanalyzer.motor.Ficha
import com.zorroanalyzer.ui.Actualizaciones
import com.zorroanalyzer.ui.AntesDeEliminar
import com.zorroanalyzer.ui.Analisis
import com.zorroanalyzer.ui.Eliminacion
import com.zorroanalyzer.ui.Color0
import com.zorroanalyzer.ui.Inicio
import com.zorroanalyzer.ui.PantallaAutomatica
import com.zorroanalyzer.automatica.Automatica
import com.zorroanalyzer.ui.Membrete
import com.zorroanalyzer.ui.PantallaInforme
import com.zorroanalyzer.ui.TemaZorro

enum class Pantalla { INICIO, ANALISIS, INFORME, ANTES_DE_ELIMINAR, ELIMINACION, AUTOMATICA }

class Principal : ComponentActivity() {
    private val analizador: Analizador by viewModels()
    private val automatica: Automatica by viewModels()

    // Android pide permiso la primera vez que se usa la VPN. Si no se da, se analiza sin red.
    // Si otra app está fijada como VPN siempre activa, Android cierra el diálogo sin enseñarlo y
    // devuelve lo mismo que si la persona dijera que no. Nadie pulsa Cancelar en menos de un
    // segundo, así que una respuesta tan rápida es del sistema. Se dice cuál de las cosas es.
    private var pedidaEn = 0L

    private val permisoVpn = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        val ok = it.resultCode == RESULT_OK
        val motivo = when {
            ok -> R.string.omitida_sin_vpn
            SystemClock.elapsedRealtime() - pedidaEn < 1000 -> R.string.omitida_siempre_activa
            otraVpn() -> R.string.omitida_otra_vpn
            else -> R.string.omitida_sin_vpn
        }
        analizador.empieza(red = ok, minutos = minutos(), sinRed = motivo)
    }

    private fun otraVpn(): Boolean {
        val cm = getSystemService(ConnectivityManager::class.java)
        return cm.activeNetwork?.let { cm.getNetworkCapabilities(it) }?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
    }

    private fun empieza() {
        val pide = VpnService.prepare(this)
        if (pide != null) {
            pedidaEn = SystemClock.elapsedRealtime()
            permisoVpn.launch(pide)
        } else analizador.empieza(red = true, minutos = minutos())
    }

    // En las compilaciones de prueba se puede acortar la captura: adb ... --ei minutos 1
    private fun minutos(): Int {
        val m = intent.getIntExtra("minutos", 0)
        return if (pruebas() && m > 0) m else Analizador.MINUTOS_RED
    }

    private fun pruebas() = applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0

    override fun onCreate(estado: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(estado)
        val version = packageManager.getPackageInfo(packageName, 0).versionName.orEmpty()
        // En las compilaciones de prueba se puede bajar las firmas de otro sitio: --es firmas http://...
        if (pruebas()) intent.getStringExtra("firmas")?.let { analizador.origenDePruebas(it) }
        if (estado == null) analizador.actualiza()
        setContent {
            TemaZorro {
                val e by analizador.estado.collectAsStateWithLifecycle()
                val base by analizador.base.collectAsStateWithLifecycle()
                val resumen by analizador.resumen.collectAsStateWithLifecycle()
                var pantalla by rememberSaveable { mutableStateOf(Pantalla.INICIO) }
                var aBorrar by remember { mutableStateOf(emptyList<Ficha>()) }
                var ficheros by remember { mutableStateOf(emptyList<String>()) }
                if (pantalla >= Pantalla.ANTES_DE_ELIMINAR && aBorrar.isEmpty() && ficheros.isEmpty()) pantalla = Pantalla.INFORME
                val caso = e.caso
                if (pantalla >= Pantalla.INFORME && caso == null) pantalla = Pantalla.INICIO
                BackHandler(pantalla != Pantalla.INICIO && !e.corriendo) {
                    pantalla = if (pantalla >= Pantalla.ANTES_DE_ELIMINAR) Pantalla.INFORME else Pantalla.INICIO
                }
                Column(Modifier.fillMaxSize().background(Color0.fondo).safeDrawingPadding()) {
                    Membrete()
                    when (pantalla) {
                        Pantalla.INICIO -> Inicio(
                            resumen ?: stringResource(R.string.base_cargando), base, version,
                            Actualizaciones(
                                app = analizador.app.collectAsStateWithLifecycle().value,
                                buscandoApp = analizador.buscandoApp.collectAsStateWithLifecycle().value,
                                alActualizarFuentes = analizador::actualizaFuentes,
                                alBuscarVersion = { analizador.buscaVersion(version) },
                            ),
                            informes = analizador.informes.collectAsStateWithLifecycle().value,
                            alAbrirInforme = { if (analizador.abre(it)) pantalla = Pantalla.INFORME },
                            alLimpiarInformes = analizador::limpiaInformes,
                        ) {
                            empieza()
                            pantalla = Pantalla.ANALISIS
                        }
                        Pantalla.ANALISIS -> Analisis(e, analizador::terminaRed) { pantalla = Pantalla.INFORME }
                        Pantalla.INFORME -> PantallaInforme(caso!!, analizador.marcadas, alEliminar = { apps, rutas ->
                            aBorrar = apps
                            ficheros = rutas
                            pantalla = Pantalla.ANTES_DE_ELIMINAR
                        }) { pantalla = Pantalla.INICIO }
                        Pantalla.ANTES_DE_ELIMINAR -> AntesDeEliminar(
                            aBorrar.size + ficheros.size,
                            alContinuar = { pantalla = Pantalla.ELIMINACION },
                            alAutomatica = {
                                automatica.prepara(aBorrar, ficheros)
                                pantalla = Pantalla.AUTOMATICA
                            },
                        ) {
                            pantalla = Pantalla.INFORME
                        }
                        Pantalla.AUTOMATICA -> PantallaAutomatica(automatica, ficheros, alGuiada = { pantalla = Pantalla.ELIMINACION }) {
                            aBorrar = emptyList()
                            ficheros = emptyList()
                            empieza()
                            pantalla = Pantalla.ANALISIS
                        }
                        Pantalla.ELIMINACION -> Eliminacion(aBorrar, ficheros, alAutomatica = {
                            automatica.prepara(aBorrar, ficheros)
                            pantalla = Pantalla.AUTOMATICA
                        }) {
                            aBorrar = emptyList()
                            ficheros = emptyList()
                            empieza()
                            pantalla = Pantalla.ANALISIS
                        }
                    }
                }
            }
        }
    }
}
