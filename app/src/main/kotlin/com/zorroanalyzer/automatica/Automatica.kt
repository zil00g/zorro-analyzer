/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.automatica

import android.app.Application
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.provider.Settings
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.zorroanalyzer.BuildConfig
import com.zorroanalyzer.R
import com.zorroanalyzer.motor.Ficha
import com.zorroanalyzer.ui.borra
import io.github.muntashirakon.adb.android.AdbMdns
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.net.InetAddress

// La eliminación automática. Zorro se conecta a la depuración inalámbrica del propio teléfono y con
// esos permisos para cada app marcada, espera a que Android le quite el administrador y la
// desinstala. Al acabar apaga la depuración inalámbrica y las Opciones de desarrollador.
// Es opcional: la de siempre es la guiada.
class Automatica(app: Application) : AndroidViewModel(app) {
    private val ctx get() = getApplication<Application>()

    sealed interface Etapa {
        // Qué va a hacer, qué necesita y lo que conlleva. Se sigue solo si la persona acepta.
        data object Explica : Etapa
        // Falta algo que Zorro no puede resolver: se ofrece la guiada
        data class Falta(val motivo: Int) : Etapa
        data object Desarrollo : Etapa
        data class Empareja(val nota: Int? = null) : Etapa
        // Emparejado: se sigue al volver a Zorro
        data object Emparejado : Etapa
        data object Trabajando : Etapa
        data class Hecho(val apagado: Boolean) : Etapa
        data class Fallo(val motivo: Int) : Etapa
    }

    enum class Estado { PENDIENTE, PARANDO, ESPERANDO, QUITANDO, QUITADA, DESACTIVADA, FALLO }

    class Linea(val ficha: Ficha, val estado: Estado = Estado.PENDIENTE)

    private val etapa0 = MutableStateFlow<Etapa>(Etapa.Explica)
    val etapa: StateFlow<Etapa> = etapa0
    private val lineas0 = MutableStateFlow<List<Linea>>(emptyList())
    val lineas: StateFlow<List<Linea>> = lineas0
    private val borrados0 = MutableStateFlow<Map<String, Boolean>>(emptyMap())
    val borrados: StateFlow<Map<String, Boolean>> = borrados0

    private var ficheros: List<String> = emptyList()
    private var puerta: Puerta? = null
    private var busca: AdbMdns? = null
    private var trabajo: Job? = null

    fun prepara(apps: List<Ficha>, ficheros: List<String>) {
        if (trabajo?.isActive == true) return
        lineas0.value = apps.map { Linea(it) }
        borrados0.value = emptyMap()
        this.ficheros = ficheros
        etapa0.value = Etapa.Explica
    }

    // La persona ha aceptado: se mira qué falta y se sigue por donde toque
    fun acepta() {
        etapa0.value = when {
            Build.VERSION.SDK_INT < 30 -> Etapa.Falta(R.string.auto_falta_android)
            !conWifi() -> Etapa.Falta(R.string.auto_falta_wifi)
            !global(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED) -> Etapa.Desarrollo
            else -> Etapa.Empareja()
        }
        if (etapa0.value is Etapa.Empareja) empareja()
    }

    // Sin permiso para las notificaciones no hay dónde escribir el código
    fun sinAvisos() {
        etapa0.value = Etapa.Falta(R.string.auto_falta_avisos)
    }

    // Al volver de Ajustes: si ya están las Opciones de desarrollador, se pasa a emparejar
    fun revisa() {
        if (etapa0.value == Etapa.Desarrollo && global(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED)) {
            etapa0.value = Etapa.Empareja()
            empareja()
        }
    }

    // Se busca el puerto de emparejamiento del propio teléfono desde ya, con Zorro delante, y se
    // espera el código de la notificación. Mientras la persona está en Ajustes, Android congela a
    // Zorro: solo lo despierta un momento cuando llega el código, y en ese momento se empareja.
    private fun empareja() {
        if (trabajo?.isActive == true) return
        trabajo = viewModelScope.launch(Dispatchers.IO) {
            val p = Puerta().also { puerta = it }
            val par = MutableStateFlow<Pair<InetAddress, Int>?>(null)
            val buscaPar = AdbMdns(ctx, AdbMdns.SERVICE_TYPE_TLS_PAIRING) { host, puerto ->
                if (host != null && puerto > 0) par.value = host to puerto
            }.also { busca = it }
            buscaPar.start()
            Codigo.pide(ctx)
            try {
                while (true) {
                    val codigo = Codigo.recibido.filterNotNull().first()
                    val sitio = withTimeoutOrNull(8_000) { par.filterNotNull().first() }
                    val bien = sitio != null && runCatching { p.pair(sitio.first.hostAddress!!, sitio.second, codigo) }
                        .onFailure { depura("emparejar", it) }.getOrDefault(false)
                    Codigo.emparejado(bien)
                    if (bien) break
                    // Cada código vale una vez: si el emparejamiento se cerró, el puerto cambia
                    par.value = null
                    etapa0.value = Etapa.Empareja(if (sitio == null) R.string.auto_nota_sin_puerto else R.string.auto_nota_codigo)
                    Codigo.pide(ctx, R.string.auto_noti_otra_vez)
                }
            } finally {
                buscaPar.stop()
                busca = null
            }
            // Lo que queda se hace con Zorro delante: la notificación lleva de vuelta
            etapa0.value = Etapa.Emparejado
            Codigo.vuelve(ctx)
            val sitio = espera(AdbMdns.SERVICE_TYPE_TLS_CONNECT)
            val conectada = sitio != null && runCatching { p.connect(sitio.first.hostAddress!!, sitio.second) }
                .onFailure { depura("conectar", it) }.getOrDefault(false)
            if (!conectada) {
                Codigo.quita(ctx)
                etapa0.value = Etapa.Fallo(R.string.auto_fallo_conectar)
                apaga()
                return@launch
            }
            Codigo.avisa(ctx, R.string.auto_noti_trabajando)
            etapa0.value = Etapa.Trabajando
            trabaja(p)
            etapa0.value = Etapa.Hecho(apaga())
            Codigo.quita(ctx)
        }
    }

    // Dirección y puerto de un servicio de la depuración inalámbrica del propio teléfono, o null si
    // no aparece en un minuto
    private suspend fun espera(tipo: String): Pair<InetAddress, Int>? {
        val visto = MutableStateFlow<Pair<InetAddress, Int>?>(null)
        val m = AdbMdns(ctx, tipo) { host, puerto -> if (host != null && puerto > 0) visto.value = host to puerto }
        busca = m
        m.start()
        return try {
            withTimeoutOrNull(60_000) { visto.filterNotNull().first() }
        } finally {
            m.stop()
            busca = null
        }
    }

    private suspend fun trabaja(p: Puerta) {
        val usuarios = Regex("UserInfo\\{(\\d+):").findAll(runCatching { p.shell("pm list users") }.getOrDefault(""))
            .map { it.groupValues[1] }.toList().ifEmpty { listOf("0") }
        for (f in lineas0.value.map { it.ficha }) {
            // Un nombre de paquete de verdad no lleva nada que el shell pudiera tomar por una orden
            if (!PAQUETE.matches(f.paquete)) {
                marca(f, Estado.FALLO)
                continue
            }
            // Parada en todos los espacios: deja de poder tapar la pantalla o cancelar nada
            marca(f, Estado.PARANDO)
            usuarios.forEach { u -> runCatching { p.shell("pm disable-user --user $u ${f.paquete}") } }
            // Lo que viene con el sistema solo se desactiva, nunca se desinstala
            if (f.sistema) {
                marca(f, Estado.DESACTIVADA)
                continue
            }
            // Android le quita el administrador solo, unos segundos después de pararla
            marca(f, Estado.ESPERANDO)
            for (i in 0 until 30) {
                if (!esAdministrador(f.paquete)) break
                delay(1000)
            }
            marca(f, Estado.QUITANDO)
            runCatching { p.shell("pm uninstall ${f.paquete}", 60) }
            marca(f, if (sigue(f.paquete)) Estado.FALLO else Estado.QUITADA)
        }
        borrados0.value = ficheros.associateWith { borra(it) }
    }

    private fun marca(f: Ficha, e: Estado) = lineas0.update { l -> l.map { if (it.ficha.paquete == f.paquete) Linea(f, e) else it } }

    // Apaga la depuración inalámbrica y las Opciones de desarrollador y comprueba que lo están
    private suspend fun apaga(): Boolean {
        busca?.stop()
        puerta?.apaga()
        puerta = null
        for (i in 0 until 10) {
            delay(1000)
            if (!global(ADB_WIFI) && !global(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED)) return true
        }
        return false
    }

    private fun esAdministrador(paquete: String) = runCatching {
        ctx.getSystemService(DevicePolicyManager::class.java).activeAdmins.orEmpty().any { it.packageName == paquete }
    }.getOrDefault(false)

    // Si queda en algún espacio del teléfono
    private fun sigue(paquete: String) = runCatching {
        ctx.packageManager.getApplicationInfo(paquete, PackageManager.MATCH_UNINSTALLED_PACKAGES)
        true
    }.getOrDefault(false)

    // Basta con estar en una wifi, aunque no tenga internet: sin wifi Android no enciende la depuración inalámbrica
    private fun conWifi(): Boolean {
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        @Suppress("DEPRECATION")
        return cm.allNetworks.any { cm.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true }
    }

    private fun global(clave: String) = global(ctx, clave)

    // Solo en las compilaciones de prueba: por qué falló algo. En las normales no se escribe nada.
    private fun depura(que: String, e: Throwable) {
        if (BuildConfig.DEBUG) android.util.Log.w("ZorroAuto", que, e)
    }

    // Si se sale a mitad, nada se queda encendido
    override fun onCleared() {
        trabajo?.cancel()
        busca?.stop()
        // Apagar usa la red: fuera del hilo de la pantalla
        puerta?.let { p -> Thread { p.apaga() }.start() }
        Codigo.quita(ctx)
    }

    companion object {
        const val ADB_WIFI = "adb_wifi_enabled"
        private val PAQUETE = Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+")

        fun global(ctx: Context, clave: String) =
            runCatching { Settings.Global.getInt(ctx.contentResolver, clave, 0) == 1 }.getOrDefault(false)
    }
}
