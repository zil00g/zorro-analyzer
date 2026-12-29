/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer

import android.app.Application
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.SystemClock
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.viewModelScope
import com.zorroanalyzer.motor.Evaluacion
import com.zorroanalyzer.motor.Ficha
import com.zorroanalyzer.motor.Firmas
import com.zorroanalyzer.motor.Indice
import com.zorroanalyzer.motor.Informe
import com.zorroanalyzer.motor.Instalador
import com.zorroanalyzer.motor.Carpeta
import com.zorroanalyzer.motor.Contacto
import com.zorroanalyzer.motor.Tipo
import com.zorroanalyzer.red.Captura
import com.zorroanalyzer.red.Registro
import kotlinx.coroutines.delay
import androidx.compose.runtime.mutableStateMapOf
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.text.DateFormat
import java.text.NumberFormat
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

// Las fases en el orden en que se hacen. Cada una dice de verdad lo que se está haciendo.
enum class Fase(val texto: Int) {
    BASE(R.string.fase_base),
    APLICACIONES(R.string.fase_aplicaciones),
    FIRMAS(R.string.fase_firmas),
    PERMISOS(R.string.fase_permisos),
    YARA(R.string.fase_yara),
    ESPACIOS(R.string.fase_espacios),
    DIRECTORIOS(R.string.fase_directorios),
    RED(R.string.fase_red),
    COTEJO(R.string.fase_cotejo),
}

sealed class Paso {
    data object Pendiente : Paso()
    data class EnCurso(val hechas: Int = 0, val total: Int = 0, val nota: String = "") : Paso()
    data class Hecha(val detalle: String = "") : Paso()
    data class Omitida(val motivo: Int) : Paso()
}

// Un análisis completo: lo que se ve en el informe y lo que se guarda
class Caso(
    val id: String,
    val inicio: Long,
    val fin: Long,
    val dispositivo: String,
    val android: String,
    val firmas: String,
    val apps: Int,
    val informe: Informe,
    val avisos: List<Hallado>,
    val enOtroEspacio: List<Ficha>,
    // Cómo quedó cada fase y de qué commit de Echap salen las firmas: van al informe firmado
    val pasos: Map<Fase, Paso>,
    val commit: String,
    // El de Maltrail Trails, de donde salen los programas espía de control remoto
    val commitTrails: String = "",
    // Sin acceso de uso no se sabe qué apps trabajan solas ni cuánto envían
    val sinAccesoDeUso: Boolean = false,
    // Segundos que duró de verdad la captura de red y los que se querían. null si no hubo.
    val redCapturada: Int? = null,
    val redPrevista: Int = 0,
)

data class Estado(
    val pasos: Map<Fase, Paso> = Fase.entries.associateWith { Paso.Pendiente },
    val caso: Caso? = null,
    val corriendo: Boolean = false,
)

class Analizador(app: Application, private val guardado: SavedStateHandle) : AndroidViewModel(app) {
    companion object {
        const val MINUTOS_RED = 10
        private const val ABIERTO = "abierto"
    }

    private val ctx get() = getApplication<Application>()
    private val _estado = MutableStateFlow(Estado())
    val estado: StateFlow<Estado> = _estado

    // Lo que la persona tiene marcado para borrar en el informe actual. Vive aquí y no en la
    // pantalla para que no se pierda al ir y volver de Ajustes.
    val marcadas = mutableStateMapOf<String, Boolean>()

    // Los informes guardados, del más nuevo al más viejo, para la pantalla de inicio
    private val _informes = MutableStateFlow(Informes.lista(ctx))
    val informes: StateFlow<List<Informes.Resumen>> = _informes

    // Si Android cierra la app mientras la persona está en Ajustes, al volver se abre el mismo
    // informe desde la carpeta privada en vez de dejarla en la pantalla de inicio
    init {
        guardado.get<String>(ABIERTO)?.let(::abre)
    }

    fun abre(id: String): Boolean {
        val caso = Informes.abre(ctx, id) ?: return false
        marca(caso)
        guardado[ABIERTO] = id
        _estado.value = Estado(pasos = caso.pasos, caso = caso)
        return true
    }

    // Se borran de la vista de la app. Los PDF que se guardaron fuera siguen donde estén.
    fun limpiaInformes() {
        Informes.limpia(ctx)
        _informes.value = emptyList()
    }

    // Lo marcado por defecto: lo confirmado por firma sí, la conducta y las carpetas no
    private fun marca(caso: Caso) {
        marcadas.clear()
        caso.informe.hallazgos.forEach { marcadas[it.ficha.paquete] = it.bloque.tildada }
        // Los ficheros llevan delante "f:" para no confundirlos con un paquete
        caso.informe.instaladores.forEach { marcadas["f:" + it.instalador.ruta] = true }
        caso.informe.carpetas.forEach { marcadas["f:" + it.ruta] = false }
    }

    // De dónde salen las firmas y las reglas: las últimas bajadas de Echap o las que trae la app
    private var origen = Actualizador(ctx)

    // Las firmas en uso. Se leen aparte al abrir la app, porque son unos cientos de milisegundos que
    // dejarían la pantalla parada, y se vuelven a leer si una actualización trae otras.
    private var primeras = viewModelScope.async(Dispatchers.Default) { origen.firmas() }
    @Volatile private var actuales: Firmas? = null

    private suspend fun firmas(): Firmas = actuales ?: primeras.await()

    // Lo que dice la pantalla de inicio de la base de datos. Null mientras se lee.
    private val _resumen = MutableStateFlow<String?>(null)
    val resumen: StateFlow<String?> = _resumen

    init {
        viewModelScope.launch(Dispatchers.Default) { _resumen.value = resumenDe(firmas()) }
    }

    // Lo último que se sabe de la actualización, para la pantalla de inicio
    private val _base = MutableStateFlow<Actualizador.Resultado?>(null)
    val base: StateFlow<Actualizador.Resultado?> = _base

    // Para pruebas: un servidor que hace de GitHub, con los ficheros y un commit.json
    fun origenDePruebas(url: String) {
        origen = Actualizador(ctx, url, url + "commit.json")
        primeras = viewModelScope.async(Dispatchers.Default) { origen.firmas() }
        actuales = null
        viewModelScope.launch(Dispatchers.Default) { _resumen.value = resumenDe(firmas()) }
    }

    // Al abrir la app se mira si hay YARA e IOCs nuevos, sin esperar a nadie
    fun actualiza() {
        viewModelScope.launch(Dispatchers.IO) { compruebaBase() }
    }

    // Desde el botón de actualizar fuentes. Si ya se está comprobando no se lanza otra.
    fun actualizaFuentes() {
        if (_base.value == null) return
        _base.value = null
        actualiza()
    }

    // Si hay una versión nueva de la app en GitHub. Null mientras se mira o si no se ha mirado.
    private val _app = MutableStateFlow<NuevaVersion.Resultado?>(null)
    val app: StateFlow<NuevaVersion.Resultado?> = _app
    private val _buscandoApp = MutableStateFlow(false)
    val buscandoApp: StateFlow<Boolean> = _buscandoApp

    fun buscaVersion(instalada: String) {
        if (!BuildConfig.BUSCA_VERSION_NUEVA || _buscandoApp.value) return
        _buscandoApp.value = true
        viewModelScope.launch(Dispatchers.IO) {
            _app.value = NuevaVersion.busca(instalada)
            _buscandoApp.value = false
        }
    }

    private fun compruebaBase(): Actualizador.Resultado {
        val r = origen.comprueba()
        if (r == Actualizador.Resultado.ACTUALIZADA) origen.firmas().let {
            actuales = it
            _resumen.value = resumenDe(it)
        }
        _base.value = r
        return r
    }

    // Para cortar la captura de red antes de tiempo desde la pantalla
    @Volatile private var cortaRed = false

    // Lo que duró de verdad la última captura, en segundos
    private var segundosDeRed: Int? = null

    fun terminaRed() {
        cortaRed = true
    }

    // [red] es false si la persona no dio permiso para la VPN: esa fase se omite y se dice
    // [sinRed] es el motivo que se da si no hay captura de red
    fun empieza(red: Boolean, minutos: Int = MINUTOS_RED, sinRed: Int = R.string.omitida_sin_vpn) {
        if (_estado.value.corriendo) return
        _estado.value = Estado(corriendo = true)
        guardado.remove<String>(ABIERTO)
        cortaRed = false
        viewModelScope.launch {
            val caso = withContext(Dispatchers.Default) { analiza(red, minutos, sinRed) }
            marca(caso)
            withContext(Dispatchers.IO) {
                Informes.guarda(ctx, caso)
                _informes.value = Informes.lista(ctx)
            }
            guardado[ABIERTO] = caso.id
            _estado.update { it.copy(caso = caso, corriendo = false) }
        }
    }

    private fun paso(f: Fase, p: Paso) {
        // Solo en las compilaciones de prueba: cuándo empieza y acaba cada fase, para medir
        if (BuildConfig.DEBUG && (p !is Paso.EnCurso || _estado.value.pasos[f] !is Paso.EnCurso)) {
            android.util.Log.i("ZorroFase", "$f ${p.javaClass.simpleName}")
        }
        _estado.update { it.copy(pasos = it.pasos + (f to p)) }
    }

    private suspend fun analiza(conRed: Boolean, minutos: Int, sinRed: Int): Caso {
        val inicio = System.currentTimeMillis()
        val lector = Lector(ctx)

        paso(Fase.BASE, Paso.EnCurso())
        when (compruebaBase()) {
            Actualizador.Resultado.ACTUALIZADA -> paso(Fase.BASE, Paso.Hecha(ctx.getString(R.string.base_actualizada)))
            Actualizador.Resultado.AL_DIA -> paso(Fase.BASE, Paso.Hecha(ctx.getString(R.string.base_al_dia)))
            Actualizador.Resultado.SIN_CONEXION -> paso(Fase.BASE, Paso.Omitida(R.string.omitida_sin_conexion))
            Actualizador.Resultado.RECHAZADA -> paso(Fase.BASE, Paso.Omitida(R.string.omitida_rechazada))
        }

        val firmas = firmas()
        val indice = Indice(firmas)
        Almacen.cargaHashes(ctx)

        paso(Fase.APLICACIONES, Paso.EnCurso())
        val paquetes = lector.paquetes()
        paso(Fase.APLICACIONES, Paso.Hecha(paquetes.size.toString()))

        val firmasDe = paquetes.mapIndexed { i, p ->
            paso(Fase.FIRMAS, Paso.EnCurso(i, paquetes.size))
            lector.firmas(p)
        }
        paso(Fase.FIRMAS, Paso.Hecha(paquetes.size.toString()))

        paso(Fase.PERMISOS, Paso.EnCurso())
        val contexto = lector.contexto()
        var fichas = paquetes.indices.map { lector.ficha(paquetes[it], firmasDe[it], contexto) }
        paso(Fase.PERMISOS, Paso.Hecha())

        // Las reglas se compilan una vez, para las apps y para los instaladores sueltos. Si una fase
        // falla por algo del teléfono, se dice en el informe y el análisis sigue.
        val reglas = runCatching { Reglas(origen.texto("rules.yar"), ctx.cacheDir) }.getOrNull()
        val avisos: List<Hallado>
        val fuera: List<Ficha>
        var instaladores: List<Instalador> = emptyList()
        val carpetas: List<Carpeta>
        try {
            fichas = runCatching { yara(reglas!!, fichas, paquetes.associate { it.packageName to it.applicationInfo?.sourceDir }) }
                .getOrElse { paso(Fase.YARA, Paso.Omitida(R.string.omitida_error)); fichas }

            paso(Fase.ESPACIOS, Paso.EnCurso())
            avisos = runCatching { Telefono(ctx).avisos() }.getOrDefault(emptyList())
            fuera = fichas.filter { it.enOtroEspacio }
            paso(Fase.ESPACIOS, Paso.Hecha(fuera.size.toString()))

            val almacen = Almacen(ctx)
            carpetas = if (almacen.accesible()) {
                paso(Fase.DIRECTORIOS, Paso.EnCurso())
                runCatching {
                    val r = almacen.recorre { paso(Fase.DIRECTORIOS, Paso.EnCurso(nota = it.toString())) }
                    instaladores = instaladores(reglas, r.apks)
                    paso(Fase.DIRECTORIOS, Paso.Hecha(r.vistos.toString()))
                    r.carpetas
                }.getOrElse {
                    paso(Fase.DIRECTORIOS, Paso.Omitida(R.string.omitida_error))
                    emptyList()
                }
            } else {
                paso(Fase.DIRECTORIOS, Paso.Omitida(R.string.omitida_sin_archivos))
                emptyList()
            }
        } finally {
            reglas?.close()
        }

        segundosDeRed = null
        val red = if (conRed) captura(minutos, indice) else {
            paso(Fase.RED, Paso.Omitida(sinRed))
            emptyList()
        }

        paso(Fase.COTEJO, Paso.EnCurso())
        val informe = Evaluacion(indice).analiza(fichas, red, carpetas, instaladores)
        val total = informe.hallazgos.size + informe.instaladores.size + informe.carpetas.size + informe.redSinDueno.size
        paso(Fase.COTEJO, Paso.Hecha(total.toString()))

        Almacen.guardaHashes(ctx)
        val fin = System.currentTimeMillis()
        return Caso(
            id = "ZA-" + SimpleDateFormat("yyyyMMdd-HHmmss", Locale.ROOT).format(Date(inicio)),
            inicio = inicio,
            fin = fin,
            dispositivo = "${Build.MANUFACTURER} ${Build.MODEL}",
            android = "${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})",
            firmas = resumenDe(firmas),
            apps = fichas.size,
            informe = informe,
            avisos = avisos,
            enOtroEspacio = fuera,
            pasos = _estado.value.pasos,
            commit = origen.commit(),
            commitTrails = origen.commitTrails(),
            sinAccesoDeUso = !Lector.accesoDeUso(ctx),
            redCapturada = segundosDeRed,
            redPrevista = minutos * 60,
        )
    }

    // YARA sobre el código de lo que no viene de una tienda: es por donde entra el stalkerware.
    // Lo de Google Play y las tiendas de los fabricantes ya se coteja por paquete, certificado y hash.
    private fun yara(reglas: Reglas, fichas: List<Ficha>, rutas: Map<String, String?>): List<Ficha> {
        val dudosas = fichas.filter { !it.sistema && (it.deTienda != true || it.enOtroEspacio) }
        val vistas = HashMap<String, List<String>>()
        dudosas.forEachIndexed { i, f ->
            paso(Fase.YARA, Paso.EnCurso(i, dudosas.size))
            val ruta = rutas[f.paquete] ?: return@forEachIndexed
            reglas.apk(ruta).takeIf { it.isNotEmpty() }?.let { vistas[f.paquete] = it }
        }
        paso(Fase.YARA, Paso.Hecha(dudosas.size.toString()))
        return fichas.map { f -> vistas[f.paquete]?.let { f.copy(reglasYara = it) } ?: f }
    }

    // Cada APK suelto se coteja por su hash y, si las reglas compilaron, se le pasa YARA
    private fun instaladores(reglas: Reglas?, apks: List<File>): List<Instalador> =
        apks.map { Instalador(it.path, Almacen.sha256(it), reglas?.apk(it.path).orEmpty(), it.length(), it.lastModified()) }

    // La VPN se enciende solo durante la captura y se apaga al acabar, pase lo que pase
    private suspend fun captura(minutos: Int, indice: Indice): List<Contacto> {
        // Sin conexión Android no deja a las apps ni preguntar por un dominio: no habría nada que ver
        if (!conConexion()) {
            paso(Fase.RED, Paso.Omitida(R.string.omitida_red_sin_conexion))
            return emptyList()
        }
        val ips = indice.ipsDeC2().toTypedArray()
        Registro.prepara()
        val arrancada = runCatching {
            ctx.startService(Intent(ctx, Captura::class.java).putExtra(Captura.IPS_C2, ips))
        }.isSuccess
        val limite = SystemClock.elapsedRealtime() + 5000
        while (arrancada && Registro.estado.get() == Registro.ESPERANDO && SystemClock.elapsedRealtime() < limite) delay(100)
        if (Registro.estado.get() != Registro.ACTIVA) {
            Captura.activa?.para()
            paso(Fase.RED, Paso.Omitida(R.string.omitida_sin_tunel))
            return emptyList()
        }
        val total = minutos * 60
        val inicio = SystemClock.elapsedRealtime()
        var sinConexion = 0
        var vueltas = 0
        try {
            while (!cortaRed) {
                val pasados = ((SystemClock.elapsedRealtime() - inicio) / 1000).toInt()
                if (pasados >= total) break
                paso(Fase.RED, Paso.EnCurso(pasados, total, Registro.consultas.get().toString()))
                vueltas++
                if (!conConexion()) sinConexion++
                delay(1000)
            }
        } finally {
            Captura.activa?.para()
            segundosDeRed = ((SystemClock.elapsedRealtime() - inicio) / 1000).toInt().coerceAtMost(total)
        }
        // Las últimas consultas que estaban en el aire
        delay(800)
        val vistos = Registro.contactos()
        // Lo que se vio vale, pero si faltó la conexión más de la mitad del tiempo la red no se
        // da por revisada
        when {
            sinConexion * 2 > vueltas -> paso(Fase.RED, Paso.Omitida(R.string.omitida_red_cortada))
            // En un teléfono de verdad siempre hay alguna consulta en un minuto. Si no se vio ninguna,
            // algo impidió ver la red y no se da por revisada.
            Registro.consultas.get() == 0 && (segundosDeRed ?: 0) >= 60 -> paso(Fase.RED, Paso.Omitida(R.string.omitida_red_vacia))
            else -> paso(Fase.RED, Paso.Hecha(Registro.consultas.get().toString()))
        }
        return vistos
    }

    // Si hay alguna red de verdad, wifi o datos, por debajo de la VPN de la captura
    private fun conConexion(): Boolean {
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        @Suppress("DEPRECATION")
        return cm.allNetworks.any { red ->
            val cap = cm.getNetworkCapabilities(red) ?: return@any false
            !cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN) && cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        }
    }

    private fun resumenDe(firmas: Firmas): String {
        val s = firmas.familias.count { it.tipo == Tipo.STALKERWARE }
        val v = firmas.familias.count { it.tipo == Tipo.VIGILANCIA }
        val r = firmas.familias.count { it.tipo == Tipo.RAT }
        val dia = runCatching {
            DateFormat.getDateInstance(DateFormat.LONG).format(SimpleDateFormat("yyyy-MM-dd", Locale.ROOT).parse(firmas.fecha)!!)
        }.getOrDefault(firmas.fecha)
        val n = NumberFormat.getIntegerInstance()
        return ctx.getString(R.string.base_resumen, s, v, r, n.format(firmas.muestras.size), dia)
    }
}
