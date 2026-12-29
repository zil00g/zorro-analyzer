/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer

import android.content.Context
import com.zorroanalyzer.motor.Echap
import com.zorroanalyzer.motor.Familia
import com.zorroanalyzer.motor.Firmas
import com.zorroanalyzer.motor.Tipo
import com.zorroanalyzer.motor.Trails
import com.zorroanalyzer.motor.Zorro
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL

// Trae las reglas YARA y los IOCs directamente de las fuentes oficiales en GitHub, sin cuentas ni
// claves: el repositorio de AssoEchap y, para los programas espía de control remoto, el de Maltrail
// Trails. Lo nuevo solo se usa si se convierte bien, no viene recortado y las reglas compilan. Si
// algo falla se quedan las de antes: la app nunca se queda sin analizar.
// Todo se guarda en módulos .zorro, los que trae la app y los que se bajan, como hacen los antivirus.
class Actualizador(
    private val ctx: Context,
    private val crudo: String = CRUDO,
    private val api: String = API,
    private val crudoTrails: String = CRUDO_TRAILS,
    private val apiTrails: String = API_TRAILS,
) {
    private val abiertos = HashMap<String, Zorro.Modulo>()

    // Las versiones de antes guardaban lo bajado en claro en estas carpetas
    init {
        listOf(ECHAP, TRAILS).forEach { File(ctx.filesDir, it).deleteRecursively() }
    }

    enum class Resultado { ACTUALIZADA, AL_DIA, SIN_CONEXION, RECHAZADA }

    // Un módulo: el bajado si lo hay y está entero, si no el que trae la app. Si el bajado está
    // dañado se borra y en la próxima comprobación se vuelve a bajar.
    @Synchronized
    private fun modulo(nombre: String): Zorro.Modulo = abiertos.getOrPut(nombre) {
        val bajado = File(ctx.filesDir, nombre + Zorro.EXTENSION)
        if (bajado.isFile) {
            runCatching { Zorro.lee(bajado.readBytes()) }.onSuccess { return@getOrPut it }
            bajado.delete()
        }
        Zorro.lee(ctx.assets.open(nombre + Zorro.EXTENSION).use { it.readBytes() })
    }

    // Un fichero de Echap
    fun texto(nombre: String): String = modulo(ECHAP).texto(nombre)

    // Un fichero de Trails
    fun textoTrails(nombre: String): String = modulo(TRAILS).texto(nombre)

    // Las de Echap y, detrás, las de Trails y la lista propia de control parental. Van detrás para
    // que las muestras de Echap sigan apuntando a sus familias. La lista propia va con la app y no
    // se baja de ningún sitio.
    fun firmas(): Firmas {
        val echap = Echap.firmas(
            Echap.Fuentes(texto("ioc.yaml"), texto("watchware.yaml"), texto("samples.csv"), commit().substringAfter(' ')),
        )
        val rats = Trails.familias(Trails.FICHEROS.keys.associateWith(::textoTrails))
        val propias = Echap.familias(modulo(PROPIAS).texto("control-parental.yaml"), Tipo.VIGILANCIA)
        return Firmas(echap.formato, echap.fecha, echap.origen, echap.familias + rats + propias, echap.muestras)
    }

    // "sha fecha" del commit de Echap del que salen las firmas en uso
    fun commit(): String = texto("commit.txt").trim()

    // Lo mismo para Trails
    fun commitTrails(): String = textoTrails("commit.txt").trim()

    // Se comprueba al abrir la app y al empezar cada análisis: si coinciden, el segundo espera
    // al primero y no se pisan los ficheros
    @Synchronized
    fun comprueba(): Resultado {
        val echap = compruebaEchap()
        val trails = compruebaTrails()
        // Lo bajado en claro no se queda en la caché, haya salido bien o no
        listOf("echap-nuevo", "trails-nuevo").forEach { File(ctx.cacheDir, it).deleteRecursively() }
        // Lo que más importa decir es lo peor de las dos
        return listOf(Resultado.RECHAZADA, Resultado.SIN_CONEXION, Resultado.ACTUALIZADA)
            .firstOrNull { it == echap || it == trails } ?: Resultado.AL_DIA
    }

    private fun compruebaEchap(): Resultado {
        // El último commit de la rama principal: si es el que hay, no hace falta bajar nada
        val ultimo = ultimoCommit(api, FEED) ?: return Resultado.SIN_CONEXION
        if (ultimo.substringBefore(' ') == commit().substringBefore(' ')) return Resultado.AL_DIA

        // Los ficheros de ese commit en concreto y no de la rama, que puede moverse mientras tanto
        val base = crudo.format(ultimo.substringBefore(' '))
        val nuevo = File(ctx.cacheDir, "echap-nuevo").apply { deleteRecursively(); mkdirs() }
        for (nombre in FICHEROS) {
            val datos = baja(base + nombre, MAX_FICHERO) ?: return Resultado.SIN_CONEXION
            File(nuevo, nombre).writeBytes(datos)
        }
        File(nuevo, "commit.txt").writeText(ultimo)
        if (!sirve(nuevo)) return Resultado.RECHAZADA
        return cambia(nuevo, ECHAP)
    }

    // Trails: los siete ficheros de los programas espía y su licencia, del mismo commit
    private fun compruebaTrails(): Resultado {
        val ultimo = ultimoCommit(apiTrails, FEED_TRAILS) ?: return Resultado.SIN_CONEXION
        if (ultimo.substringBefore(' ') == commitTrails().substringBefore(' ')) return Resultado.AL_DIA

        val base = crudoTrails.format(ultimo.substringBefore(' '))
        val nuevo = File(ctx.cacheDir, "trails-nuevo").apply { deleteRecursively(); mkdirs() }
        for (nombre in Trails.FICHEROS.keys) {
            val datos = baja(base + "malware/" + nombre, MAX_FICHERO) ?: return Resultado.SIN_CONEXION
            File(nuevo, nombre).writeBytes(datos)
        }
        val licencia = baja(base + "LICENSE.md", MAX_FICHERO) ?: return Resultado.SIN_CONEXION
        File(nuevo, "LICENSE.md").writeBytes(licencia)
        File(nuevo, "commit.txt").writeText(ultimo)
        if (!sirveTrails(nuevo)) return Resultado.RECHAZADA
        return cambia(nuevo, TRAILS)
    }

    // Lo bajado se guarda como módulo y el cambio se hace de una vez: o queda el nuevo o el de
    // antes, nunca a medias. En claro solo ha estado en la caché mientras se comprobaba.
    private fun cambia(nuevo: File, nombre: String): Resultado {
        val bytes = runCatching { Zorro.escribe(Zorro.desdeCarpeta(nombre, nuevo)) }.getOrNull()
        nuevo.deleteRecursively()
        bytes ?: return Resultado.RECHAZADA
        val destino = File(ctx.filesDir, nombre + Zorro.EXTENSION)
        val tmp = File(ctx.filesDir, nombre + Zorro.EXTENSION + ".nuevo")
        tmp.writeBytes(bytes)
        if (!tmp.renameTo(destino)) {
            tmp.delete()
            return Resultado.RECHAZADA
        }
        synchronized(this) { abiertos.remove(nombre) }
        return Resultado.ACTUALIZADA
    }

    // "sha fecha" del último commit. La API de GitHub deja 60 consultas por hora y por IP, y en
    // una wifi compartida se acaban pronto; entonces se lee el feed de commits, que no tiene ese límite.
    private fun ultimoCommit(api: String, feed: String): String? {
        baja(api, 256 * 1024)?.let { d ->
            runCatching {
                val j = JSONObject(String(d))
                // El sha va dentro de la dirección de descarga: solo vale si es un sha de verdad
                val sha = j.getString("sha").takeIf { SHA.matches(it) } ?: return null
                return sha + " " + j.getJSONObject("commit").getJSONObject("committer").getString("date").take(10)
            }
        }
        val atom = baja(feed, 1024 * 1024)?.let { String(it) } ?: return null
        val m = Regex("Commit/([0-9a-f]{40})</id>[\\s\\S]*?<updated>(\\d{4}-\\d{2}-\\d{2})").find(atom)
            ?: return null
        return m.groupValues[1] + " " + m.groupValues[2]
    }

    // Que se convierta, que no venga recortado respecto a lo que ya hay y que YARA compile
    private fun sirve(d: File): Boolean = runCatching {
        fun lee(n: String) = File(d, n).readText()
        val nuevas = Echap.firmas(Echap.Fuentes(lee("ioc.yaml"), lee("watchware.yaml"), lee("samples.csv"), ""))
        val ahora = firmas()
        val familias = { f: Firmas -> f.familias.count { it.tipo == Tipo.STALKERWARE } }
        check(familias(nuevas) * 10 >= familias(ahora) * 8) { "faltan familias" }
        check(nuevas.muestras.size * 10 >= ahora.muestras.size * 8) { "faltan muestras" }
        Reglas(lee("rules.yar"), ctx.cacheDir).close()
    }.isSuccess

    // Que las siete familias se lean, que no vengan recortadas y que siga la misma licencia: si
    // cambiara, el permiso que tenemos podría no valer para la nueva y no se usa sin revisarla
    private fun sirveTrails(d: File): Boolean = runCatching {
        val nuevas = Trails.familias(Trails.FICHEROS.keys.associateWith { File(d, it).readText() })
        val ahora = Trails.familias(Trails.FICHEROS.keys.associateWith(::textoTrails))
        val dominios = { f: List<Familia> -> f.sumOf { it.c2.dominios.size } }
        check(dominios(nuevas) * 10 >= dominios(ahora) * 8) { "faltan dominios" }
        check(nuevas.all { it.c2.dominios.isNotEmpty() }) { "una familia viene vacía" }
        check(File(d, "LICENSE.md").readText().startsWith(LICENCIA_TRAILS)) { "otra licencia" }
    }.isSuccess

    private fun baja(url: String, maximo: Int): ByteArray? = runCatching {
        val c = URL(url).openConnection() as HttpURLConnection
        c.connectTimeout = 10_000
        c.readTimeout = 20_000
        c.setRequestProperty("User-Agent", "ZorroAnalyzer")
        c.setRequestProperty("Accept", "application/vnd.github+json")
        try {
            if (c.responseCode != 200) throw IOException("HTTP ${c.responseCode}")
            c.inputStream.use { entra ->
                val salida = ByteArrayOutputStream()
                val buf = ByteArray(16 * 1024)
                while (true) {
                    val n = entra.read(buf)
                    if (n < 0) break
                    salida.write(buf, 0, n)
                    if (salida.size() > maximo) throw IOException("demasiado grande")
                }
                salida.toByteArray()
            }
        } finally {
            c.disconnect()
        }
    }.getOrNull()

    companion object {
        private const val REPO = "AssoEchap/stalkerware-indicators"
        const val CRUDO = "https://raw.githubusercontent.com/$REPO/%s/"
        const val API = "https://api.github.com/repos/$REPO/commits/master"
        private const val FEED = "https://github.com/$REPO/commits/master.atom"
        private val FICHEROS = listOf("ioc.yaml", "watchware.yaml", "samples.csv", "rules.yar")

        private const val ECHAP = "echap"
        private const val TRAILS = "trails"
        private const val PROPIAS = "propias"
        private val SHA = Regex("[0-9a-f]{40}")

        private const val REPO_TRAILS = "stamparm/trails"
        const val CRUDO_TRAILS = "https://raw.githubusercontent.com/$REPO_TRAILS/%s/"
        const val API_TRAILS = "https://api.github.com/repos/$REPO_TRAILS/commits/main"
        private const val FEED_TRAILS = "https://github.com/$REPO_TRAILS/commits/main.atom"
        private const val LICENCIA_TRAILS = "# Maltrail Trails Community Data License 1.0"
        private const val MAX_FICHERO = 16 * 1024 * 1024
    }
}
