/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer

import java.io.File
import java.util.zip.ZipFile

// libyara, compilada con la app (src/main/cpp). Aquí solo está la puerta de entrada.
object Nativo {
    init {
        System.loadLibrary("zorronativo")
        check(inicia() == 0) { "no se pudo iniciar YARA" }
    }

    private external fun inicia(): Int
    external fun compila(texto: String): Long
    external fun ultimoError(): String
    external fun analiza(reglas: Long, ruta: String, segundos: Int): Array<String>?
    external fun analizaBytes(reglas: Long, datos: ByteArray, largo: Int, segundos: Int): Array<String>?
    external fun libera(reglas: Long)
}

// Unas reglas ya compiladas. Se cierran al acabar el análisis para soltar la memoria nativa.
class Reglas(texto: String, private val temporal: File) : AutoCloseable {
    // El error de compilación lo guarda libyara en un solo sitio: se compila de uno en uno
    private val puntero = synchronized(Nativo) {
        Nativo.compila(texto).also { require(it != 0L) { "las reglas YARA no compilan: ${Nativo.ultimoError()}" } }
    }

    // Las reglas de stalkerware miran el código dex. Un dex pequeño se pasa desde memoria; uno grande
    // se saca a un fichero temporal, se pasa y se borra, para no cargar en memoria un APK enorme.
    fun apk(ruta: String): List<String> {
        val vistas = LinkedHashSet<String>()
        runCatching {
            ZipFile(ruta).use { zip ->
                for (e in zip.entries()) {
                    if (!DEX.containsMatchIn(e.name) || e.size > MAX_DEX) continue
                    val enMemoria = if (e.size in 0..EN_MEMORIA) zip.getInputStream(e).use { justo(it, e.size.toInt()) } else null
                    if (enMemoria != null) {
                        Nativo.analizaBytes(puntero, enMemoria, enMemoria.size, SEGUNDOS)?.let { vistas += it }
                        continue
                    }
                    val f = File.createTempFile("dex", null, temporal)
                    try {
                        // El tamaño que dice el zip lo pone quien lo hizo y puede mentir: la copia
                        // se corta de verdad al llegar al límite, para que un zip trucado no llene
                        // el teléfono
                        val copiado = zip.getInputStream(e).use { entra -> f.outputStream().use { copiaHasta(entra, it, MAX_DEX) } }
                        if (copiado) Nativo.analiza(puntero, f.path, SEGUNDOS)?.let { vistas += it }
                    } finally {
                        f.delete()
                    }
                }
            }
        }
        return vistas.toList()
    }

    override fun close() = Nativo.libera(puntero)

    // Lee exactamente [tam] bytes. null si el zip mentía y había más o menos: entonces va por fichero.
    private fun justo(entra: java.io.InputStream, tam: Int): ByteArray? {
        val b = ByteArray(tam)
        var leidos = 0
        while (leidos < tam) {
            val n = entra.read(b, leidos, tam - leidos)
            if (n < 0) return null
            leidos += n
        }
        return if (entra.read() < 0) b else null
    }

    // Copia como mucho [maximo] bytes. false si había más: entonces no se analiza.
    private fun copiaHasta(entra: java.io.InputStream, sale: java.io.OutputStream, maximo: Long): Boolean {
        val buf = ByteArray(64 * 1024)
        var total = 0L
        while (true) {
            val n = entra.read(buf)
            if (n < 0) return true
            total += n
            if (total > maximo) return false
            sale.write(buf, 0, n)
        }
    }

    companion object {
        // Los classes*.dex y también los que van escondidos en assets para cargarse después
        private val DEX = Regex("\\.dex$", RegexOption.IGNORE_CASE)
        // Un dex de más de 128 MB no es de un stalkerware; se salta para no llenar el disco
        private const val MAX_DEX = 128L * 1024 * 1024
        private const val EN_MEMORIA = 16L * 1024 * 1024
        private const val SEGUNDOS = 30
    }
}
