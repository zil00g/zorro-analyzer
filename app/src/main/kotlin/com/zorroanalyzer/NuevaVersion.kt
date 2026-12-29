/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer

import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

// Mira en GitHub si hay una versión de Zorro más nueva que la instalada. No baja ni instala nada:
// si la hay, se abre su página para descargarla. Así la app no necesita el permiso de instalar
// aplicaciones, que es el que usan los programas que meten stalkerware, y Android comprueba al
// instalar que la nueva viene firmada con la misma clave.
object NuevaVersion {
    // Vacío hasta que el repositorio esté publicado. Luego, "usuario/repositorio".
    const val REPO = ""

    sealed interface Resultado {
        data object SinPublicar : Resultado
        data object AlDia : Resultado
        data object SinConexion : Resultado
        data class Nueva(val version: String, val pagina: String) : Resultado
    }

    fun busca(instalada: String, repo: String = REPO): Resultado {
        if (repo.isEmpty()) return Resultado.SinPublicar
        val c = URL("https://api.github.com/repos/$repo/releases/latest").openConnection() as HttpURLConnection
        return try {
            c.connectTimeout = 10_000
            c.readTimeout = 20_000
            c.setRequestProperty("User-Agent", "ZorroAnalyzer")
            c.setRequestProperty("Accept", "application/vnd.github+json")
            when (c.responseCode) {
                200 -> {
                    val j = JSONObject(c.inputStream.use { String(it.readBytes(256 * 1024)) })
                    val version = j.getString("tag_name").removePrefix("v")
                    val pagina = j.getString("html_url")
                    // Solo se abre una página del propio repositorio
                    if (!pagina.startsWith("https://github.com/$repo/")) return Resultado.SinConexion
                    if (mayor(version, instalada)) Resultado.Nueva(version, pagina) else Resultado.AlDia
                }
                404 -> Resultado.SinPublicar
                else -> Resultado.SinConexion
            }
        } catch (e: Exception) {
            Resultado.SinConexion
        } finally {
            c.disconnect()
        }
    }

    // "7.10" es mayor que "7.9": se comparan los números uno a uno
    fun mayor(a: String, b: String): Boolean {
        val x = a.split('.').map { it.toIntOrNull() ?: 0 }
        val y = b.split('.').map { it.toIntOrNull() ?: 0 }
        for (i in 0 until maxOf(x.size, y.size)) {
            val d = x.getOrElse(i) { 0 } - y.getOrElse(i) { 0 }
            if (d != 0) return d > 0
        }
        return false
    }

    // readNBytes no está hasta Android 13
    private fun java.io.InputStream.readBytes(maximo: Int): ByteArray {
        val salida = java.io.ByteArrayOutputStream()
        val buf = ByteArray(16 * 1024)
        while (true) {
            val n = read(buf)
            if (n < 0) return salida.toByteArray()
            salida.write(buf, 0, n)
            if (salida.size() > maximo) throw java.io.IOException("demasiado grande")
        }
    }
}
