/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import com.zorroanalyzer.motor.Carpeta
import java.io.File
import java.security.MessageDigest

// Recorre el almacenamiento compartido buscando dos cosas que el stalkerware deja atrás:
// carpetas ocultas con lo que va grabando y el APK con el que se instaló.
class Almacen(private val ctx: Context) {

    class Recorrido(val carpetas: List<Carpeta>, val apks: List<File>, val vistos: Int)

    fun accesible(): Boolean = if (Build.VERSION.SDK_INT >= 30) {
        Environment.isExternalStorageManager()
    } else {
        ctx.checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED
    }

    fun recorre(avance: (Int) -> Unit = {}): Recorrido {
        val raiz = Environment.getExternalStorageDirectory()
        val carpetas = mutableListOf<Carpeta>()
        val apks = mutableListOf<File>()
        var vistos = 0
        val pendientes = ArrayDeque<Pair<File, Int>>().apply { add(raiz to 0) }
        while (pendientes.isNotEmpty() && vistos < MAX_FICHEROS) {
            val (dir, nivel) = pendientes.removeFirst()
            val dentro = dir.listFiles() ?: continue
            for (f in dentro) {
                vistos++
                if (vistos % 500 == 0) avance(vistos)
                when {
                    f.isFile -> if (f.name.endsWith(".apk", ignoreCase = true)) apks += f
                    // Una carpeta oculta se resume entera de una vez; lo de dentro no se vuelve a mirar
                    f.name.startsWith(".") -> resume(f, apks).let { carpetas += it; vistos += it.ficheros }
                    nivel < MAX_NIVEL && !reservada(f, raiz) -> pendientes.add(f to nivel + 1)
                }
            }
        }
        avance(vistos)
        return Recorrido(carpetas, apks, vistos)
    }

    private fun resume(dir: File, apks: MutableList<File>): Carpeta {
        var ficheros = 0
        var grabaciones = 0
        var imagenes = 0
        var bases = 0
        var nomedia = false
        var ultimo = dir.lastModified()
        dir.walkTopDown().maxDepth(MAX_NIVEL).take(MAX_FICHEROS).filter { it.isFile }.forEach { f ->
            ficheros++
            ultimo = maxOf(ultimo, f.lastModified())
            when (f.extension.lowercase()) {
                in AUDIO -> grabaciones++
                in IMAGEN -> imagenes++
                in BASES -> bases++
                "apk" -> apks += f
            }
            if (f.name == ".nomedia") nomedia = true
        }
        return Carpeta(dir.path, ficheros, grabaciones, imagenes, bases, nomedia, System.currentTimeMillis() - ultimo)
    }

    // Android/data y Android/obb son de cada app y desde Android 11 no se pueden abrir
    private fun reservada(f: File, raiz: File) = f.parentFile?.name == "Android" && f.parentFile?.parentFile == raiz &&
        f.name in setOf("data", "obb")

    companion object {
        private const val MAX_NIVEL = 12
        private const val MAX_FICHEROS = 300_000
        private val AUDIO = setOf("amr", "3gp", "3ga", "m4a", "aac", "opus", "ogg", "mp3", "wav")
        private val IMAGEN = setOf("jpg", "jpeg", "png", "webp", "heic")
        private val BASES = setOf("db", "sqlite", "sqlite3", "db3")

        // Lo ya calculado. Un fichero que no ha cambiado de tamaño ni de fecha no se vuelve a leer, ni al
        // repetir el análisis ni otro día: se guarda en la carpeta privada de la app.
        private val hechos = java.util.concurrent.ConcurrentHashMap<String, String>()
        private const val HASHES = "hashes.txt"
        private const val MAX_HASHES = 5000
        @Volatile private var cargados = false

        fun cargaHashes(ctx: Context) {
            if (cargados) return
            cargados = true
            runCatching {
                File(ctx.filesDir, HASHES).takeIf { it.isFile }?.forEachLine { l ->
                    val i = l.lastIndexOf('\t')
                    if (i > 0 && hechos.size < MAX_HASHES) hechos[l.substring(0, i)] = l.substring(i + 1)
                }
            }
        }

        // Solo se guarda lo que sigue existiendo, para que no crezca con lo que ya se borró
        fun guardaHashes(ctx: Context) = runCatching {
            val vivos = hechos.entries.filter { File(it.key.substringBefore('|')).exists() }.take(MAX_HASHES)
            val tmp = File(ctx.filesDir, "$HASHES.nuevo")
            tmp.writeText(vivos.joinToString("") { "${it.key}\t${it.value}\n" })
            tmp.renameTo(File(ctx.filesDir, HASHES))
        }

        // Un fichero se lee a trozos: los APK los hay de cientos de megas
        fun sha256(f: File): String? {
            if (!f.canRead()) return null
            val clave = "${f.path}|${f.length()}|${f.lastModified()}"
            hechos[clave]?.let { return it }
            return runCatching {
                val md = MessageDigest.getInstance("SHA-256")
                val buf = ByteArray(64 * 1024)
                f.inputStream().use { entra ->
                    while (true) {
                        val n = entra.read(buf)
                        if (n < 0) break
                        md.update(buf, 0, n)
                    }
                }
                Lector.hex(md.digest()).lowercase()
            }.getOrNull()?.also { if (hechos.size < 5000) hechos[clave] = it }
        }
    }
}
