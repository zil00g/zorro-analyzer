/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.motor

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.security.MessageDigest
import java.util.zip.Deflater
import java.util.zip.DeflaterOutputStream
import java.util.zip.InflaterInputStream
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

// Los módulos de firmas de Zorro, ficheros .zorro, como las bases de los antivirus. Dentro van los
// ficheros de las fuentes comprimidos y cifrados, para que otros antivirus no vean en claro los
// paquetes y dominios del stalkerware y tomen a Zorro por lo que busca.
//
// El cifrado no protege nada: la clave sale del propio código, que es público. Lo que cuida que el
// módulo no esté roto ni tocado son los SHA-256, el del módulo entero y el de cada fichero.
//
//   "ZORRO" 0x00   formato   nombre del módulo   versión   nº de ficheros   IV de 16 bytes
//   cuerpo cifrado con AES-256-CTR: deflate de, por cada fichero, nombre, tamaño, SHA-256 y datos
//   SHA-256 de todo lo anterior
object Zorro {
    const val EXTENSION = ".zorro"
    private val MAGIA = "ZORRO\u0000".toByteArray()
    private const val FORMATO = 1
    private val CLAVE = MessageDigest.getInstance("SHA-256").digest("Zorro Analyzer - base de firmas - 1".toByteArray())

    // Lo más que puede ocupar un módulo abierto: las fuentes de ahora no llegan a 1 MB
    private const val MAXIMO = 64 * 1024 * 1024

    class Modulo(val nombre: String, val version: String, val ficheros: Map<String, ByteArray>) {
        fun texto(fichero: String): String =
            String(ficheros[fichero] ?: throw NoSuchElementException("$fichero no está en $nombre"))
    }

    class Roto(motivo: String) : Exception(motivo)

    fun escribe(m: Modulo): ByteArray {
        val claro = ByteArrayOutputStream()
        DataOutputStream(DeflaterOutputStream(claro, Deflater(Deflater.BEST_COMPRESSION))).use { o ->
            m.ficheros.toSortedMap().forEach { (nombre, datos) ->
                o.writeUTF(nombre)
                o.writeInt(datos.size)
                o.write(sha256(datos))
                o.write(datos)
            }
        }
        // El IV sale del contenido y no del azar: así la misma fuente da el mismo módulo y la app se
        // puede compilar de forma reproducible
        val iv = sha256(m.nombre.toByteArray() + m.version.toByteArray() + claro.toByteArray()).copyOf(16)
        val todo = ByteArrayOutputStream()
        DataOutputStream(todo).use { o ->
            o.write(MAGIA)
            o.writeByte(FORMATO)
            o.writeUTF(m.nombre)
            o.writeUTF(m.version)
            o.writeShort(m.ficheros.size)
            o.write(iv)
            o.write(aes(iv, claro.toByteArray()))
        }
        val sin = todo.toByteArray()
        return sin + sha256(sin)
    }

    fun lee(b: ByteArray): Modulo {
        if (b.size < MAGIA.size + 1 + 32 || !b.copyOf(MAGIA.size).contentEquals(MAGIA)) throw Roto("no es un módulo de Zorro")
        val sin = b.copyOf(b.size - 32)
        if (!MessageDigest.isEqual(sha256(sin), b.copyOfRange(b.size - 32, b.size))) throw Roto("módulo dañado")
        val i = DataInputStream(ByteArrayInputStream(sin, MAGIA.size, sin.size - MAGIA.size))
        val formato = i.readUnsignedByte()
        if (formato != FORMATO) throw Roto("formato $formato desconocido")
        val nombre = i.readUTF()
        val version = i.readUTF()
        val cuantos = i.readUnsignedShort()
        val iv = ByteArray(16).also { i.readFully(it) }
        val cifrado = i.readBytes()
        val ficheros = LinkedHashMap<String, ByteArray>()
        var total = 0L
        DataInputStream(InflaterInputStream(ByteArrayInputStream(aes(iv, cifrado)))).use { c ->
            repeat(cuantos) {
                val fichero = c.readUTF()
                val tam = c.readInt()
                total += tam
                if (tam < 0 || total > MAXIMO) throw Roto("$fichero demasiado grande")
                val sha = ByteArray(32).also { c.readFully(it) }
                val datos = ByteArray(tam).also { c.readFully(it) }
                if (!MessageDigest.isEqual(sha, sha256(datos))) throw Roto("$fichero dañado")
                ficheros[fichero] = datos
            }
        }
        return Modulo(nombre, version, ficheros)
    }

    // Un módulo con los ficheros de una carpeta. La versión es el commit de la fuente si lo trae.
    fun desdeCarpeta(nombre: String, dir: File): Modulo {
        val ficheros = dir.listFiles().orEmpty().filter { it.isFile }.associate { it.name to it.readBytes() }
        val version = ficheros["commit.txt"]?.let { String(it).trim() }.orEmpty()
        return Modulo(nombre, version, ficheros)
    }

    private fun aes(iv: ByteArray, datos: ByteArray): ByteArray =
        Cipher.getInstance("AES/CTR/NoPadding")
            .apply { init(Cipher.ENCRYPT_MODE, SecretKeySpec(CLAVE, "AES"), IvParameterSpec(iv)) }
            .doFinal(datos)

    private fun sha256(b: ByteArray) = MessageDigest.getInstance("SHA-256").digest(b)
}

// Lo usa Gradle al compilar la app para hacer los módulos que van dentro:
//   empaqueta SALIDA nombre=carpeta...   los .md se copian tal cual a SALIDA/nombre/
// y sirve también para ver por dentro un módulo:
//   abre FICHERO.zorro CARPETA
fun main(args: Array<String>) {
    when (args.firstOrNull()) {
        "empaqueta" -> {
            val salida = File(args[1]).apply { deleteRecursively(); mkdirs() }
            args.drop(2).forEach { par ->
                val (nombre, ruta) = par.split('=', limit = 2)
                val dir = File(ruta)
                val (md, datos) = dir.listFiles().orEmpty().filter { it.isFile }.partition { it.extension == "md" }
                md.forEach { it.copyTo(File(salida, "$nombre/${it.name}"), overwrite = true) }
                val tmp = File(salida, ".$nombre").apply { mkdirs() }
                datos.forEach { it.copyTo(File(tmp, it.name)) }
                File(salida, nombre + Zorro.EXTENSION).writeBytes(Zorro.escribe(Zorro.desdeCarpeta(nombre, tmp)))
                tmp.deleteRecursively()
            }
        }
        "abre" -> {
            val m = Zorro.lee(File(args[1]).readBytes())
            val dir = File(args[2]).apply { mkdirs() }
            m.ficheros.forEach { (n, d) -> File(dir, File(n).name).writeBytes(d) }
            println("${m.nombre} ${m.version} ${m.ficheros.size} ficheros")
        }
        else -> System.err.println("uso: empaqueta SALIDA nombre=carpeta... | abre FICHERO.zorro CARPETA")
    }
}
