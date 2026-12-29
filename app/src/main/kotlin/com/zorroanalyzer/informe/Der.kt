/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.informe

import java.io.ByteArrayOutputStream
import java.math.BigInteger

// DER, el formato binario de certificados y firmas: lo justo para escribir una firma CMS y leer
// lo que devuelven la autoridad de sellado y la atestación del teléfono.
object Der {
    fun tlv(etiqueta: Int, valor: ByteArray): ByteArray {
        val o = ByteArrayOutputStream()
        o.write(etiqueta)
        longitud(o, valor.size)
        o.write(valor)
        return o.toByteArray()
    }

    private fun longitud(o: ByteArrayOutputStream, n: Int) {
        when {
            n < 0x80 -> o.write(n)
            n < 0x100 -> { o.write(0x81); o.write(n) }
            n < 0x10000 -> { o.write(0x82); o.write(n ushr 8); o.write(n and 0xff) }
            else -> { o.write(0x83); o.write(n ushr 16); o.write((n ushr 8) and 0xff); o.write(n and 0xff) }
        }
    }

    fun secuencia(vararg partes: ByteArray) = tlv(0x30, unir(*partes))
    fun conjunto(vararg partes: ByteArray) = tlv(0x31, unir(*partes))
    fun entero(v: Long) = tlv(0x02, BigInteger.valueOf(v).toByteArray())
    fun entero(v: BigInteger) = tlv(0x02, v.toByteArray())
    fun octetos(v: ByteArray) = tlv(0x04, v)
    fun nulo() = byteArrayOf(0x05, 0x00)
    fun booleano(v: Boolean) = byteArrayOf(0x01, 0x01, if (v) 0xff.toByte() else 0)

    // [n] con construcción, explícito o implícito según lo que se meta dentro
    fun contexto(n: Int, valor: ByteArray) = tlv(0xa0 or n, valor)

    fun oid(texto: String): ByteArray {
        val p = texto.split('.').map { it.toLong() }
        val o = ByteArrayOutputStream()
        o.write((p[0] * 40 + p[1]).toInt())
        for (v in p.drop(2)) {
            val trozos = mutableListOf<Int>()
            var x = v
            do { trozos += (x and 0x7f).toInt(); x = x ushr 7 } while (x > 0)
            for (i in trozos.indices.reversed()) o.write(trozos[i] or if (i > 0) 0x80 else 0)
        }
        return tlv(0x06, o.toByteArray())
    }

    // El valor de un OID en texto, "1.2.840..."
    fun textoOid(v: ByteArray): String {
        val p = mutableListOf<Long>()
        var x = 0L
        for (b in v) {
            x = (x shl 7) or (b.toLong() and 0x7f)
            if (b.toInt() and 0x80 == 0) {
                if (p.isEmpty()) { val a = minOf(x / 40, 2); p += a; p += x - a * 40 } else p += x
                x = 0
            }
        }
        return p.joinToString(".")
    }

    fun unir(vararg partes: ByteArray): ByteArray {
        val o = ByteArrayOutputStream()
        partes.forEach { o.write(it) }
        return o.toByteArray()
    }

    // Un elemento leído: su etiqueta (con la forma larga ya resuelta), su valor y el elemento entero
    class Nodo(val etiqueta: Int, val valor: ByteArray, val entero: ByteArray) {
        fun hijos(): List<Nodo> {
            val r = mutableListOf<Nodo>()
            var i = 0
            while (i < valor.size) {
                val n = lee(valor, i)
                r += n
                i += n.entero.size
            }
            return r
        }

        fun entero(): BigInteger = BigInteger(valor)
    }

    fun lee(b: ByteArray, desde: Int = 0): Nodo {
        var i = desde
        var etiqueta = b[i++].toInt() and 0xff
        // Etiquetas de contexto grandes, como [704] en la atestación de Android
        if (etiqueta and 0x1f == 0x1f) {
            var t = 0
            do { val c = b[i++].toInt() and 0xff; t = (t shl 7) or (c and 0x7f) } while (c and 0x80 != 0)
            etiqueta = ((etiqueta and 0xe0) shl 24) or t
        }
        var n = b[i++].toInt() and 0xff
        if (n and 0x80 != 0) {
            val k = n and 0x7f
            require(k in 1..4) { "longitud DER no soportada" }
            n = 0
            repeat(k) { n = (n shl 8) or (b[i++].toInt() and 0xff) }
        }
        require(i + n <= b.size) { "DER cortado" }
        return Nodo(etiqueta, b.copyOfRange(i, i + n), b.copyOfRange(desde, i + n))
    }
}
