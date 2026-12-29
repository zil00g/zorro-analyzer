/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.red

import java.net.InetAddress

// Lo justo para leer y escribir los paquetes que entran por la VPN: IPv4, UDP y DNS.
// Todo lo que no se entiende se descarta sin más.

class Ipv4(val b: ByteArray, val largo: Int) {
    val valido get() = largo >= 20 && (b[0].toInt() ushr 4) == 4 && cabecera <= largo
    val cabecera get() = (b[0].toInt() and 0x0f) * 4
    val protocolo get() = b[9].toInt() and 0xff
    val origen get() = InetAddress.getByAddress(b.copyOfRange(12, 16))
    val destino get() = InetAddress.getByAddress(b.copyOfRange(16, 20))
    val puertoOrigen get() = u16(b, cabecera)
    val puertoDestino get() = u16(b, cabecera + 2)

    // Solo para TCP: el primer paquete de una conexión lleva SYN y no ACK
    val esSyn get() = protocolo == TCP && largo >= cabecera + 14 &&
        (b[cabecera + 13].toInt() and 0x12) == 0x02

    // Lo que va detrás de la cabecera UDP
    fun datosUdp(): ByteArray? {
        if (protocolo != UDP || largo < cabecera + 8) return null
        val udp = u16(b, cabecera + 4)
        if (udp < 8 || cabecera + udp > largo) return null
        return b.copyOfRange(cabecera + 8, cabecera + udp)
    }

    companion object {
        const val TCP = 6
        const val UDP = 17

        // Respuesta UDP al revés que la pregunta: de donde fue, vuelve
        fun respuestaUdp(pregunta: Ipv4, datos: ByteArray): ByteArray {
            val total = 20 + 8 + datos.size
            val r = ByteArray(total)
            r[0] = 0x45
            pon16(r, 2, total)
            r[8] = 64
            r[9] = UDP.toByte()
            System.arraycopy(pregunta.b, 16, r, 12, 4)
            System.arraycopy(pregunta.b, 12, r, 16, 4)
            pon16(r, 10, suma(r, 0, 20))
            pon16(r, 20, pregunta.puertoDestino)
            pon16(r, 22, pregunta.puertoOrigen)
            pon16(r, 24, 8 + datos.size)
            // La suma del UDP en IPv4 puede ir a cero: el receptor no la comprueba
            System.arraycopy(datos, 0, r, 28, datos.size)
            return r
        }

        private fun suma(b: ByteArray, desde: Int, largo: Int): Int {
            var s = 0L
            var i = desde
            while (i < desde + largo) {
                s += u16(b, i)
                i += 2
            }
            while (s ushr 16 != 0L) s = (s and 0xffff) + (s ushr 16)
            return (s.inv() and 0xffff).toInt()
        }
    }
}

object Dns {
    // El nombre por el que se pregunta, o null si el mensaje no es una pregunta normal
    fun pregunta(m: ByteArray): String? {
        if (m.size < 12 || (m[2].toInt() and 0x80) != 0) return null
        if (u16(m, 4) < 1) return null
        return nombre(m, 12)?.first
    }

    // Las IPs que trae una respuesta, tanto IPv4 como IPv6
    fun ips(m: ByteArray): List<String> = runCatching {
        if (m.size < 12) return emptyList()
        val preguntas = u16(m, 4)
        val respuestas = u16(m, 6)
        var i = 12
        repeat(preguntas) { i = (nombre(m, i) ?: return emptyList()).second + 4 }
        val ips = mutableListOf<String>()
        repeat(respuestas) {
            i = (nombre(m, i) ?: return ips).second
            val tipo = u16(m, i)
            val largo = u16(m, i + 8)
            val dato = i + 10
            if (dato + largo > m.size) return ips
            if ((tipo == 1 && largo == 4) || (tipo == 28 && largo == 16)) {
                ips += InetAddress.getByAddress(m.copyOfRange(dato, dato + largo)).hostAddress ?: ""
            }
            i = dato + largo
        }
        ips.filter { it.isNotEmpty() }
    }.getOrDefault(emptyList())

    // Lee un nombre con sus saltos de compresión. Devuelve el nombre y dónde sigue el mensaje.
    private fun nombre(m: ByteArray, desde: Int): Pair<String, Int>? {
        val partes = mutableListOf<String>()
        var i = desde
        var sigue = -1
        var saltos = 0
        while (true) {
            if (i >= m.size) return null
            val n = m[i].toInt() and 0xff
            when {
                n == 0 -> { i++; break }
                n and 0xc0 == 0xc0 -> {
                    if (i + 1 >= m.size || ++saltos > 20) return null
                    if (sigue < 0) sigue = i + 2
                    i = ((n and 0x3f) shl 8) or (m[i + 1].toInt() and 0xff)
                }
                else -> {
                    if (i + 1 + n > m.size) return null
                    partes += String(m, i + 1, n, Charsets.US_ASCII)
                    i += 1 + n
                }
            }
        }
        return partes.joinToString(".").lowercase() to (if (sigue >= 0) sigue else i)
    }
}

private fun u16(b: ByteArray, i: Int) = ((b[i].toInt() and 0xff) shl 8) or (b[i + 1].toInt() and 0xff)

private fun pon16(b: ByteArray, i: Int, v: Int) {
    b[i] = (v ushr 8).toByte()
    b[i + 1] = v.toByte()
}
