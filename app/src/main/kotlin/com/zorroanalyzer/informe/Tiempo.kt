/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.informe

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone

// La hora oficial de España la da el Real Instituto y Observatorio de la Armada por NTP
class HoraOficial(val unixMs: Long, val servidor: String, val estrato: Int, val desfaseMs: Long)

object Ntp {
    val SERVIDORES = listOf("hora.roa.es", "minuto.roa.es")
    private const val DE_1900_A_1970 = 2_208_988_800L

    fun pregunta(): HoraOficial? = SERVIDORES.firstNotNullOfOrNull { runCatching { pregunta(it) }.getOrNull() }

    private fun pregunta(servidor: String): HoraOficial {
        DatagramSocket().use { s ->
            s.soTimeout = 5000
            val p = ByteArray(48).apply { this[0] = 0x23 } // versión 4, modo cliente
            // Un valor al azar como hora de salida: el servidor lo devuelve y así se sabe que la
            // respuesta es a esta pregunta y no un paquete metido por otro
            val marca = ByteArray(8).also { SecureRandom().nextBytes(it) }
            marca.copyInto(p, 40)
            val antes = System.currentTimeMillis()
            s.send(DatagramPacket(p, p.size, InetAddress.getByName(servidor), 123))
            val r = DatagramPacket(ByteArray(48), 48)
            s.receive(r)
            val despues = System.currentTimeMillis()
            val d = r.data
            val estrato = d[1].toInt() and 0xff
            val modo = d[0].toInt() and 0x07
            val aviso = (d[0].toInt() and 0xff) ushr 6
            if (r.length < 48 || modo != 4 || aviso == 3 || estrato == 0 || estrato > 15) throw IOException("respuesta NTP no válida")
            if (!d.copyOfRange(24, 32).contentEquals(marca)) throw IOException("respuesta NTP a otra pregunta")
            val seg = u32(d, 40)
            val frac = u32(d, 44)
            val unixMs = (seg - DE_1900_A_1970) * 1000 + frac * 1000 / (1L shl 32)
            // El reloj del teléfono comparado con el oficial, a mitad del viaje de ida y vuelta
            return HoraOficial(unixMs, servidor, estrato, (antes + despues) / 2 - unixMs)
        }
    }

    private fun u32(b: ByteArray, i: Int) =
        ((b[i].toLong() and 0xff) shl 24) or ((b[i + 1].toLong() and 0xff) shl 16) or
            ((b[i + 2].toLong() and 0xff) shl 8) or (b[i + 3].toLong() and 0xff)
}

// Un sello de tiempo RFC 3161: una autoridad de sellado firma que esos datos existían a esa hora
class Sello(val token: ByteArray, val autoridad: String, val unixMs: Long)

object Tsa {
    // La ACCV es una autoridad pública española; Sectigo queda de respaldo
    val AUTORIDADES = listOf(
        "http://tss.accv.es:8318/tsa" to "ACCV",
        "https://timestamp.sectigo.com" to "Sectigo",
    )

    // Un sello con su cadena de certificados no llega a 10 KB
    private const val MAXIMO = 64 * 1024
    private const val RESUMEN = "1.2.840.113549.1.9.4"
    private const val SELLADO_DE_TIEMPO = "1.3.6.1.5.5.7.3.8"

    // Las raíces de las dos autoridades, que van dentro de la app (res/raw), sacadas del almacén de
    // certificados de Debian: ACCVRAIZ1 para la ACCV y USERTrust RSA para Sectigo
    fun certificados(der: List<ByteArray>): List<X509Certificate> {
        val cf = CertificateFactory.getInstance("X.509")
        return der.map { cf.generateCertificate(ByteArrayInputStream(it)) as X509Certificate }
    }

    fun sella(datos: ByteArray, anclas: List<X509Certificate>): Sello? = AUTORIDADES.firstNotNullOfOrNull { (url, nombre) ->
        runCatching { sella(datos, url, nombre, anclas) }.getOrNull()
    }

    private fun sella(datos: ByteArray, url: String, nombre: String, anclas: List<X509Certificate>): Sello {
        val huella = MessageDigest.getInstance("SHA-256").digest(datos)
        val nonce = ByteArray(8).also { SecureRandom().nextBytes(it) }.let { java.math.BigInteger(1, it) }
        val peticion = Der.secuencia(
            Der.entero(1),
            Der.secuencia(Der.secuencia(Der.oid(Cms.SHA256), Der.nulo()), Der.octetos(huella)),
            Der.entero(nonce),
            Der.booleano(true),
        )
        val token = token(envia(url, peticion))
        return Sello(token, nombre, verifica(token, huella, nonce, anclas))
    }

    // El token de la respuesta, si la autoridad lo concedió
    fun token(respuesta: ByteArray): ByteArray {
        val partes = Der.lee(respuesta).hijos()
        val estado = partes[0].hijos()[0].entero().toInt()
        if (estado != 0 && estado != 1) throw IOException("la autoridad de sellado dijo $estado")
        return partes[1].entero
    }

    // Que el sello es de verdad de una de las dos autoridades y sella lo que se pidió. La ACCV solo
    // atiende por HTTP: quien controle la red podría cambiar la respuesta, pero no firmarla. Devuelve
    // la hora sellada.
    fun verifica(token: ByteArray, huella: ByteArray, nonce: java.math.BigInteger, anclas: List<X509Certificate>): Long {
        val firmado = Der.lee(token).hijos()[1].hijos()[0].hijos()
        val tstInfo = firmado[2].hijos()[1].hijos()[0].valor
        val tst = Der.lee(tstInfo).hijos()
        val sellada = tst[2].hijos()[1].valor
        if (!sellada.contentEquals(huella)) throw IOException("el sello no corresponde a la firma")
        // Si la petición lleva nonce la respuesta tiene que traerlo (RFC 3161, 2.4.2)
        val n = tst.firstOrNull { it.etiqueta == 0x02 && it !== tst[0] && it !== tst[3] }
        if (n == null || n.entero() != nonce) throw IOException("el sello no corresponde a la petición")
        val f = SimpleDateFormat("yyyyMMddHHmmss", Locale.ROOT).apply { timeZone = TimeZone.getTimeZone("UTC") }
        val hora = f.parse(String(tst[4].valor).take(14))!!.time

        // La firma: el resumen del TSTInfo va entre los atributos firmados, y estos los firma la autoridad
        val certs = firmado.firstOrNull { it.etiqueta == 0xa0 }?.hijos().orEmpty().map { certificados(listOf(it.entero)).single() }
        val firmante = firmado.last().hijos()[0].hijos()
        val algoritmo = digestos[Der.textoOid(firmante[2].hijos()[0].valor)] ?: throw IOException("resumen del sello desconocido")
        val atributos = firmante.first { it.etiqueta == 0xa0 }
        val firma = firmante.first { it.etiqueta == 0x04 }.valor
        val resumen = atributos.hijos().firstOrNull { Der.textoOid(it.hijos()[0].valor) == RESUMEN }?.hijos()?.get(1)?.hijos()?.get(0)?.valor
        if (resumen == null || !MessageDigest.isEqual(resumen, MessageDigest.getInstance(algoritmo).digest(tstInfo))) {
            throw IOException("el sello está alterado")
        }
        // Lo que se firma es el SET de atributos, que en el SignerInfo va como [0] implícito
        val firmados = atributos.entero.copyOf().also { it[0] = 0x31 }
        val hoja = certs.firstOrNull { firmaBien(it, algoritmo, firmados, firma) } ?: throw IOException("la firma del sello no es válida")
        if (hoja.extendedKeyUsage?.contains(SELLADO_DE_TIEMPO) != true) throw IOException("el certificado no es de sellado de tiempo")
        hoja.checkValidity(java.util.Date(hora))
        cadena(hoja, certs, anclas)
        return hora
    }

    private val digestos = mapOf(
        "2.16.840.1.101.3.4.2.1" to "SHA-256",
        "2.16.840.1.101.3.4.2.2" to "SHA-384",
        "2.16.840.1.101.3.4.2.3" to "SHA-512",
    )

    private fun firmaBien(c: X509Certificate, algoritmo: String, datos: ByteArray, firma: ByteArray): Boolean = runCatching {
        val clave = if (c.publicKey.algorithm == "EC") "ECDSA" else c.publicKey.algorithm
        Signature.getInstance(algoritmo.replace("-", "") + "with" + clave).run {
            initVerify(c.publicKey)
            update(datos)
            verify(firma)
        }
    }.getOrDefault(false)

    // De la hoja hacia arriba, con los certificados que trae el sello, hasta una de las raíces
    private fun cadena(hoja: X509Certificate, certs: List<X509Certificate>, anclas: List<X509Certificate>) {
        fun emite(c: X509Certificate, e: X509Certificate) = c.issuerX500Principal == e.subjectX500Principal &&
            runCatching { c.verify(e.publicKey) }.isSuccess
        var actual = hoja
        repeat(6) {
            if (anclas.any { emite(actual, it) }) return
            actual = certs.firstOrNull { it != actual && emite(actual, it) } ?: throw IOException("el sello no viene de una autoridad conocida")
        }
        throw IOException("cadena del sello demasiado larga")
    }

    private fun envia(url: String, cuerpo: ByteArray): ByteArray {
        val c = URL(url).openConnection() as HttpURLConnection
        c.connectTimeout = 10_000
        c.readTimeout = 15_000
        c.doOutput = true
        c.setRequestProperty("Content-Type", "application/timestamp-query")
        try {
            c.outputStream.use { it.write(cuerpo) }
            if (c.responseCode != 200) throw IOException("HTTP ${c.responseCode}")
            val o = ByteArrayOutputStream()
            c.inputStream.use { entra ->
                val buf = ByteArray(8192)
                while (true) {
                    val n = entra.read(buf)
                    if (n < 0) break
                    o.write(buf, 0, n)
                    if (o.size() > MAXIMO) throw IOException("respuesta de sellado demasiado grande")
                }
            }
            return o.toByteArray()
        } finally {
            c.disconnect()
        }
    }
}
