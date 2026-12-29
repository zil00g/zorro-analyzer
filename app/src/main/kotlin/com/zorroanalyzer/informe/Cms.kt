/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.informe

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone

// La clave que firma vive en el chip seguro del teléfono y no sale nunca de él. Se crea una por
// informe, con la atestación: una cadena de certificados hasta la raíz de Google que dice que la
// clave está en ese hardware, en qué estado arrancó el teléfono y qué app la pidió.
class ClaveDelChip private constructor(private val alias: String, val cadena: List<X509Certificate>) {
    private val clave: PrivateKey
        get() = KeyStore.getInstance(ALMACEN).apply { load(null) }.getKey(alias, null) as PrivateKey

    fun firma(datos: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
        initSign(clave)
        update(datos)
        sign()
    }

    fun borra() = runCatching { KeyStore.getInstance(ALMACEN).apply { load(null) }.deleteEntry(alias) }

    companion object {
        private const val ALMACEN = "AndroidKeyStore"

        // [reto] queda dentro de la atestación: se usa el identificador del caso
        fun nueva(reto: ByteArray): ClaveDelChip {
            val alias = "informe-" + System.nanoTime()
            fun genera(strongBox: Boolean, atestacion: Boolean) {
                val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                if (atestacion) spec.setAttestationChallenge(reto)
                if (strongBox && Build.VERSION.SDK_INT >= 28) spec.setIsStrongBoxBacked(true)
                KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ALMACEN).run {
                    initialize(spec.build())
                    generateKeyPair()
                }
            }
            // StrongBox es el chip aparte de los teléfonos recientes; si no hay, el entorno seguro
            // (TEE). Algún teléfono no admite atestación: entonces la clave se crea sin ella.
            val strongBox = Build.VERSION.SDK_INT >= 28 && runCatching { genera(strongBox = true, atestacion = true) }.isSuccess
            if (!strongBox) runCatching { genera(false, true) }.getOrElse { genera(false, false) }
            val ks = KeyStore.getInstance(ALMACEN).apply { load(null) }
            val cadena = ks.getCertificateChain(alias).map { it as X509Certificate }
            return ClaveDelChip(alias, cadena)
        }
    }
}

// La firma que va dentro del PDF: un SignedData de CMS sin el contenido (adbe.pkcs7.detached),
// con la cadena de la atestación y, si se pudo, el sello de tiempo de una autoridad de sellado.
object Cms {
    const val SHA256 = "2.16.840.1.101.3.4.2.1"
    private const val DATOS = "1.2.840.113549.1.7.1"
    private const val FIRMADO = "1.2.840.113549.1.7.2"
    private const val TIPO = "1.2.840.113549.1.9.3"
    private const val RESUMEN = "1.2.840.113549.1.9.4"
    private const val HORA = "1.2.840.113549.1.9.5"
    private const val ECDSA_SHA256 = "1.2.840.10045.4.3.2"
    private const val SELLO = "1.2.840.113549.1.9.16.2.14"
    private const val CERTIFICADO = "1.2.840.113549.1.9.16.2.47"

    // [datos] son los bytes del PDF que cubre la firma; [unixMs] la hora oficial para signingTime
    fun firma(datos: ByteArray, clave: ClaveDelChip, unixMs: Long, sellar: (ByteArray) -> Sello?): Pair<ByteArray, Sello?> {
        val hoja = clave.cadena.first()
        val atributos = listOf(
            Der.secuencia(Der.oid(TIPO), Der.conjunto(Der.oid(DATOS))),
            Der.secuencia(Der.oid(HORA), Der.conjunto(utc(unixMs))),
            Der.secuencia(Der.oid(RESUMEN), Der.conjunto(Der.octetos(MessageDigest.getInstance("SHA-256").digest(datos)))),
            // El certificado con el que se firma queda atado a la firma (RFC 5035): nadie puede
            // cambiarlo por otro con la misma clave
            Der.secuencia(Der.oid(CERTIFICADO), Der.conjunto(Der.secuencia(Der.secuencia(Der.secuencia(
                Der.octetos(MessageDigest.getInstance("SHA-256").digest(hoja.encoded)),
            ))))),
        )
        // Lo que se firma es el SET de atributos; dentro del SignerInfo va como [0] implícito
        val conjunto = Der.conjunto(*ordenados(atributos))
        val firma = clave.firma(conjunto)
        val sello = sellar(firma)

        val emisor = Der.secuencia(hoja.issuerX500Principal.encoded, Der.entero(hoja.serialNumber))
        val partes = mutableListOf(
            Der.entero(1),
            emisor,
            Der.secuencia(Der.oid(SHA256), Der.nulo()),
            Der.tlv(0xa0, Der.unir(*ordenados(atributos))),
            Der.secuencia(Der.oid(ECDSA_SHA256)),
            Der.octetos(firma),
        )
        if (sello != null) {
            partes += Der.tlv(0xa1, Der.secuencia(Der.oid(SELLO), Der.conjunto(sello.token)))
        }
        val firmante = Der.secuencia(*partes.toTypedArray())

        val firmado = Der.secuencia(
            Der.entero(1),
            Der.conjunto(Der.secuencia(Der.oid(SHA256), Der.nulo())),
            Der.secuencia(Der.oid(DATOS)),
            Der.tlv(0xa0, Der.unir(*clave.cadena.map { it.encoded }.toTypedArray())),
            Der.conjunto(firmante),
        )
        return Der.secuencia(Der.oid(FIRMADO), Der.contexto(0, firmado)) to sello
    }

    // En DER los elementos de un SET van ordenados por sus bytes
    private fun ordenados(l: List<ByteArray>): Array<ByteArray> = l.sortedWith { a, b ->
        for (i in 0 until minOf(a.size, b.size)) {
            val d = (a[i].toInt() and 0xff) - (b[i].toInt() and 0xff)
            if (d != 0) return@sortedWith d
        }
        a.size - b.size
    }.toTypedArray()

    private fun utc(ms: Long): ByteArray {
        val f = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.ROOT).apply { timeZone = TimeZone.getTimeZone("UTC") }
        return Der.tlv(0x17, f.format(ms).toByteArray())
    }
}
