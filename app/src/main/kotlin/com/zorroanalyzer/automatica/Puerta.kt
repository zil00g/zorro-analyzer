/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.automatica

import android.os.Build
import com.zorroanalyzer.informe.Der
import io.github.muntashirakon.adb.AbsAdbConnectionManager
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone
import kotlin.concurrent.thread

// La conexión de Zorro con la depuración inalámbrica del propio teléfono, como la de un ordenador
// con adb. La clave se crea con cada puerta y solo vive en memoria: al acabar no queda nada con lo
// que volver a entrar.
class Puerta : AbsAdbConnectionManager() {
    private val par = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
    private val certificado = Clave.certificado(par.public.encoded, par.private)

    init {
        api = Build.VERSION.SDK_INT
    }

    override fun getPrivateKey(): PrivateKey = par.private
    override fun getCertificate(): Certificate = certificado
    override fun getDeviceName(): String = "Zorro Analyzer"

    // Una orden del shell y su salida, en cuanto termina. Se lee aparte con un tope de tiempo para que
    // nunca se quede colgada; al cerrar el flujo, la lectura que quedara esperando se corta.
    fun shell(orden: String, segundos: Int = 20): String = openStream("exec:$orden").use { s ->
        val salida = ByteArrayOutputStream()
        val lector = thread(isDaemon = true, name = "shell") {
            runCatching {
                val entra = s.openInputStream()
                val buf = ByteArray(4096)
                while (true) {
                    val n = entra.read(buf)
                    if (n < 0) break
                    synchronized(salida) { salida.write(buf, 0, n) }
                }
            }
        }
        lector.join(segundos * 1000L)
        synchronized(salida) { salida.toString().trim() }
    }

    // Apagar la depuración inalámbrica corta esta misma conexión, así que se lanza aparte y sigue
    // sola. Primero la depuración y después las Opciones de desarrollador: al revés, el puerto se
    // queda abierto y no se ve en ningún menú. Así se comprobó en Android 15.
    fun apaga() {
        runCatching {
            openStream("shell:setsid sh -c 'sleep 2; settings put global adb_wifi_enabled 0; " +
                "settings put global development_settings_enabled 0' >/dev/null 2>&1 &").use { Thread.sleep(500) }
        }
        runCatching { close() }
    }
}

// El certificado con el que Zorro se presenta: hecho aquí, firmado con su propia clave y válido un día
object Clave {
    fun certificado(publica: ByteArray, privada: PrivateKey): X509Certificate {
        val nombre = Der.secuencia(Der.conjunto(Der.secuencia(Der.oid("2.5.4.3"), Der.tlv(0x0c, "Zorro Analyzer".toByteArray()))))
        val algoritmo = Der.secuencia(Der.oid("1.2.840.113549.1.1.11"), Der.nulo())
        val ahora = System.currentTimeMillis()
        val serie = BigInteger(1, ByteArray(8).also { SecureRandom().nextBytes(it) })
        val datos = Der.secuencia(
            Der.contexto(0, Der.entero(2)),
            Der.entero(serie),
            algoritmo,
            nombre,
            Der.secuencia(hora(ahora - 60_000), hora(ahora + 86_400_000)),
            nombre,
            publica,
        )
        val firma = Signature.getInstance("SHA256withRSA").run {
            initSign(privada)
            update(datos)
            sign()
        }
        val der = Der.secuencia(datos, algoritmo, Der.tlv(0x03, byteArrayOf(0) + firma))
        return CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as X509Certificate
    }

    private fun hora(ms: Long): ByteArray {
        val f = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.ROOT).apply { timeZone = TimeZone.getTimeZone("UTC") }
        return Der.tlv(0x17, f.format(ms).toByteArray())
    }
}
