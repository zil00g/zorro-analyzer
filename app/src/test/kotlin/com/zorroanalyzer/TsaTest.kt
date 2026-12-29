/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer

import com.zorroanalyzer.informe.Der
import com.zorroanalyzer.informe.Tsa
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File
import java.math.BigInteger

// Con dos sellos de verdad, de la ACCV y de Sectigo, pedidos el 11-12-2026 sobre el mismo dato
class TsaTest {
    private fun lee(n: String) = File("src/test/resources/tsa/$n").readBytes()
    private val huella = String(lee("huella.txt")).trim().chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    private val nonce = BigInteger(String(lee("nonce.txt")).trim().removePrefix("0x"), 16)
    private val accv = Tsa.certificados(listOf(File("src/main/res/raw/tsa_accvraiz1.der").readBytes()))
    private val usertrust = Tsa.certificados(listOf(File("src/main/res/raw/tsa_usertrust_rsa.der").readBytes()))
    private val anclas = accv + usertrust

    private fun token(n: String) = Tsa.token(lee(n))

    private fun rechaza(cosa: () -> Unit) {
        try {
            cosa()
            fail("tenía que rechazarlo")
        } catch (_: Exception) {
        }
    }

    @Test
    fun losDeVerdadValen() {
        for (n in listOf("accv.tsr", "sectigo.tsr")) {
            val hora = Tsa.verifica(token(n), huella, nonce, anclas)
            // El 11-12-2026, en UTC
            assertTrue(n, hora in 1_796_947_200_000L..1_797_033_600_000L)
        }
    }

    @Test
    fun otraHuellaNoVale() = rechaza { Tsa.verifica(token("accv.tsr"), ByteArray(32), nonce, anclas) }

    @Test
    fun otroNonceNoVale() = rechaza { Tsa.verifica(token("accv.tsr"), huella, nonce + BigInteger.ONE, anclas) }

    @Test
    fun cadaUnoConSuRaiz() {
        rechaza { Tsa.verifica(token("accv.tsr"), huella, nonce, usertrust) }
        rechaza { Tsa.verifica(token("sectigo.tsr"), huella, nonce, accv) }
    }

    @Test
    fun alteradoNoVale() {
        // Se cambia un segundo de la hora dentro del TSTInfo: la firma ya no cuadra
        val t = token("accv.tsr")
        val firmado = Der.lee(t).hijos()[1].hijos()[0].hijos()
        val tst = firmado[2].hijos()[1].hijos()[0].valor
        val hora = Der.lee(tst).hijos()[4].valor
        val donde = indexOf(t, hora)
        assertTrue(donde > 0)
        val cambiado = t.copyOf().also { it[donde + 13] = (it[donde + 13] + 1).toByte() }
        rechaza { Tsa.verifica(cambiado, huella, nonce, anclas) }
    }

    private fun indexOf(a: ByteArray, b: ByteArray): Int =
        (0..a.size - b.size).firstOrNull { i -> b.indices.all { a[i + it] == b[it] } } ?: -1
}
