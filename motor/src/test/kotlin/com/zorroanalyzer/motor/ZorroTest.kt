/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.motor

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import java.io.File

// El formato de los módulos .zorro con los ficheros reales de Echap
class ZorroTest {
    private val echap = Zorro.desdeCarpeta("echap", File(System.getProperty("zorro.echap")))
    private val bytes = Zorro.escribe(echap)

    @Test
    fun saleIgualQueEntra() {
        val m = Zorro.lee(bytes)
        assertEquals("echap", m.nombre)
        assertEquals(File(System.getProperty("zorro.echap"), "commit.txt").readText().trim(), m.version)
        assertEquals(echap.ficheros.keys, m.ficheros.keys)
        echap.ficheros.forEach { (n, d) -> assertArrayEquals(n, d, m.ficheros[n]) }
    }

    // Lo que hizo saltar a ClamAV no puede verse dentro
    @Test
    fun noSeVeNadaEnClaro() {
        val texto = String(bytes, Charsets.ISO_8859_1)
        listOf("xnspy", "copy9", "thetruthspy", "rule ").forEach { assertFalse(it, texto.contains(it, ignoreCase = true)) }
        assertFalse(bytes[6] == 0x1f.toByte() && bytes[7] == 0x8b.toByte())
    }

    @Test
    fun unByteCambiadoSeRechaza() {
        listOf(10, bytes.size / 2, bytes.size - 40, bytes.size - 1).forEach { p ->
            val malo = bytes.copyOf().also { it[p] = (it[p].toInt() xor 1).toByte() }
            assertEquals("posición $p", "Roto", runCatching { Zorro.lee(malo) }.exceptionOrNull()?.javaClass?.simpleName)
        }
    }

    @Test
    fun loQueNoEsUnModuloSeRechaza() {
        listOf(ByteArray(0), "ZORRO".toByteArray(), File(System.getProperty("zorro.echap"), "ioc.yaml").readBytes()).forEach {
            assertEquals("Roto", runCatching { Zorro.lee(it) }.exceptionOrNull()?.javaClass?.simpleName)
        }
    }

    // La misma fuente da siempre el mismo módulo, para que la compilación sea reproducible
    @Test
    fun mismaFuenteMismoModulo() {
        assertArrayEquals(bytes, Zorro.escribe(Zorro.desdeCarpeta("echap", File(System.getProperty("zorro.echap")))))
    }
}
