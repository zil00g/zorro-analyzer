/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.motor

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

// La lista propia de control parental que va en datos-propios/propios
class PropiasTest {
    private val propias = Echap.familias(File(System.getProperty("zorro.propios"), "control-parental.yaml").readText(), Tipo.VIGILANCIA)

    @Test
    fun leeLasDieciocho() {
        assertEquals(18, propias.size)
        assertTrue(propias.all { it.tipo == Tipo.VIGILANCIA && it.paquetes.size == 1 })
        assertEquals(18, propias.map { it.paquetes.single() }.toSet().size)
    }

    @Test
    fun noRepiteNadaDeEchap() {
        val echap = EchapTest.firmasReales().familias.flatMap { it.paquetes }.toSet()
        assertTrue(propias.flatMap { it.paquetes }.none { it in echap })
    }

    @Test
    fun saleComoControlParentalTildado() {
        val todas = EchapTest.firmasReales().let { Firmas(it.formato, it.fecha, it.origen, it.familias + propias, it.muestras) }
        val ev = Evaluacion(Indice(todas))
        val h = ev.evalua(Ficha("com.omrup.cell.tracker", "GirlFriend Cell Tracker", sistema = false, deTienda = false))!!
        assertEquals(Bloque.CONTROL_PARENTAL, h.bloque)
        assertTrue(h.bloque.tildada)
    }
}
