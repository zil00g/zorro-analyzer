/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.zorroanalyzer.motor.Informe
import com.zorroanalyzer.ui.Textos
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

// Un informe limpio solo puede decir "limpio" si se miró todo. Lo que se quedó sin mirar se cuenta.
@RunWith(AndroidJUnit4::class)
class CoberturaTest {
    private val ctx = InstrumentationRegistry.getInstrumentation().targetContext

    private fun caso(
        pasos: Map<Fase, Paso> = Fase.entries.associateWith { Paso.Hecha() },
        sinUso: Boolean = false,
        red: Int? = 600,
    ) = Caso(
        "ZA-prueba", 0, 1000, "x", "x", "x", 10, Informe(emptyList(), emptyList(), emptyList()),
        emptyList(), emptyList(), pasos, "x", sinAccesoDeUso = sinUso, redCapturada = red, redPrevista = 600,
    )

    @Test
    fun todoAnalizadoNoTieneHuecos() {
        assertTrue(Textos.sinAnalizar(ctx, caso()).isEmpty())
    }

    @Test
    fun sinBaseNuevaNoEsUnHueco() {
        val pasos = Fase.entries.associateWith { Paso.Hecha() } + (Fase.BASE to Paso.Omitida(R.string.omitida_sin_conexion))
        assertTrue(Textos.sinAnalizar(ctx, caso(pasos)).isEmpty())
    }

    @Test
    fun cadaHuecoSeCuentaConSuMotivo() {
        val pasos = Fase.entries.associateWith { Paso.Hecha() } +
            (Fase.DIRECTORIOS to Paso.Omitida(R.string.omitida_sin_archivos)) +
            (Fase.RED to Paso.Omitida(R.string.omitida_siempre_activa)) +
            (Fase.YARA to Paso.Omitida(R.string.omitida_error))
        val h = Textos.sinAnalizar(ctx, caso(pasos, sinUso = true, red = null))
        assertEquals(4, h.size)
        assertTrue(h[1].contains(ctx.getString(R.string.omitida_sin_archivos).trimEnd('.')))
        assertTrue(h[2].contains(ctx.getString(R.string.omitida_siempre_activa).trimEnd('.')))
        assertEquals(ctx.getString(R.string.hueco_uso), h[3])
    }

    @Test
    fun capturaCortadaSeCuenta() {
        val h = Textos.sinAnalizar(ctx, caso(red = 21))
        assertEquals(1, h.size)
        assertTrue(h[0].contains(Textos.duracion(ctx, 21)))
        assertTrue(h[0].contains(Textos.duracion(ctx, 600)))
    }
}
