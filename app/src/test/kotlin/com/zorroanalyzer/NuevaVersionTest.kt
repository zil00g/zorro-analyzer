/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NuevaVersionTest {
    @Test
    fun comparaNumeroANumero() {
        assertTrue(NuevaVersion.mayor("7.2", "7.1"))
        assertTrue(NuevaVersion.mayor("7.10", "7.9"))
        assertTrue(NuevaVersion.mayor("8", "7.9.9"))
        assertTrue(NuevaVersion.mayor("7.1.1", "7.1"))
        assertFalse(NuevaVersion.mayor("7.1", "7.1"))
        assertFalse(NuevaVersion.mayor("7.1.0", "7.1"))
        assertFalse(NuevaVersion.mayor("7.0", "7.1"))
    }

    // Mientras no haya repositorio no se conecta a ningún sitio
    @Test
    fun sinRepositorioNoSeConecta() {
        assertEquals("", NuevaVersion.REPO)
        assertEquals(NuevaVersion.Resultado.SinPublicar, NuevaVersion.busca("7.1"))
    }
}
