/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer

import com.zorroanalyzer.automatica.Clave
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.util.Date

// El certificado con el que Zorro se presenta a la depuración inalámbrica
class ClaveTest {
    @Test
    fun certificadoValido() {
        val par = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val c = Clave.certificado(par.public.encoded, par.private)
        // Firmado por su propia clave, con su nombre y válido ahora y no dentro de dos días
        c.verify(par.public)
        assertEquals(par.public, c.publicKey)
        assertEquals("CN=Zorro Analyzer", c.subjectX500Principal.name)
        assertEquals(3, c.version)
        c.checkValidity()
        assertTrue(runCatching { c.checkValidity(Date(System.currentTimeMillis() + 2 * 86_400_000L)) }.isFailure)
    }
}
