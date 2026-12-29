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

// Con los ficheros originales de Trails que van en datos-trails/trails
class TrailsTest {
    private val trails = Trails.familias(textosReales())

    @Test
    fun leeLasSieteFamilias() {
        assertEquals(Trails.FICHEROS.values.toList(), trails.map { it.nombre })
        assertTrue(trails.all { it.tipo == Tipo.RAT })
        // SpyNote es con mucho la más grande
        assertTrue(trails.first { it.nombre == "SpyNote" }.c2.dominios.size > 500)
        assertTrue(trails.first { it.nombre == "SpyNote" }.alias.any { it.equals("spymax", ignoreCase = true) })
    }

    @Test
    fun soloDominiosSinIpsNiRutas() {
        val texto = """
            # Aliases: uno, dos
            # Reference: https://ejemplo.org/x
            1.2.3.4
            5.6.7.8:2222
            http://9.9.9.9/panel.php
            /nhsave.apk
            control.ddns.net
            https://Malo.Example.com:8080/a/b
            ultimo.duckdns.org.
        """.trimIndent()
        assertEquals(listOf("control.ddns.net", "malo.example.com", "ultimo.duckdns.org"), Trails.dominios(texto))
    }

    @Test
    fun ningunDominioPadreSuelto() {
        val padres = setOf("ddns.net", "duckdns.org", "no-ip.org", "no-ip.biz", "hopto.org", "ngrok.io", "github.io", "pages.dev")
        trails.forEach { f -> assertTrue(f.nombre, f.c2.dominios.none { it in padres }) }
    }

    @Test
    fun unaConexionASuServidorEsStalkerware() {
        val indice = Indice(Firmas(1, "", "", trails, emptyMap()))
        val dominio = trails.first { it.nombre == "AhMyth" }.c2.dominios.first()
        val ev = Evaluacion(indice)
        val h = ev.evalua(Ficha("com.raro", "Raro", sistema = false), listOf(Contacto("com.raro", dominio)))!!
        assertEquals(Bloque.STALKERWARE, h.bloque)
        assertTrue(h.bloque.tildada)
        assertEquals(Tipo.RAT, h.familias.single().tipo)
    }

    @Test
    fun faltaUnFicheroSeRechaza() {
        val incompleto = textosReales() - "android_spynote.txt"
        try {
            Trails.familias(incompleto)
            throw AssertionError("tenía que rechazarlo")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("spynote"))
        }
    }

    companion object {
        private val dir = File(System.getProperty("zorro.trails"))

        fun textosReales(): Map<String, String> = Trails.FICHEROS.keys.associateWith { File(dir, it).readText() }
    }
}
