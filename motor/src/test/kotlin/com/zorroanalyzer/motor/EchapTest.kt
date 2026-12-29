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

class EchapTest {
    private val f = firmasReales()

    @Test
    fun todasLasFamilias() {
        assertEquals(149, f.familias.count { it.tipo == Tipo.STALKERWARE })
        assertEquals(27, f.familias.count { it.tipo == Tipo.VIGILANCIA })
    }

    @Test
    fun todasLasMuestrasConFamilia() {
        val lineas = File(dir, "samples.csv").readLines().drop(1).count { it.isNotBlank() }
        assertEquals(lineas, f.muestras.size)
    }

    @Test
    fun nombreConEspacioAntesDeLosDosPuntos() {
        // En ioc.yaml viene como "- name : jjspy"
        assertTrue(f.familias.any { it.nombre == "jjspy" })
    }

    @Test
    fun ipsBajoLaClaveIp() {
        // Dos familias ponen sus C2 en "ip" y no en "ips": no se pueden perder
        val yaml = File(dir, "ioc.yaml").readLines()
        val conIp = yaml.indices.filter { yaml[it].trim() == "ip:" }
        assertTrue(conIp.isNotEmpty())
        val primeraIp = yaml[conIp.first() + 1].trim().removePrefix("- ").trim()
        assertTrue("falta $primeraIp", f.familias.any { primeraIp in it.c2.ips })
    }

    @Test
    fun comentariosFueraDelDato() {
        // "- edlnc255s2q.s3.amazonaws.com  # edlnc255s2q.s3.amazonaws.com/databackup.apk"
        val todo = f.familias.flatMap { it.c2.dominios + it.webs }
        assertTrue(todo.none { '#' in it || ' ' in it })
        assertTrue("edlnc255s2q.s3.amazonaws.com" in todo)
    }

    @Test
    fun padresEHijosSeparados() {
        val hijo = f.familias.single { it.nombre == "FindMyKids" && it.tipo == Tipo.STALKERWARE }
        val padres = f.familias.single { it.nombre == "FindMyKids" && it.tipo == Tipo.VIGILANCIA }
        assertEquals(listOf("org.findmykids.child"), hijo.paquetes)
        assertEquals(listOf("org.findmykids.app"), padres.paquetes)
    }

    @Test
    fun formatosLimpios() {
        f.familias.forEach { fam ->
            fam.certificados.forEach { assertTrue(it, Regex("^[0-9A-F]{40}$").matches(it)) }
            (fam.c2.dominios + fam.webs).forEach { assertTrue(it, it == it.lowercase() && !it.startsWith("*.")) }
        }
    }

    companion object {
        private val dir = File(System.getProperty("zorro.echap"))

        fun firmasReales(): Firmas = Echap.firmas(
            Echap.Fuentes(
                ioc = File(dir, "ioc.yaml").readText(),
                watchware = File(dir, "watchware.yaml").readText(),
                muestras = File(dir, "samples.csv").readText(),
                fecha = File(dir, "commit.txt").readText().trim().substringAfter(' '),
            ),
        )
    }
}
