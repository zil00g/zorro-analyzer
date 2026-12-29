/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

// Los cinco idiomas tienen que decir lo mismo: mismas claves y mismos huecos %1$s, %2$d...
class IdiomasTest {
    private val res = File("src/main/res")
    private val idiomas = listOf("values", "values-es", "values-pt", "values-fr", "values-hr")

    private fun textos(carpeta: String): Map<String, String> {
        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(File(res, "$carpeta/strings.xml"))
        val r = LinkedHashMap<String, String>()
        val nodos = doc.documentElement.childNodes
        for (i in 0 until nodos.length) {
            val n = nodos.item(i) as? org.w3c.dom.Element ?: continue
            if (n.getAttribute("translatable") == "false") continue
            r[n.tagName + ":" + n.getAttribute("name")] = n.textContent
        }
        return r
    }

    private fun huecos(t: String) = Regex("%\\d\\$[sd]").findAll(t).map { it.value }.toSortedSet()

    @Test
    fun mismasClaves() {
        val base = textos("values").keys
        idiomas.drop(1).forEach { assertEquals("claves de $it", base, textos(it).keys) }
    }

    @Test
    fun mismosHuecos() {
        val base = textos("values")
        idiomas.drop(1).forEach { carpeta ->
            textos(carpeta).forEach { (k, t) -> assertEquals("$carpeta $k", huecos(base.getValue(k)), huecos(t)) }
        }
    }

    @Test
    fun nadaVacio() {
        idiomas.forEach { c -> textos(c).forEach { (k, t) -> assertTrue("$c $k vacío", t.isNotBlank()) } }
    }
}
