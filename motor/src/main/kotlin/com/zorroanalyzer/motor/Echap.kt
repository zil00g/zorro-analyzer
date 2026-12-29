/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.motor

// Convierte los ficheros originales de AssoEchap/stalkerware-indicators (CC-BY 4.0) en las firmas
// de Zorro. Lee justo el formato que usa Echap: una lista de familias con claves que son texto o
// listas, y dentro de c2 las IPs y los dominios. No es un lector de YAML general.
object Echap {

    class Fuentes(val ioc: String, val watchware: String, val muestras: String, val fecha: String)

    fun firmas(f: Fuentes): Firmas {
        val familias = familias(f.ioc, Tipo.STALKERWARE) + familias(f.watchware, Tipo.VIGILANCIA)
        val separadas = separaDobles(familias)
        return Firmas(Firmas.FORMATO, f.fecha, ORIGEN, separadas, muestras(f.muestras, separadas))
    }

    // Una familia tal como viene, con sus listas por clave
    private class Bruta {
        val texto = HashMap<String, String>()
        val listas = HashMap<String, MutableList<String>>()
        fun lista(k: String) = listas.getOrPut(k) { mutableListOf() }
    }

    private val CLAVE = Regex("^( *)([a-z0-9_]+) *: *(.*)$")
    private val ELEMENTO = Regex("^ *- +(.*)$")

    fun familias(yaml: String, tipo: Tipo): List<Familia> {
        val brutas = mutableListOf<Bruta>()
        var actual: Bruta? = null
        var clave = ""
        for (linea0 in yaml.lines()) {
            val linea = sinComentario(linea0).trimEnd()
            if (linea.isBlank()) continue
            if (linea.startsWith("- ")) {
                // Empieza una familia: "- name: X" o "- name : X"
                actual = Bruta().also { brutas += it }
                clave = ""
                CLAVE.find(linea.substring(2))?.let { m -> actual.texto[m.groupValues[2]] = limpia(m.groupValues[3]) }
                continue
            }
            val b = actual ?: continue
            val k = CLAVE.find(linea)
            if (k != null) {
                val sangria = k.groupValues[1].length
                val nombre = k.groupValues[2]
                val valor = limpia(k.groupValues[3])
                // Dentro de c2 vienen "ips" o, en alguna familia, "ip"
                clave = if (sangria > 2 && clave.startsWith("c2")) "c2." + (if (nombre == "ip") "ips" else nombre) else nombre
                if (valor.isNotEmpty()) {
                    if (valor.startsWith("[")) b.lista(clave) += valor.trim('[', ']').split(',').map(::limpia).filter { it.isNotEmpty() }
                    else b.texto[clave] = valor
                }
                continue
            }
            ELEMENTO.find(linea)?.let { m -> limpia(m.groupValues[1]).takeIf { it.isNotEmpty() }?.let { b.lista(clave) += it } }
        }
        return brutas.mapNotNull { b ->
            val nombre = b.texto["name"] ?: return@mapNotNull null
            Familia(
                nombre = nombre,
                tipo = tipo,
                alias = b.lista("names").distinct().filter { it != nombre },
                paquetes = b.lista("packages").distinct().sorted(),
                certificados = b.lista("certificates").map { Indice.huella(it) }.filter { HEX40.matches(it) }.distinct().sorted(),
                c2 = C2(
                    dominios = b.lista("c2.domains").map(Indice::dominio).map { it.removePrefix("*.") }.distinct().sorted(),
                    ips = b.lista("c2.ips").filter { IPV4.matches(it) }.distinct().sorted(),
                ),
                webs = b.lista("websites").map(Indice::dominio).map { it.removePrefix("*.") }.distinct().sorted(),
            )
        }
    }

    // Algunas familias están en las dos listas: la app oculta es stalkerware y la de los padres,
    // vigilancia. Lo que Echap pone en vigilancia se quita de la ficha de stalkerware, si no la app
    // de un padre saldría como stalkerware en su propio teléfono. Las dos siguen siendo maliciosas.
    private fun separaDobles(familias: List<Familia>): List<Familia> {
        val vigilancia = familias.filter { it.tipo == Tipo.VIGILANCIA }.associateBy { it.nombre }
        return familias.map { f ->
            val v = vigilancia[f.nombre]
            if (f.tipo != Tipo.STALKERWARE || v == null) f
            else Familia(f.nombre, f.tipo, f.alias, f.paquetes - v.paquetes.toSet(), f.certificados - v.certificados.toSet(), f.c2, f.webs)
        }
    }

    // samples.csv: SHA256, paquete, certificado, versión, familia. Se asigna por nombre de familia,
    // por alias o por paquete, y si hay dos con el mismo nombre decide el paquete.
    private fun muestras(csv: String, familias: List<Familia>): Map<String, Int> {
        val r = sortedMapOf<String, Int>()
        csv.lines().drop(1).forEach { linea ->
            val c = linea.split(',')
            if (c.size < 5) return@forEach
            val hash = c[0].trim().lowercase()
            if (!HEX64.matches(hash)) return@forEach
            deQuien(familias, c[4].trim(), c[1].trim())?.let { r[hash] = it }
        }
        return r
    }

    private fun deQuien(familias: List<Familia>, nombre: String, paquete: String): Int? {
        var candidatas = familias.indices.filter { familias[it].nombre == nombre }
        if (candidatas.isEmpty()) candidatas = familias.indices.filter { nombre in familias[it].alias }
        if (candidatas.isEmpty()) candidatas = familias.indices.filter { paquete in familias[it].paquetes }
        if (candidatas.isEmpty()) return null
        return candidatas.firstOrNull { paquete in familias[it].paquetes }
            ?: candidatas.firstOrNull { familias[it].tipo == Tipo.STALKERWARE }
            ?: candidatas.first()
    }

    // "valor  # comentario" -> "valor". Un # pegado al texto no es comentario.
    private fun sinComentario(l: String): String {
        val i = l.indexOf(" #")
        return if (i >= 0) l.substring(0, i) else l
    }

    private fun limpia(v: String) = v.trim().trim('"', '\'').trim()

    const val ORIGEN = "AssoEchap/stalkerware-indicators, CC-BY 4.0"
    private val HEX40 = Regex("^[0-9A-F]{40}$")
    private val HEX64 = Regex("^[0-9a-f]{64}$")
    private val IPV4 = Regex("^((25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1?\\d?\\d)$")
}
