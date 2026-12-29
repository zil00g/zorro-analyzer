/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Los datos que lee este fichero no son GPL: son de Maltrail Trails, bajo la Maltrail Trails
 * Community Data License, y se usan con permiso escrito de sus autores. Ver datos-trails/trails.
 */

package com.zorroanalyzer.motor

// Los programas espía de control remoto (RAT) que se usan para espiar a la pareja, sacados de
// Maltrail Trails (github.com/stamparm/trails). Solo estos siete: se consiguen gratis o baratos y
// los instala a mano cualquiera. Fuera quedan los troyanos bancarios, el espionaje de estado y los
// antiguos, cuyos dominios llevan años caducados y hoy pueden ser de cualquiera.
object Trails {
    // Fichero de Trails y nombre con el que sale en el informe
    val FICHEROS = linkedMapOf(
        "android_spynote.txt" to "SpyNote",
        "android_craxrat.txt" to "CraxRAT",
        "android_ahmythrat.txt" to "AhMyth",
        "android_xploitspy.txt" to "XploitSpy",
        "android_androrat.txt" to "AndroRAT",
        "android_rafelrat.txt" to "Rafel RAT",
        "android_ghostspy.txt" to "GhostSpy",
    )

    // [textos]: nombre del fichero -> contenido, tal como viene de Trails
    fun familias(textos: Map<String, String>): List<Familia> = FICHEROS.map { (fichero, nombre) ->
        val texto = textos[fichero] ?: throw IllegalArgumentException("falta $fichero")
        Familia(nombre = nombre, tipo = Tipo.RAT, alias = alias(texto), c2 = C2(dominios = dominios(texto)))
    }

    // Solo los dominios. Las IP de estos servidores cambian de dueño cada poco y Trails guarda las
    // de años: una vieja puede ser hoy de una web cualquiera. Un subdominio que eligió el agresor,
    // como algo.ddns.net, no tiene ese problema.
    fun dominios(texto: String): List<String> = texto.lineSequence()
        .map { it.trim() }
        .filter { it.isNotEmpty() && !it.startsWith("#") && !it.startsWith("/") }
        .map { it.substringAfter("://").substringBefore('/').substringBefore(':').trimEnd('.').lowercase() }
        .filter { DOMINIO.matches(it) && !IP.matches(it) }
        .distinct()
        .toList()

    private fun alias(texto: String): List<String> = texto.lineSequence()
        .firstOrNull { it.startsWith("# Aliases:") }
        ?.substringAfter(':')?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }
        .orEmpty()

    private val DOMINIO = Regex("[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+")
    private val IP = Regex("\\d{1,3}(\\.\\d{1,3}){3}")
}
