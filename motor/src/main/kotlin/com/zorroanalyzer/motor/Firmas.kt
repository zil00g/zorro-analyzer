/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.motor

// Las firmas en uso: las familias de todas las fuentes y las muestras conocidas
class Firmas(
    val formato: Int,
    val fecha: String,
    val origen: String,
    val familias: List<Familia>,
    // SHA-256 del APK -> posición de su familia en [familias]
    val muestras: Map<String, Int>,
) {
    companion object {
        const val FORMATO = 1
    }
}

class Familia(
    val nombre: String,
    val tipo: Tipo,
    val alias: List<String> = emptyList(),
    val paquetes: List<String> = emptyList(),
    // SHA-1 del certificado de firma, en mayúsculas y sin dos puntos
    val certificados: List<String> = emptyList(),
    val c2: C2 = C2(),
    val webs: List<String> = emptyList(),
)

class C2(
    val dominios: List<String> = emptyList(),
    val ips: List<String> = emptyList(),
)

// Todas se tratan como maliciosas. El tipo solo sirve para explicar qué es cada una.
enum class Tipo {
    STALKERWARE,
    VIGILANCIA,
    // Programa espía de control remoto, de Maltrail Trails
    RAT,
}
