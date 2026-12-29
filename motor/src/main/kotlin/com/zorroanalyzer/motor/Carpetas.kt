/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.motor

// Cuándo una carpeta oculta del almacenamiento compartido merece salir en el informe.
// Muchas apps normales crean carpetas que empiezan por punto, así que no basta con eso:
// tiene que guardar lo que guarda un programa de espionaje y no ser de las conocidas.
object Carpetas {
    private const val DIA = 24L * 60 * 60 * 1000

    // Las que crean Android, las galerías y las apps de mensajería más comunes
    private val normales = listOf(
        Regex("(^|/)DCIM/\\.thumbnails(/|$)", RegexOption.IGNORE_CASE),
        Regex("(^|/)\\.thumbnails(/|$)", RegexOption.IGNORE_CASE),
        Regex("(^|/)\\.trash", RegexOption.IGNORE_CASE),
        Regex("(^|/)\\.trashed-", RegexOption.IGNORE_CASE),
        Regex("(^|/)\\.pending-", RegexOption.IGNORE_CASE),
        Regex("(^|/)\\.globalTrash(/|$)", RegexOption.IGNORE_CASE),
        Regex("(^|/)Android/(data|obb|media)/", RegexOption.IGNORE_CASE),
        Regex("(^|/)WhatsApp/(Media/)?\\.(Statuses|Shared|Links|trash)", RegexOption.IGNORE_CASE),
        Regex("(^|/)Telegram/\\.(tmp|cache)", RegexOption.IGNORE_CASE),
    )

    fun normal(ruta: String) = normales.any { it.containsMatchIn(ruta) }

    fun sospechosa(c: Carpeta): Boolean {
        if (normal(c.ruta)) return false
        val espionaje = c.grabaciones + c.imagenes + c.basesDeDatos
        val reciente = c.hace <= 7 * DIA
        return when {
            // Grabaciones escondidas: lo más típico de quien escucha llamadas o el ambiente
            c.grabaciones >= 3 -> true
            // Mucho material y además escondido a propósito de la galería
            c.conNomedia && espionaje >= 10 -> true
            reciente && espionaje >= 20 -> true
            else -> false
        }
    }
}
