/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.informe

import java.security.cert.X509Certificate

// Lo que dice la atestación de Android sobre la clave y el teléfono. Va en una extensión del
// certificado de la clave (1.3.6.1.4.1.11129.2.1.17) y la firma el propio chip.
class Atestacion(
    val nivel: Nivel,
    val arranque: Arranque?,
    val bloqueado: Boolean?,
) {
    enum class Nivel { SOFTWARE, TEE, STRONGBOX }
    enum class Arranque { VERIFICADO, FIRMADO_POR_EL_USUARIO, SIN_VERIFICAR, FALLIDO }

    companion object {
        private const val OID = "1.3.6.1.4.1.11129.2.1.17"
        private val RAIZ_DE_CONFIANZA = largo(704)

        // Las etiquetas de contexto grandes, tal como las devuelve Der.lee
        private fun largo(n: Int) = (0xa0 shl 24) or n

        // null si el certificado no trae atestación (algún teléfono no la admite)
        fun de(c: X509Certificate): Atestacion? = runCatching {
            val ext = c.getExtensionValue(OID) ?: return null
            val d = Der.lee(Der.lee(ext).valor).hijos()
            val nivel = Nivel.entries[d[1].entero().toInt().coerceIn(0, 2)]
            val listas = d[6].hijos() + d[7].hijos()
            val raiz = listas.firstOrNull { it.etiqueta == RAIZ_DE_CONFIANZA }?.hijos()?.firstOrNull()?.hijos()
            val arranque = raiz?.getOrNull(2)?.entero()?.toInt()?.let { Arranque.entries.getOrNull(it) }
            val bloqueado = raiz?.getOrNull(1)?.valor?.firstOrNull()?.let { it.toInt() != 0 }
            Atestacion(nivel, arranque, bloqueado)
        }.getOrNull()
    }
}
