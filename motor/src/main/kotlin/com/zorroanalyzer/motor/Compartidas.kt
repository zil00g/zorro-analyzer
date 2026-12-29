/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.motor

// IPs que comparten miles de webs a la vez. Echap trae algunas como C2 porque el servidor del
// stalkerware estaba detrás en ese momento, pero la misma IP sirve hoy a webs normales (se vio
// con aleteia.org y tres IPs de iKeyMonitor). Una IP de estas no prueba nada: no cuenta como C2.
// Rangos publicados por Cloudflare en https://www.cloudflare.com/ips-v4
object Compartidas {
    private val RANGOS = listOf(
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
        "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
        "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    ).map { r ->
        val (ip, bits) = r.split('/')
        val mascara = if (bits.toInt() == 0) 0L else (0xffffffffL shl (32 - bits.toInt())) and 0xffffffffL
        (numero(ip)!! and mascara) to mascara
    }

    fun es(ip: String): Boolean {
        val n = numero(ip.trim()) ?: return false
        return RANGOS.any { (red, mascara) -> n and mascara == red }
    }

    private fun numero(ip: String): Long? {
        val p = ip.split('.')
        if (p.size != 4) return null
        return p.fold(0L) { a, s -> (a shl 8) or (s.toIntOrNull()?.takeIf { it in 0..255 } ?: return null).toLong() }
    }
}
