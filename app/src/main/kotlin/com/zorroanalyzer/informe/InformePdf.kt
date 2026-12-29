/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.informe

import android.content.Context
import android.os.Build
import android.provider.Settings
import com.zorroanalyzer.Caso
import com.zorroanalyzer.Fase
import com.zorroanalyzer.Lector
import com.zorroanalyzer.Paso
import com.zorroanalyzer.R
import com.zorroanalyzer.motor.Bloque
import com.zorroanalyzer.ui.Textos
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

// El informe del caso en PDF, firmado con una clave del chip del teléfono. Todo lo que dice sale
// del análisis, del propio teléfono o de la hora oficial; nada se rellena a mano.
object InformePdf {

    // Diferencia que se admite entre la hora por NTP y la de la autoridad de sellado
    private const val DESFASE_MAXIMO = 2 * 60 * 1000L

    // Las raíces de las autoridades de sellado, que van dentro de la app
    fun anclas(ctx: Context) = Tsa.certificados(listOf(R.raw.tsa_accvraiz1, R.raw.tsa_usertrust_rsa).map { id ->
        ctx.resources.openRawResource(id).use { it.readBytes() }
    })

    fun genera(ctx: Context, caso: Caso): ByteArray {
        val anclas = anclas(ctx)
        // La hora por NTP no va firmada y quien controle la red podría cambiarla. Se contrasta con la
        // de una autoridad de sellado, que sí lo va: si no cuadran, no se da por hora oficial.
        val hora = Ntp.pregunta()?.let { h ->
            val sello = Tsa.sella(ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }, anclas)
            h.takeIf { sello == null || kotlin.math.abs(sello.unixMs - h.unixMs) <= DESFASE_MAXIMO }
        }
        val clave = ClaveDelChip.nueva(caso.id.toByteArray())
        try {
            val sinFirmar = maqueta(ctx, caso, hora, clave).pdf()
            val momento = hora?.unixMs ?: System.currentTimeMillis()
            return FirmaPdf.firma(sinFirmar, momento, ctx.getString(R.string.pdf_titulo)) { datos ->
                Cms.firma(datos, clave, momento) { Tsa.sella(it, anclas) }.first
            }
        } finally {
            clave.borra()
        }
    }

    private fun maqueta(ctx: Context, caso: Caso, hora: HoraOficial?, clave: ClaveDelChip): Maqueta {
        val m = Maqueta(ctx) { n, de -> ctx.getString(R.string.pdf_pagina, caso.id, n, de) }
        fun s(id: Int) = ctx.getString(id)
        m.titulo(s(R.string.pdf_titulo))
        m.campo(s(R.string.campo_caso), caso.id)

        m.apartado(s(R.string.pdf_s_hora))
        if (hora != null) {
            m.campo(s(R.string.pdf_hora_oficial), dosZonas(hora.unixMs))
            m.campo("", ctx.getString(R.string.pdf_hora_fuente, hora.servidor, hora.estrato))
            m.campo(s(R.string.pdf_hora_unix), (hora.unixMs / 1000).toString())
            m.campo(s(R.string.pdf_hora_telefono), dosZonas(hora.unixMs + hora.desfaseMs))
            m.campo(s(R.string.pdf_desfase), "%+d ms".format(hora.desfaseMs))
        } else {
            m.campo(s(R.string.pdf_hora_telefono), dosZonas(System.currentTimeMillis()))
            m.campo(s(R.string.pdf_hora_unix), (System.currentTimeMillis() / 1000).toString())
            m.parrafo(s(R.string.pdf_sin_hora), color = Maqueta.AMBAR)
        }
        m.campo(s(R.string.campo_duracion), ctx.getString(R.string.segundos, ((caso.fin - caso.inicio) / 1000).toInt()))

        m.apartado(s(R.string.pdf_s_dispositivo))
        m.campo(s(R.string.pdf_fabricante), Build.MANUFACTURER)
        m.campo(s(R.string.pdf_marca), Build.BRAND)
        m.campo(s(R.string.pdf_modelo), Build.MODEL)
        Settings.Global.getString(ctx.contentResolver, Settings.Global.DEVICE_NAME)?.let { m.campo(s(R.string.pdf_nombre), it) }
        m.campo(s(R.string.pdf_producto), "${Build.PRODUCT} (${Build.DEVICE})")
        m.campo(s(R.string.campo_android), caso.android)
        m.campo(s(R.string.pdf_parche), Build.VERSION.SECURITY_PATCH)
        m.campo(s(R.string.pdf_compilacion), Build.FINGERPRINT)

        m.apartado(s(R.string.pdf_s_chip))
        val a = Atestacion.de(clave.cadena.first())
        if (a != null) {
            m.campo(s(R.string.pdf_nivel), s(when (a.nivel) {
                Atestacion.Nivel.STRONGBOX -> R.string.pdf_nivel_strongbox
                Atestacion.Nivel.TEE -> R.string.pdf_nivel_tee
                Atestacion.Nivel.SOFTWARE -> R.string.pdf_nivel_software
            }))
            a.arranque?.let { m.campo(s(R.string.pdf_arranque), s(arrayOf(R.string.pdf_arranque_0, R.string.pdf_arranque_1, R.string.pdf_arranque_2, R.string.pdf_arranque_3)[it.ordinal])) }
            a.bloqueado?.let { m.campo(s(R.string.pdf_cargador), s(if (it) R.string.pdf_cargador_si else R.string.pdf_cargador_no)) }
        } else {
            m.parrafo(s(R.string.pdf_sin_atestacion), color = Maqueta.AMBAR)
        }
        val huella = MessageDigest.getInstance("SHA-256").digest(clave.cadena.first().publicKey.encoded)
        m.campo(s(R.string.pdf_huella), Lector.hex(huella).chunked(4).joinToString(" "))

        m.apartado(s(R.string.inicio_base))
        m.campo(s(R.string.campo_base), caso.firmas)
        m.campo("", ctx.getString(R.string.pdf_base_origen, caso.commit.substringBefore(' ').take(12)))
        if (caso.commitTrails.isNotEmpty()) {
            m.campo("", ctx.getString(R.string.pdf_base_origen_trails, caso.commitTrails.substringBefore(' ').take(12)))
        }

        m.apartado(s(R.string.pdf_s_fases))
        Fase.entries.forEach { f ->
            val p = caso.pasos[f]
            val estado = when (p) {
                is Paso.Hecha -> "✓"
                is Paso.Omitida -> "– " + s(p.motivo)
                else -> "·"
            }
            m.campo(s(f.texto), estado)
        }

        val inf = caso.informe
        val huecos = Textos.sinAnalizar(ctx, caso)
        val conclusion = Textos.conclusion(caso, huecos)
        val color = when (conclusion.nivel) {
            Textos.Nivel.ROJO -> Maqueta.ROJO
            Textos.Nivel.AMBAR -> Maqueta.AMBAR
            Textos.Nivel.VERDE -> Maqueta.VERDE
        }
        m.apartado(s(R.string.pdf_s_resultado), color)
        m.parrafo(s(conclusion.texto), tam = 10f, peso = 600, color = color)
        if (!conclusion.algo) m.parrafo(ctx.getString(R.string.limpio_detalle, caso.apps))
        if (huecos.isNotEmpty()) {
            m.espacio(4f)
            m.parrafo(s(R.string.bloque_sin_analizar), tam = 9.5f, peso = 600, color = Maqueta.AMBAR)
            huecos.forEach { m.parrafo("· $it", sangria = 8f) }
            m.parrafo(s(R.string.sin_analizar_repetir), sangria = 8f)
        }

        Bloque.entries.forEach { b ->
            inf.hallazgos.filter { it.bloque == b }.forEach { h ->
                val f = h.ficha
                m.espacio(4f)
                m.parrafo("${s(Textos.rotulo(b))} · ${f.nombre}", tam = 9.5f, peso = 600)
                m.campo(s(R.string.pdf_paquete), f.paquete)
                f.instalada?.let { m.campo(s(R.string.pdf_instalada), Textos.fecha(it) + (f.instaladaDesde?.let { d -> " · " + ctx.getString(R.string.instalada_desde, Textos.nombreDe(ctx, d)) } ?: "")) }
                f.certificados.forEach { m.campo(s(R.string.pdf_certificados), it) }
                f.sha256?.let { m.campo(s(R.string.pdf_sha256), it) }
                Textos.lee(ctx, h.lee)?.let { m.parrafo(it, sangria = 8f, peso = 600) }
                h.motivos.forEach { m.parrafo("· " + Textos.motivo(ctx, it), sangria = 8f) }
            }
        }
        inf.instaladores.forEach { h ->
            m.espacio(4f)
            m.parrafo("${s(R.string.bloque_instaladores)} · ${h.instalador.ruta.substringAfterLast('/')}", tam = 9.5f, peso = 600)
            m.campo(s(R.string.pdf_ruta), h.instalador.ruta)
            h.instalador.sha256?.let { m.campo(s(R.string.pdf_sha256), it) }
            h.motivos.forEach { m.parrafo("· " + Textos.motivo(ctx, it), sangria = 8f) }
        }
        inf.redSinDueno.forEach { h ->
            m.espacio(4f)
            m.parrafo("${s(R.string.bloque_red)} · ${h.contacto.destino}", tam = 9.5f, peso = 600)
            m.parrafo(ctx.getString(R.string.red_veces, h.contacto.veces), sangria = 8f)
            h.motivos.forEach { m.parrafo("· " + Textos.motivo(ctx, it), sangria = 8f) }
        }
        inf.carpetas.forEach { c ->
            m.espacio(4f)
            m.parrafo("${s(R.string.bloque_carpetas)} · ${c.ruta}", tam = 9.5f, peso = 600)
            m.parrafo(ctx.getString(R.string.carpeta_detalle, c.ficheros, c.grabaciones, c.imagenes, c.basesDeDatos), sangria = 8f)
        }
        if (caso.enOtroEspacio.isNotEmpty()) {
            m.apartado(s(R.string.bloque_espacios), Maqueta.AMBAR)
            caso.enOtroEspacio.forEach { m.campo(it.nombre, it.paquete) }
        }
        if (caso.avisos.isNotEmpty()) {
            m.apartado(s(R.string.bloque_avisos))
            caso.avisos.forEach { m.parrafo("· " + Textos.aviso(ctx, it)) }
        }

        m.apartado(s(R.string.pdf_s_firma))
        val enHardware = a != null && a.nivel != Atestacion.Nivel.SOFTWARE
        m.parrafo(s(if (enHardware) R.string.pdf_firma_1 else R.string.pdf_firma_1_software))
        m.parrafo(s(R.string.pdf_firma_2))
        m.parrafo(s(R.string.pdf_firma_3))
        return m
    }

    // "02/12/2026 23:54:59 CET · 22:54:59 UTC"
    private fun dosZonas(ms: Long): String {
        val local = SimpleDateFormat("dd/MM/yyyy HH:mm:ss z", Locale.ROOT).format(Date(ms))
        val utc = SimpleDateFormat("HH:mm:ss 'UTC'", Locale.ROOT).apply { timeZone = TimeZone.getTimeZone("UTC") }.format(Date(ms))
        return "$local · $utc"
    }
}
