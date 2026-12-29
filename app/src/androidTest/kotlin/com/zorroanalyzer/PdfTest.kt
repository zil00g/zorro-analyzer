/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import android.util.Log
import com.zorroanalyzer.informe.Atestacion
import com.zorroanalyzer.informe.ClaveDelChip
import com.zorroanalyzer.informe.Cms
import com.zorroanalyzer.informe.FirmaPdf
import com.zorroanalyzer.informe.InformePdf
import com.zorroanalyzer.informe.Maqueta
import com.zorroanalyzer.informe.Ntp
import com.zorroanalyzer.informe.Sello
import com.zorroanalyzer.informe.Tsa
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

// Deja PDFs de prueba en la carpeta de la app para revisarlos con pdfsig en el ordenador
@RunWith(AndroidJUnit4::class)
class PdfTest {
    private val ctx = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun maquetaSinFirmar() {
        val m = Maqueta(ctx) { n, de -> "Caso prueba · página $n de $de" }
        m.titulo("Informe de prueba")
        repeat(60) { m.campo("Campo $it", "Valor largo de prueba número $it que tiene que partirse en varias líneas si no cabe") }
        File(ctx.getExternalFilesDir(null), "sin-firmar.pdf").writeBytes(m.pdf())
    }

    @Test
    fun firmadoConElChip() {
        val m = Maqueta(ctx) { n, de -> "Caso prueba · página $n de $de" }
        m.titulo("Informe de prueba firmado")
        m.campo("Prueba", "PDF firmado con una clave del chip")
        val hora = Ntp.pregunta()
        val momento = hora?.unixMs ?: System.currentTimeMillis()
        val clave = ClaveDelChip.nueva("ZA-PRUEBA".toByteArray())
        try {
            var sello: Sello? = null
            val pdf = FirmaPdf.firma(m.pdf(), momento, "Informe de prueba") { datos ->
                Cms.firma(datos, clave, momento) { Tsa.sella(it, InformePdf.anclas(ctx)) }.also { sello = it.second }.first
            }
            File(ctx.getExternalFilesDir(null), "firmado.pdf").writeBytes(pdf)
            val a = Atestacion.de(clave.cadena.first())
            Log.i("ZorroPrueba", "hora=${hora?.servidor} sello=${sello?.autoridad} nivel=${a?.nivel} arranque=${a?.arranque} " +
                "bloqueado=${a?.bloqueado} cadena=${clave.cadena.size}")
        } finally {
            clave.borra()
        }
    }
}
