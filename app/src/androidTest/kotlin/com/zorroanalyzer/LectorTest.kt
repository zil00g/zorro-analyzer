/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.zorroanalyzer.motor.Bloque
import com.zorroanalyzer.motor.Evaluacion
import com.zorroanalyzer.motor.Firmas
import com.zorroanalyzer.motor.Indice
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

// Lee el teléfono de verdad y deja en el log lo que ha visto, para revisarlo a mano
@RunWith(AndroidJUnit4::class)
class LectorTest {
    private val ctx = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun leeLasAppsDelTelefono() {
        val t0 = System.currentTimeMillis()
        val lector = Lector(ctx)
        val fichas = lector.apps()
        val ms = System.currentTimeMillis() - t0

        assertTrue("se esperaban muchas apps", fichas.size > 50)
        assertTrue("no debe salir Zorro", fichas.none { it.paquete == ctx.packageName })
        assertTrue("las de sistema tienen que estar marcadas", fichas.any { it.sistema })
        assertTrue("todas firmadas", fichas.all { it.certificados.isNotEmpty() })
        assertTrue("certificados en SHA-1", fichas.all { f -> f.certificados.all { it.length == 40 } })
        assertTrue("hay apps con icono", fichas.any { it.conIcono })

        val usuario = fichas.filter { !it.sistema && !it.enOtroEspacio }
        usuario.forEach { assertTrue("hash de ${it.paquete}", it.sha256?.length == 64) }

        Log.i(TAG, "apps=${fichas.size} sistema=${fichas.count { it.sistema }} usuario=${usuario.size} " +
            "conIcono=${fichas.count { it.conIcono }} accesibilidad=${fichas.count { it.accesibilidad }} " +
            "notificaciones=${fichas.count { it.notificaciones }} admin=${fichas.count { it.administrador }} " +
            "otroEspacio=${fichas.count { it.enOtroEspacio }} en ${ms} ms")
        Log.i(TAG, "tiempos ${lector.tiempos}")
        fichas.filter { it.accesibilidad || it.notificaciones || it.administrador || !it.sistema }.forEach {
            Log.i(TAG, "${it.paquete} sis=${it.sistema} icono=${it.conIcono} acc=${it.accesibilidad} " +
                "not=${it.notificaciones} adm=${it.administrador} tienda=${it.deTienda} cert=${it.certificados.first().take(8)}")
        }
    }

    @Test
    fun avisosDelTelefono() {
        val a = Telefono(ctx).avisos()
        a.forEach { Log.i(TAG, "aviso ${it.aviso} ${it.detalle}") }
        // El emulador de pruebas tiene la depuración USB activa
        assertTrue(a.any { it.aviso == Aviso.DEPURACION_USB })
    }

    @Test
    fun informeLimpioConLasFirmasDeVerdad() {
        val firmas = com.zorroanalyzer.Actualizador(ctx).firmas()
        val inf = Evaluacion(Indice(firmas)).analiza(Lector(ctx).apps())
        inf.hallazgos.forEach { Log.i(TAG, "hallazgo ${it.bloque} ${it.ficha.paquete} ${it.motivos.size} motivos") }
        // Un emulador recién creado no puede tener stalkerware ni nada sospechoso. KDE Connect y
        // Gadgetbridge de F-Droid, si están, solo salen como información.
        val alarmas = inf.hallazgos.filter { it.bloque.alarma }
        assertTrue("falsos positivos: ${alarmas.map { it.ficha.paquete }}", alarmas.isEmpty())
        assertTrue(inf.hallazgos.all { it.bloque == Bloque.CONOCIDA })
        assertTrue(inf.limpio)
    }

    companion object {
        const val TAG = "ZorroPrueba"
    }
}
