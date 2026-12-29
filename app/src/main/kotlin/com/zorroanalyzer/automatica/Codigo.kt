/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.automatica

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.RemoteInput
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.app.Notification
import com.zorroanalyzer.R
import com.zorroanalyzer.Principal
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.concurrent.thread

// El código de emparejamiento se escribe en una notificación de Zorro. Si Zorro se pusiera delante,
// Android cerraría la pantalla de emparejamiento de Ajustes y el código dejaría de valer.
object Codigo {
    private const val CANAL = "emparejar"
    private const val AVISO = 7
    private const val CAMPO = "codigo"

    private val recibido0 = MutableStateFlow<String?>(null)
    val recibido: StateFlow<String?> = recibido0

    // Si el último código sirvió. Mientras se empareja, el receptor de la notificación espera a
    // esto: así Android no congela a Zorro, que está detrás de Ajustes.
    private val hecho0 = MutableStateFlow<Boolean?>(null)

    fun emparejado(bien: Boolean) {
        hecho0.value = bien
    }

    fun pide(ctx: Context, texto: Int = R.string.auto_noti_pide) {
        recibido0.value = null
        hecho0.value = null
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CANAL, ctx.getString(R.string.auto_canal), NotificationManager.IMPORTANCE_HIGH))
        val entrada = RemoteInput.Builder(CAMPO).setLabel(ctx.getString(R.string.auto_noti_campo)).build()
        val respuesta = PendingIntent.getBroadcast(
            ctx, 0, Intent(ctx, Recibe::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
        )
        val accion = Notification.Action.Builder(null, ctx.getString(R.string.auto_noti_boton), respuesta).addRemoteInput(entrada).build()
        nm.notify(AVISO, Notification.Builder(ctx, CANAL)
            .setSmallIcon(R.drawable.ic_notificacion)
            .setContentTitle(ctx.getString(R.string.auto_noti_titulo))
            .setContentText(ctx.getString(texto))
            .setOnlyAlertOnce(true)
            .setOngoing(true)
            .addAction(accion)
            .build())
    }

    // Lo que dice la notificación mientras se empareja, sin campo para escribir
    fun avisa(ctx: Context, texto: Int) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.notify(AVISO, Notification.Builder(ctx, CANAL)
            .setSmallIcon(R.drawable.ic_notificacion)
            .setContentTitle(ctx.getString(R.string.auto_noti_titulo))
            .setContentText(ctx.getString(texto))
            .setOngoing(true)
            .build())
    }

    // Emparejado: el resto se hace con Zorro delante, donde Android no lo congela. Tocar la
    // notificación lo abre.
    fun vuelve(ctx: Context) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        val abre = PendingIntent.getActivity(
            ctx, 1, Intent(ctx, Principal::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        nm.notify(AVISO, Notification.Builder(ctx, CANAL)
            .setSmallIcon(R.drawable.ic_notificacion)
            .setContentTitle(ctx.getString(R.string.auto_noti_titulo))
            .setContentText(ctx.getString(R.string.auto_noti_vuelve))
            .setContentIntent(abre)
            .setOngoing(true)
            .build())
    }

    fun quita(ctx: Context) = ctx.getSystemService(NotificationManager::class.java).cancel(AVISO)

    // Solo seis cifras: lo demás no es un código de emparejamiento
    class Recibe : BroadcastReceiver() {
        override fun onReceive(ctx: Context, i: Intent) {
            val texto = RemoteInput.getResultsFromIntent(i)?.getCharSequence(CAMPO)?.toString()?.filter { it.isDigit() }
            if (texto != null && texto.length == 6) {
                avisa(ctx, R.string.auto_noti_emparejando)
                hecho0.value = null
                recibido0.value = texto
                // Zorro sigue despierto mientras se empareja, como mucho unos segundos
                val pendiente = goAsync()
                thread {
                    runBlocking { withTimeoutOrNull(9_000) { hecho0.filterNotNull().first() } }
                    pendiente.finish()
                }
            } else {
                pide(ctx, R.string.auto_noti_mal)
            }
        }
    }
}
