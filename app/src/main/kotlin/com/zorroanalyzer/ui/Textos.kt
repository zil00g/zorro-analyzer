/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.ui

import android.content.Context
import android.content.pm.PackageManager
import com.zorroanalyzer.Aviso
import com.zorroanalyzer.Caso
import com.zorroanalyzer.Fase
import com.zorroanalyzer.Hallado
import com.zorroanalyzer.Paso
import com.zorroanalyzer.R
import com.zorroanalyzer.motor.Bloque
import com.zorroanalyzer.motor.Dato
import com.zorroanalyzer.motor.Evaluacion
import com.zorroanalyzer.motor.Motivo
import com.zorroanalyzer.motor.Rasgo
import com.zorroanalyzer.motor.Tipo
import com.zorroanalyzer.motor.Uso
import java.text.DateFormat
import java.util.Date

// Cómo se cuenta cada cosa del informe. Lo usan igual la pantalla y el PDF firmado.
object Textos {
    fun rotulo(b: Bloque) = when (b) {
        Bloque.STALKERWARE -> R.string.bloque_stalkerware
        Bloque.CONTROL_PARENTAL -> R.string.bloque_control_parental
        Bloque.ESPIONAJE -> R.string.bloque_espionaje
        Bloque.SOSPECHOSO -> R.string.bloque_sospechoso
        Bloque.CONOCIDA -> R.string.bloque_conocida
    }

    fun motivo(c: Context, m: Motivo): String = when (m) {
        is Motivo.Paquete -> c.getString(R.string.m_paquete, m.familia.nombre)
        is Motivo.Certificado -> c.getString(R.string.m_certificado, m.familia.nombre)
        is Motivo.Muestra -> c.getString(R.string.m_muestra, m.familia.nombre)
        is Motivo.Yara -> c.getString(R.string.m_yara, m.regla)
        is Motivo.C2 -> c.getString(if (m.familia.tipo == Tipo.RAT) R.string.m_c2_rat else R.string.m_c2, m.destino, m.familia.nombre)
        is Motivo.IpDeC2 -> c.getString(if (m.familia.tipo == Tipo.RAT) R.string.m_ip_c2_rat else R.string.m_ip_c2, m.dominio, m.ip, m.familia.nombre)
        is Motivo.Conocida -> c.getString(R.string.m_conocida) + when (m.uso) {
            Uso.ORDENADOR -> " " + c.getString(R.string.m_conocida_ordenador)
            Uso.RELOJ -> " " + c.getString(R.string.m_conocida_reloj)
            Uso.MENSAJERIA, Uso.ANTIVIRUS -> ""
        }
        is Motivo.Conducta -> when (m.cual) {
            Rasgo.ACCESIBILIDAD -> c.getString(R.string.r_accesibilidad)
            Rasgo.NOTIFICACIONES -> c.getString(R.string.r_notificaciones)
            Rasgo.ADMINISTRADOR -> c.getString(R.string.r_administrador)
            Rasgo.SIN_ICONO -> c.getString(R.string.r_sin_icono)
            Rasgo.NOMBRE_DE_SISTEMA -> c.getString(R.string.r_nombre_sistema, m.detalle)
            Rasgo.FUERA_DE_TIENDA -> c.getString(R.string.r_fuera_tienda)
            Rasgo.BATERIA -> c.getString(R.string.r_bateria)
            Rasgo.MICROFONO -> c.getString(R.string.r_microfono)
            Rasgo.CAMARA -> c.getString(R.string.r_camara)
            Rasgo.UBICACION_FONDO -> c.getString(R.string.r_ubicacion)
            Rasgo.SMS_Y_LLAMADAS -> c.getString(R.string.r_sms)
            Rasgo.WEB_DEL_FABRICANTE -> c.getString(R.string.r_web, m.detalle)
            Rasgo.TRAFICO_CONSTANTE -> c.getString(R.string.r_trafico, m.detalle)
            Rasgo.CARPETA_OCULTA -> c.getString(R.string.r_carpeta, m.detalle)
            Rasgo.TECLADO -> c.getString(R.string.r_teclado)
            Rasgo.TODOS_LOS_ARCHIVOS -> c.getString(R.string.r_todos_archivos)
            Rasgo.SUPERPOSICION -> c.getString(R.string.r_superposicion)
            Rasgo.ARRANQUE -> c.getString(R.string.r_arranque)
            Rasgo.ENVIO_EN_FONDO -> {
                val (bytes, ms) = m.detalle.split('/').map { it.toLongOrNull() ?: 0 }
                c.getString(R.string.r_envio_fondo, tamano(bytes), minutos(c, ms))
            }
            Rasgo.SIN_ABRIR -> sinAbrir(c, m.detalle)
        }
    }

    // "Puede leer: los SMS, el registro de llamadas, la ubicación en todo momento". null si nada.
    fun lee(c: Context, lee: Map<Dato, String>): String? {
        if (lee.isEmpty()) return null
        val partes = lee.map { (d, detalle) ->
            when (d) {
                Dato.MENSAJES -> when (detalle) {
                    Evaluacion.TODAS -> c.getString(R.string.d_mensajes_todas)
                    Evaluacion.NOTIFICACIONES -> c.getString(R.string.d_mensajes_notif)
                    else -> c.getString(R.string.d_mensajes_apps, detalle.split(", ").joinToString(", ") { nombreDe(c, it) })
                }
                Dato.TECLADO -> c.getString(R.string.d_teclado)
                Dato.PANTALLA -> c.getString(R.string.d_pantalla)
                Dato.SMS -> c.getString(R.string.d_sms)
                Dato.LLAMADAS -> c.getString(R.string.d_llamadas)
                Dato.UBICACION -> c.getString(if (detalle == Evaluacion.FONDO) R.string.d_ubicacion_fondo else R.string.d_ubicacion_servicio)
                Dato.ARCHIVOS -> c.getString(R.string.d_archivos)
                Dato.CAMARA -> c.getString(R.string.d_camara)
                Dato.MICROFONO -> c.getString(R.string.d_microfono)
            }
        }
        return c.getString(R.string.puede_leer, partes.joinToString(", "))
    }

    fun aviso(c: Context, h: Hallado): String = when (h.aviso) {
        Aviso.ROOT -> c.getString(R.string.a_root, h.detalle)
        Aviso.ARRANQUE_DESBLOQUEADO -> c.getString(R.string.a_arranque)
        Aviso.DEPURACION_USB -> c.getString(R.string.a_depuracion)
        Aviso.OPCIONES_DESARROLLO -> c.getString(R.string.a_desarrollo)
        Aviso.CERTIFICADOS_DE_USUARIO -> c.getString(R.string.a_certificados, h.detalle)
        Aviso.VPN_ACTIVA -> c.getString(R.string.a_vpn)
        Aviso.PROXY -> c.getString(R.string.a_proxy, h.detalle)
        Aviso.DNS_PRIVADO -> c.getString(R.string.a_dns_privado, h.detalle)
        Aviso.ESPACIO_APARTE -> h.detalle.toInt().let { c.resources.getQuantityString(R.plurals.a_espacio, it, it) }
        Aviso.GESTIONADO -> c.getString(R.string.a_gestionado, h.detalle)
    }

    // Lo que concluye el informe, igual en la pantalla y en el PDF. [algo] es que se encontró algo que
    // hay que mirar; si no, el color lo decide si quedaron partes sin analizar.
    enum class Nivel { ROJO, AMBAR, VERDE }
    class Conclusion(val texto: Int, val nivel: Nivel, val algo: Boolean)

    fun conclusion(caso: Caso, huecos: List<String>): Conclusion {
        val inf = caso.informe
        val maliciosas = inf.hallazgos.any { it.bloque.tildada } || inf.instaladores.isNotEmpty()
        val conducta = inf.hallazgos.any { !it.bloque.tildada && it.bloque.alarma } || inf.carpetas.isNotEmpty()
        val sinDueno = inf.redSinDueno.isNotEmpty()
        val texto = when {
            maliciosas -> R.string.encontradas
            sinDueno -> R.string.encontrado_c2
            conducta -> R.string.encontradas_conducta
            huecos.isNotEmpty() -> R.string.limpio_parcial
            else -> R.string.limpio
        }
        val algo = maliciosas || conducta || sinDueno
        return Conclusion(texto, if (algo) Nivel.ROJO else if (huecos.isNotEmpty()) Nivel.AMBAR else Nivel.VERDE, algo)
    }

    // Lo que no se pudo analizar, con su motivo. Vacío si se analizó todo. La base de datos no
    // cuenta: si no se actualiza se usa la que hay, y su fecha ya sale en el informe.
    fun sinAnalizar(c: Context, caso: Caso): List<String> {
        val r = mutableListOf<String>()
        fun omitida(f: Fase, texto: Int) {
            val p = caso.pasos[f] as? Paso.Omitida ?: return
            r += c.getString(texto) + " " + c.getString(p.motivo).trimEnd('.') + "."
        }
        omitida(Fase.YARA, R.string.hueco_yara)
        omitida(Fase.DIRECTORIOS, R.string.hueco_directorios)
        omitida(Fase.RED, R.string.hueco_red)
        caso.redCapturada?.takeIf { it < caso.redPrevista }?.let {
            r += c.getString(R.string.hueco_red_corta, duracion(c, it), duracion(c, caso.redPrevista))
        }
        if (caso.sinAccesoDeUso) r += c.getString(R.string.hueco_uso)
        return r
    }

    // "30 segundos", "2 minutos"
    fun duracion(c: Context, segundos: Int): String =
        if (segundos < 60) c.resources.getQuantityString(R.plurals.segundos_largo, segundos, segundos)
        else minutos(c, segundos * 1000L)

    fun fecha(ms: Long): String = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(ms))

    // Cuánto lleva sin abrirse en pantalla, con el número de días que se midió en el análisis.
    // Los informes guardados antes de esto no traen el dato y se quedan con la frase de 7 días.
    private fun sinAbrir(c: Context, detalle: String): String {
        val nunca = detalle.startsWith("nunca:")
        val dias = detalle.removePrefix("nunca:").toIntOrNull() ?: return c.getString(R.string.r_sin_abrir)
        val cuanto = c.resources.getQuantityString(R.plurals.dias, dias, dias)
        return c.getString(if (nunca) R.string.r_nunca_abierta else R.string.r_sin_abrir_dias, cuanto)
    }

    fun minutos(c: Context, ms: Long): String {
        val m = (ms / 60_000).toInt()
        return c.resources.getQuantityString(R.plurals.minutos, m, m)
    }

    fun tamano(bytes: Long): String = when {
        bytes >= 1 shl 20 -> "%.1f MB".format(bytes / 1048576.0)
        bytes >= 1 shl 10 -> "${bytes / 1024} KB"
        else -> "$bytes B"
    }

    // El nombre visible de la app que hizo la instalación, si se conoce; si no, su paquete
    fun nombreDe(c: Context, paquete: String): String = runCatching {
        val pm = c.packageManager
        pm.getApplicationInfo(paquete, PackageManager.MATCH_UNINSTALLED_PACKAGES).loadLabel(pm).toString()
    }.getOrDefault(paquete)
}
