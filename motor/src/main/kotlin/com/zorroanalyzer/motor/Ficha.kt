/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.motor

// Lo que se sabe de una app instalada. Lo rellena la parte de Android; aquí solo se evalúa.
// Lo que no se pudo leer va a null, para no confundir "no tiene" con "no se sabe".
data class Ficha(
    val paquete: String,
    val nombre: String,
    // Preinstalada en la imagen del sistema
    val sistema: Boolean,
    // SHA-1 de cada certificado con el que está firmada, que es lo que trae Echap
    val certificados: List<String> = emptyList(),
    // Los mismos certificados en SHA-256, que es lo que publican F-Droid y los fabricantes
    val certificados256: List<String> = emptyList(),
    val sha256: String? = null,
    val reglasYara: List<String> = emptyList(),
    val conIcono: Boolean = true,
    val accesibilidad: Boolean = false,
    val notificaciones: Boolean = false,
    val administrador: Boolean = false,
    val sinOptimizarBateria: Boolean = false,
    // null si el teléfono no dice de dónde vino
    val deTienda: Boolean? = null,
    // Solo los permisos que el usuario le ha concedido, no los que pide
    val concedidos: Set<String> = emptySet(),
    // Veces que se ha puesto en marcha en las últimas 24 horas, si hay acceso de uso
    val usos24h: Int? = null,
    // Está en el teléfono pero no en este espacio: perfil de trabajo, espacio privado, otro usuario
    val enOtroEspacio: Boolean = false,
    // Milisegundos desde 1970 de la primera instalación y de la última actualización, como los
    // guarda Android. En las del sistema suele ser la fecha de fábrica.
    val instalada: Long? = null,
    val actualizada: Long? = null,
    // Paquete de la app que puso en marcha la instalación (navegador, WhatsApp, gestor de
    // archivos...). Android lo guarda desde la versión 11.
    val instaladaDesde: String? = null,
    // Todos los permisos que declara, concedidos o no: dicen qué servicios puede tener en marcha
    val pedidos: Set<String> = emptySet(),
    // Apps que vigila su servicio de accesibilidad: vacío es todas. null si no tiene o no se sabe.
    val accesibilidadVigila: List<String>? = null,
    // Su accesibilidad puede leer lo que hay en las ventanas de otras apps
    val leeVentanas: Boolean = false,
    val todosLosArchivos: Boolean = false,
    val superposicion: Boolean = false,
    // Es un teclado activo: ve todo lo que se escribe
    val teclado: Boolean = false,
    // Bytes enviados en los últimos 30 días y milisegundos que estuvo en pantalla en ese tiempo.
    // Android cuenta como primer plano el tráfico de un servicio en primer plano, que es como
    // trabaja el stalkerware: por eso se compara con el tiempo en pantalla y no con eso.
    // null si no hay acceso de uso.
    val enviado: Long? = null,
    val enPantalla: Long? = null,
    // Se abrió en los últimos 7 días. null si no hay acceso de uso o si lleva instalada menos de 7 días.
    val abiertaEnSemana: Boolean? = null,
    // Días que lleva sin verse en pantalla, o desde que se instaló si no se ha visto nunca. null si
    // no hay acceso de uso.
    val diasSinAbrir: Int? = null,
    val nuncaAbierta: Boolean = false,
)

// Una consulta o conexión vista durante la captura de red
class Contacto(
    // null si Android no supo decir qué app la hizo
    val paquete: String?,
    // Dominio consultado, o la IP si la conexión fue directa
    val destino: String,
    // IPs que devolvió el DNS para ese dominio
    val respuestas: List<String> = emptyList(),
    // Cuántas veces se vio durante la captura. El stalkerware vuelve cada pocos minutos.
    val veces: Int = 1,
)

// Un APK suelto en el almacenamiento: el instalador del stalkerware suele quedarse en Descargas
class Instalador(
    val ruta: String,
    val sha256: String?,
    val reglasYara: List<String> = emptyList(),
    val bytes: Long = 0,
    val modificado: Long = 0,
)

// Una carpeta que empieza por punto en el almacenamiento compartido
class Carpeta(
    val ruta: String,
    val ficheros: Int,
    val grabaciones: Int,
    val imagenes: Int,
    val basesDeDatos: Int,
    val conNomedia: Boolean,
    // Milisegundos desde el último cambio dentro
    val hace: Long,
)
