/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.motor

// En qué bloque del informe sale cada app. Las dos primeras son maliciosas confirmadas por una
// firma y salen tildadas. Las dos siguientes son conducta sin firma: se explican y decide la
// persona. La última es solo información: apps legítimas que alguien podría usar para espiar.
enum class Bloque(val tildada: Boolean, val alarma: Boolean = true) {
    STALKERWARE(true),
    CONTROL_PARENTAL(true),
    ESPIONAJE(false),
    SOSPECHOSO(false),
    CONOCIDA(false, alarma = false),
}

sealed class Motivo(open val familia: Familia? = null) {
    class Paquete(override val familia: Familia) : Motivo()
    class Certificado(val sha1: String, override val familia: Familia) : Motivo()
    class Muestra(val sha256: String, override val familia: Familia) : Motivo()
    class Yara(val regla: String) : Motivo()
    class C2(val destino: String, override val familia: Familia) : Motivo()
    // Dominio que no está en ninguna lista pero resuelve a la IP de un C2 conocido
    class IpDeC2(val dominio: String, val ip: String, override val familia: Familia) : Motivo()
    class Conducta(val cual: Rasgo, val detalle: String = "") : Motivo()
    // App legítima reconocida por el certificado de su fabricante
    class Conocida(val uso: Uso) : Motivo()
}

// Lo que hace una app sin que haga falta firma. Los puntos solo sirven para el bloque
// "sospechoso"; el de espionaje se decide por combinación, no por suma.
enum class Rasgo(val puntos: Int) {
    ACCESIBILIDAD(3),
    NOTIFICACIONES(2),
    ADMINISTRADOR(3),
    SIN_ICONO(3),
    NOMBRE_DE_SISTEMA(2),
    FUERA_DE_TIENDA(1),
    BATERIA(1),
    MICROFONO(1),
    CAMARA(1),
    UBICACION_FONDO(1),
    SMS_Y_LLAMADAS(1),
    WEB_DEL_FABRICANTE(3),
    TRAFICO_CONSTANTE(2),
    CARPETA_OCULTA(2),
    // Estos no suman puntos: así la regla de puntos sigue como se calibró con apps de verdad.
    // Cuentan en la regla de lo que una app puede leer.
    TECLADO(0),
    TODOS_LOS_ARCHIVOS(0),
    SUPERPOSICION(0),
    ARRANQUE(0),
    ENVIO_EN_FONDO(0),
    SIN_ABRIR(0),
}

// Lo que una app puede leer de la persona. Los primeros son de otras apps o del teléfono y casi
// ninguna app normal los necesita; cámara y micrófono los usan muchas para lo suyo.
enum class Dato(val ajeno: Boolean) {
    MENSAJES(true),
    TECLADO(true),
    PANTALLA(true),
    SMS(true),
    LLAMADAS(true),
    UBICACION(true),
    ARCHIVOS(true),
    CAMARA(false),
    MICROFONO(false),
}

class Hallazgo(
    val ficha: Ficha,
    val bloque: Bloque,
    val motivos: List<Motivo>,
    // Lo que puede leer, con el detalle de cada cosa (por ejemplo, de qué apps lee los mensajes)
    val lee: Map<Dato, String> = emptyMap(),
) {
    val familias: List<Familia> get() = motivos.mapNotNull { it.familia }.distinct()
}

class HallazgoInstalador(val instalador: Instalador, val motivos: List<Motivo>)

// Tráfico a un C2 del que Android no dijo qué app lo hizo
class HallazgoRed(val contacto: Contacto, val motivos: List<Motivo>)

class Informe(
    val hallazgos: List<Hallazgo>,
    val carpetas: List<Carpeta>,
    // Conexiones a un C2 que Android no supo atribuir a ninguna app
    val redSinDueno: List<HallazgoRed>,
    val instaladores: List<HallazgoInstalador> = emptyList(),
) {
    // Las apps conocidas no cuentan: son información, no un hallazgo
    val limpio get() = hallazgos.none { it.bloque.alarma } && carpetas.isEmpty() && redSinDueno.isEmpty() && instaladores.isEmpty()
}

class Evaluacion(private val indice: Indice) {

    fun analiza(
        fichas: List<Ficha>,
        red: List<Contacto> = emptyList(),
        carpetas: List<Carpeta> = emptyList(),
        instaladores: List<Instalador> = emptyList(),
    ): Informe {
        val redDe = red.groupBy { it.paquete }
        val usadas = HashSet<Carpeta>()
        val hallazgos = fichas.mapNotNull { f ->
            val suyas = carpetas.filter { esDe(it, f) }
            // La carpeta solo deja de salir suelta si su app sale en el informe
            evalua(f, redDe[f.paquete].orEmpty(), suyas)?.also { usadas += suyas }
        }.sortedBy { it.bloque.ordinal }
        val sueltas = carpetas.filter { it !in usadas && Carpetas.sospechosa(it) }
        // También lo de un paquete que no está en la lista, para que nada se quede sin contar
        val conocidos = fichas.map { it.paquete }.toSet()
        val sinDueno = red.filter { it.paquete == null || it.paquete !in conocidos }
            .mapNotNull { c -> firmasDeRed(c).takeIf { it.isNotEmpty() }?.let { HallazgoRed(c, it) } }
        val apks = instaladores.mapNotNull { i ->
            val m = mutableListOf<Motivo>()
            i.sha256?.let { h -> indice.muestra(h)?.let { m += Motivo.Muestra(h.lowercase(), it) } }
            i.reglasYara.forEach { m += Motivo.Yara(it) }
            if (m.isEmpty()) null else HallazgoInstalador(i, m)
        }
        return Informe(hallazgos, sueltas, sinDueno, apks)
    }

    fun evalua(f: Ficha, red: List<Contacto> = emptyList(), carpetas: List<Carpeta> = emptyList()): Hallazgo? {
        // Una app legítima firmada por su fabricante no es stalkerware porque una lista traiga su nombre
        // de paquete o su propio certificado: nadie más puede firmar con él, así que es un error de la
        // lista. Cualquier otro certificado, el hash, YARA y la red cuentan igual.
        val oficiales = if (Conocidas.de(f) != null) Conocidas.huellas(f.paquete) else emptySet()
        val propias = firmas(f).filterNot { it is Motivo.Paquete && oficiales.isNotEmpty() || it is Motivo.Certificado && it.sha1 in oficiales }
        val firmas = propias + red.flatMap(::firmasDeRed)
        if (firmas.isNotEmpty()) {
            // Un programa espía de control remoto va con el stalkerware: hace lo mismo
            val stalker = firmas.any {
                (it.familia?.tipo ?: Tipo.STALKERWARE) != Tipo.VIGILANCIA
            }
            val bloque = if (stalker) Bloque.STALKERWARE else Bloque.CONTROL_PARENTAL
            return Hallazgo(f, bloque, firmas + rasgos(f, red, carpetas), lee(f))
        }
        // Lo que viene con el sistema no se juzga por conducta: tiene permisos por diseño
        if (f.sistema) return null
        // Tampoco una app conocida, reconocida por el certificado de su fabricante. La mensajería
        // y los antivirus no salen. Las que pueden pasar datos a otro aparato salen como
        // información si tienen acceso a algo de otras apps: así se ve si alguien las ha puesto
        // para espiar.
        Conocidas.de(f)?.let { uso ->
            if (uso == Uso.MENSAJERIA || uso == Uso.ANTIVIRUS) return null
            val lee = lee(f)
            return if (lee.keys.any { it.ajeno }) Hallazgo(f, Bloque.CONOCIDA, listOf(Motivo.Conocida(uso)), lee) else null
        }

        val rasgos = rasgos(f, red, carpetas)
        val r = rasgos.map { it.cual }.toSet()
        val camuflada = Rasgo.SIN_ICONO in r || Rasgo.NOMBRE_DE_SISTEMA in r
        val capacidades = listOf(Rasgo.ACCESIBILIDAD, Rasgo.NOTIFICACIONES, Rasgo.ADMINISTRADOR).count { it in r }
        val puedeEspiar = capacidades > 0
        val sensores = listOf(Rasgo.MICROFONO, Rasgo.CAMARA, Rasgo.UBICACION_FONDO, Rasgo.SMS_Y_LLAMADAS).count { it in r }
        val lee = lee(f)
        // Lo que se ve de una app que trabaja a espaldas de quien usa el teléfono. Que no se abra
        // en una semana no basta: muchas apps buenas trabajan solas (un reloj, KDE Connect).
        val aEscondidas = camuflada || Rasgo.ENVIO_EN_FONDO in r
        val ajenos = lee.keys.count { it.ajeno }
        val propios = lee.keys.count { !it.ajeno }
        val fuera = f.deTienda != true
        val bloque = when {
            camuflada && puedeEspiar && sensores >= 2 -> Bloque.ESPIONAJE
            // Lee cosas de otras apps o del teléfono y además se esconde o trabaja sin que la abran
            fuera && aEscondidas && (ajenos >= 2 || (ajenos >= 1 && propios >= 1)) -> Bloque.ESPIONAJE
            // Una app normal y potente (un reloj, KDE Connect, un remapeador de teclas) usa una de estas
            // capacidades a la vista. El espía se esconde o necesita varias a la vez para leerlo todo.
            puedeEspiar && (camuflada || capacidades >= 2) && rasgos.sumOf { it.cual.puntos } >= UMBRAL -> Bloque.SOSPECHOSO
            // Sin esconderse, pero fuera de una tienda y capaz de leer al menos dos cosas ajenas:
            // es lo que hace el stalkerware que solo pide permisos normales (SMS, llamadas, ubicación)
            fuera && ajenos >= 2 -> Bloque.SOSPECHOSO
            fuera && ajenos >= 1 && Rasgo.SIN_ABRIR in r && Rasgo.ENVIO_EN_FONDO in r -> Bloque.SOSPECHOSO
            else -> null
        }
        return bloque?.let { Hallazgo(f, it, rasgos, lee) }
    }

    // Lo que la app puede leer con lo que tiene concedido y activo. Cada cosa con su detalle.
    fun lee(f: Ficha): Map<Dato, String> {
        val d = LinkedHashMap<Dato, String>()
        val c = f.concedidos
        if (f.accesibilidad && f.leeVentanas) {
            val vigila = f.accesibilidadVigila
            when {
                vigila == null || vigila.isEmpty() -> d[Dato.MENSAJES] = TODAS
                vigila.any { it in MENSAJERIA } -> d[Dato.MENSAJES] = vigila.filter { it in MENSAJERIA }.joinToString(", ")
            }
        }
        if (f.notificaciones && Dato.MENSAJES !in d) d[Dato.MENSAJES] = NOTIFICACIONES
        if (f.teclado) d[Dato.TECLADO] = ""
        if (PANTALLA in f.pedidos && f.accesibilidad) d[Dato.PANTALLA] = ""
        if (c.any { it in SMS }) d[Dato.SMS] = ""
        if (c.any { it in LLAMADAS }) d[Dato.LLAMADAS] = ""
        // La ubicación continua: en segundo plano, o con un servicio que la mantiene abierta
        val ubicacion = c.any { it in UBICACION }
        when {
            UBICACION_FONDO in c -> d[Dato.UBICACION] = FONDO
            ubicacion && f.pedidos.any { it in SERVICIO_UBICACION } -> d[Dato.UBICACION] = SERVICIO
        }
        if (f.todosLosArchivos) d[Dato.ARCHIVOS] = ""
        if (CAMARA in c) d[Dato.CAMARA] = ""
        if (MICRO in c) d[Dato.MICROFONO] = ""
        return d
    }

    private fun firmas(f: Ficha): List<Motivo> {
        val m = mutableListOf<Motivo>()
        indice.paquete(f.paquete).forEach { m += Motivo.Paquete(it) }
        for (c in f.certificados) indice.certificado(c).forEach { m += Motivo.Certificado(Indice.huella(c), it) }
        f.sha256?.let { h -> indice.muestra(h)?.let { m += Motivo.Muestra(h.lowercase(), it) } }
        f.reglasYara.forEach { m += Motivo.Yara(it) }
        return m
    }

    private fun firmasDeRed(c: Contacto): List<Motivo> {
        val m = mutableListOf<Motivo>()
        indice.c2(c.destino).forEach { m += Motivo.C2(c.destino, it) }
        indice.ip(c.destino).forEach { m += Motivo.C2(c.destino, it) }
        if (m.isEmpty()) {
            for (ip in c.respuestas) indice.ip(ip).forEach { m += Motivo.IpDeC2(c.destino, ip, it) }
        }
        return m
    }

    private fun rasgos(f: Ficha, red: List<Contacto>, carpetas: List<Carpeta>): List<Motivo.Conducta> {
        val r = mutableListOf<Motivo.Conducta>()
        fun pon(x: Rasgo, detalle: String = "") { r += Motivo.Conducta(x, detalle) }
        if (f.accesibilidad) pon(Rasgo.ACCESIBILIDAD)
        if (f.notificaciones) pon(Rasgo.NOTIFICACIONES)
        if (f.administrador) pon(Rasgo.ADMINISTRADOR)
        if (!f.conIcono) pon(Rasgo.SIN_ICONO)
        if (!f.sistema && pareceDelSistema(f.nombre)) pon(Rasgo.NOMBRE_DE_SISTEMA, f.nombre)
        if (f.deTienda == false) pon(Rasgo.FUERA_DE_TIENDA)
        if (f.sinOptimizarBateria) pon(Rasgo.BATERIA)
        if (MICRO in f.concedidos) pon(Rasgo.MICROFONO)
        if (CAMARA in f.concedidos) pon(Rasgo.CAMARA)
        if (UBICACION_FONDO in f.concedidos) pon(Rasgo.UBICACION_FONDO)
        if (f.concedidos.any { it in SMS_Y_LLAMADAS }) pon(Rasgo.SMS_Y_LLAMADAS)
        // Si el destino ya es un C2, eso es firma y no hace falta contarlo también como web
        red.firstOrNull { indice.web(it.destino).isNotEmpty() && firmasDeRed(it).isEmpty() }
            ?.let { pon(Rasgo.WEB_DEL_FABRICANTE, it.destino) }
        red.firstOrNull { it.veces >= VECES_CONSTANTE }?.let { pon(Rasgo.TRAFICO_CONSTANTE, it.destino) }
        if (!f.conIcono && (f.usos24h ?: 0) >= USOS_CONSTANTES) pon(Rasgo.TRAFICO_CONSTANTE, "${f.usos24h} usos en 24 h")
        carpetas.forEach { pon(Rasgo.CARPETA_OCULTA, it.ruta) }
        if (f.teclado) pon(Rasgo.TECLADO)
        if (f.todosLosArchivos) pon(Rasgo.TODOS_LOS_ARCHIVOS)
        if (f.superposicion) pon(Rasgo.SUPERPOSICION)
        if (ARRANQUE in f.pedidos) pon(Rasgo.ARRANQUE)
        // Envía datos y casi nunca está en pantalla: es lo que hace quien sube lo que recoge
        val enviado = f.enviado ?: 0
        val pantalla = f.enPantalla
        if (enviado >= ENVIO_MINIMO && pantalla != null && pantalla <= PANTALLA_MAXIMA) {
            pon(Rasgo.ENVIO_EN_FONDO, "$enviado/$pantalla")
        }
        if (f.abiertaEnSemana == false) {
            pon(Rasgo.SIN_ABRIR, f.diasSinAbrir?.let { if (f.nuncaAbierta) "nunca:$it" else "$it" }.orEmpty())
        }
        return r.distinctBy { it.cual }
    }

    // Alguna carpeta de la ruta se llama como el paquete o como una familia de la app,
    // con o sin el punto delante. Se compara carpeta a carpeta, no como texto suelto.
    private fun esDe(c: Carpeta, f: Ficha): Boolean {
        val trozos = c.ruta.lowercase().split('/').map { it.trimStart('.') }.filter { it.isNotEmpty() }
        val nombres = indice.paquete(f.paquete).flatMap { listOf(it.nombre) + it.alias }
            .map { it.lowercase().replace(" ", "") }.filter { it.length >= 4 }
        val buscados = nombres + f.paquete.lowercase()
        return trozos.any { it in buscados }
    }

    companion object {
        const val UMBRAL = 6
        const val VECES_CONSTANTE = 5
        const val USOS_CONSTANTES = 48

        const val MICRO = "android.permission.RECORD_AUDIO"
        const val CAMARA = "android.permission.CAMERA"
        const val UBICACION_FONDO = "android.permission.ACCESS_BACKGROUND_LOCATION"
        val SMS_Y_LLAMADAS = setOf(
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.READ_CALL_LOG",
        )
        // Leer la bandeja entera. Recibir SMS lo piden muchas apps para el código de verificación.
        val SMS = setOf("android.permission.READ_SMS")
        val LLAMADAS = setOf("android.permission.READ_CALL_LOG", "android.permission.PROCESS_OUTGOING_CALLS")
        val UBICACION = setOf("android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION")
        val SERVICIO_UBICACION = setOf("android.permission.FOREGROUND_SERVICE_LOCATION", "android.permission.FOREGROUND_SERVICE")
        const val PANTALLA = "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION"
        const val ARRANQUE = "android.permission.RECEIVE_BOOT_COMPLETED"
        const val ENVIO_MINIMO = 1024L * 1024
        const val PANTALLA_MAXIMA = 2 * 60 * 1000L

        // Detalles de lo que lee, que la pantalla convierte en texto
        const val TODAS = "*"
        const val NOTIFICACIONES = "notificaciones"
        const val FONDO = "fondo"
        const val SERVICIO = "servicio"

        // Mensajería y redes sociales: lo que más buscan leer
        val MENSAJERIA = setOf(
            "com.whatsapp", "com.whatsapp.w4b", "org.telegram.messenger", "org.telegram.messenger.web",
            "org.thoughtcrime.securesms", "com.instagram.android", "com.facebook.orca", "com.facebook.katana",
            "com.facebook.lite", "com.facebook.mlite", "com.snapchat.android", "com.zhiliaoapp.musically",
            "com.twitter.android", "com.viber.voip", "jp.naver.line.android", "com.discord", "com.skype.raider",
            "com.google.android.apps.messaging", "com.samsung.android.messaging", "com.android.mms",
            "com.tinder", "com.bumble.app", "com.badoo.mobile", "com.kakao.talk", "com.tencent.mm",
            "com.google.android.gm", "com.microsoft.office.outlook", "ch.protonmail.android",
        )

        // Palabras con las que se disfrazan de algo del teléfono
        private val DISFRAZ = Regex(
            "\\b(system|sistema|service|servicio|services|update|updater|actualizaci\\w*|sync|" +
                "wi-?fi|framework|settings|ajustes|security|seguridad|battery|bater\\w*)\\b",
            RegexOption.IGNORE_CASE,
        )

        fun pareceDelSistema(nombre: String) = DISFRAZ.containsMatchIn(nombre)
    }
}
