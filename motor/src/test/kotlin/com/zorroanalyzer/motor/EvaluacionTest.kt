/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.motor

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

// Todo con las firmas reales: los ficheros originales de Echap que van en firmas/
class EvaluacionTest {
    private val firmas = EchapTest.firmasReales()
    private val indice = Indice(firmas)
    private val ev = Evaluacion(indice)

    private fun limpia(paquete: String, nombre: String = "App") = Ficha(paquete, nombre, sistema = false, deTienda = true)

    @Test
    fun cargaElPaqueteReal() {
        assertTrue(firmas.familias.count { it.tipo == Tipo.STALKERWARE } >= 100)
        assertTrue(firmas.muestras.size >= 3000)
    }

    @Test
    fun porPaquete() {
        val h = ev.evalua(limpia("com.systemservice"))!!
        assertEquals(Bloque.STALKERWARE, h.bloque)
        assertEquals("TheTruthSpy", h.familias.single().nombre)
        assertTrue(h.bloque.tildada)
    }

    @Test
    fun porCertificadoConDosPuntosYMinusculas() {
        val sha1 = "31:a6:ec:ec:d9:7c:f3:9b:c4:12:6b:87:45:cd:94:a7:c3:0b:f8:1c"
        val h = ev.evalua(Ficha("com.disfraz.cualquiera", "Notas", sistema = false, certificados = listOf(sha1)))!!
        assertEquals(Bloque.STALKERWARE, h.bloque)
        assertEquals("TheTruthSpy", h.familias.single().nombre)
    }

    @Test
    fun porHashDelApk() {
        val h = ev.evalua(Ficha("com.otro.nombre", "Calculadora", sistema = false,
            sha256 = "2F3BC9EBE8C249F0416F5B0367F34B4B8F6AAA7D351DC5B4912FE2558491B6B7"))!!
        assertEquals(Bloque.STALKERWARE, h.bloque)
        // En samples.csv viene como 1TopSpy, que en Echap es un alias de HelloSpy
        assertEquals("HelloSpy", h.familias.single().nombre)
    }

    @Test
    fun reglaYaraSinFamiliaEsStalkerware() {
        val h = ev.evalua(Ficha("com.raro", "Raro", sistema = false, reglasYara = listOf("mspy")))!!
        assertEquals(Bloque.STALKERWARE, h.bloque)
    }

    @Test
    fun controlParentalSeMarcaIgual() {
        val padres = ev.evalua(limpia("org.findmykids.app"))!!
        assertEquals(Bloque.CONTROL_PARENTAL, padres.bloque)
        assertTrue(padres.bloque.tildada)
        val hijo = ev.evalua(limpia("org.findmykids.child"))!!
        assertEquals(Bloque.STALKERWARE, hijo.bloque)
    }

    @Test
    fun appNormalNoSale() {
        assertNull(ev.evalua(limpia("org.mozilla.firefox", "Firefox")))
    }

    @Test
    fun gestorDeContrasenasConAccesibilidadNoSale() {
        // Usan accesibilidad para rellenar, pero tienen icono y vienen de la tienda
        val f = Ficha("com.x8bit.bitwarden", "Bitwarden", sistema = false, deTienda = true, accesibilidad = true)
        assertNull(ev.evalua(f))
    }

    @Test
    fun espionajeSinFirma() {
        val f = Ficha(
            "com.qwe.rty", "System Update", sistema = false, conIcono = false, deTienda = false,
            accesibilidad = true,
            concedidos = setOf(Evaluacion.MICRO, Evaluacion.CAMARA, Evaluacion.UBICACION_FONDO),
        )
        val h = ev.evalua(f)!!
        assertEquals(Bloque.ESPIONAJE, h.bloque)
        assertTrue(!h.bloque.tildada)
    }

    @Test
    fun sospechosoPorPuntos() {
        val f = Ficha("com.abc.def", "Linterna", sistema = false, deTienda = false,
            notificaciones = true, administrador = true, sinOptimizarBateria = true)
        assertEquals(Bloque.SOSPECHOSO, ev.evalua(f)!!.bloque)
    }

    @Test
    fun appsPotentesALaVistaNoSonSospechosas() {
        // Perfiles de KDE Connect, Gadgetbridge y Key Mapper usados a fondo y bajados fuera de una tienda
        val todo = setOf(Evaluacion.MICRO, Evaluacion.CAMARA, Evaluacion.UBICACION_FONDO, "android.permission.READ_SMS")
        val kde = Ficha("org.kde.kdeconnect_tp", "KDE Connect", sistema = false, deTienda = false,
            notificaciones = true, sinOptimizarBateria = true, concedidos = todo)
        val reloj = Ficha("nodomain.freeyourgadget.gadgetbridge", "Gadgetbridge", sistema = false, deTienda = false,
            notificaciones = true, sinOptimizarBateria = true, concedidos = todo)
        val teclas = Ficha("io.github.sds100.keymapper", "Key Mapper", sistema = false, deTienda = false,
            accesibilidad = true, sinOptimizarBateria = true)
        // Key Mapper no lee nada ajeno. KDE Connect y Gadgetbridge sin el certificado de F-Droid pueden
        // ser una copia retocada y leen notificaciones, SMS y ubicación igual que LetMeSpy: salen como
        // sospechosas, sin tildar. Las originales van aparte (ver kdeConnectOriginalSaleComoInformacion).
        assertNull(ev.evalua(teclas))
        listOf(kde, reloj).forEach { assertEquals(it.nombre, Bloque.SOSPECHOSO, ev.evalua(it)!!.bloque) }
    }

    @Test
    fun kdeConnectOriginalSaleComoInformacion() {
        // Certificado SHA-256 del firmante en el índice de f-droid.org
        val fdroid = listOf("79:B5:00:31:48:67:46:DF:FB:C7:46:F4:8F:B0:EB:62:FC:7B:B0:AE:7B:97:6E:7D:65:07:B2:C0:78:84:0D:92")
        val kde = Ficha("org.kde.kdeconnect_tp", "KDE Connect", sistema = false, deTienda = false,
            notificaciones = true, certificados256 = fdroid, concedidos = setOf("android.permission.READ_SMS"))
        val h = ev.evalua(kde)!!
        assertEquals(Bloque.CONOCIDA, h.bloque)
        assertTrue(!h.bloque.tildada)
        assertEquals(Uso.ORDENADOR, (h.motivos.single() as Motivo.Conocida).uso)
        assertEquals(setOf(Dato.MENSAJES, Dato.SMS), h.lee.keys)
        // Es información: el informe sigue limpio
        assertTrue(ev.analiza(listOf(kde)).limpio)
        // Sin acceso a nada de otras apps no hay nada que avisar
        assertNull(ev.evalua(kde.copy(notificaciones = false, concedidos = emptySet())))
        // Si además lleva el certificado de un stalkerware no la salva el de F-Droid: la firma va antes
        val espia = firmas.familias.first { it.tipo == Tipo.STALKERWARE && it.certificados.isNotEmpty() }
        val mezclada = kde.copy(certificados = espia.certificados.take(1))
        assertEquals(Bloque.STALKERWARE, ev.evalua(mezclada)!!.bloque)
    }

    @Test
    fun antivirusOriginalNoSale() {
        // ESET con su certificado oficial: pide lo mismo que un espía, pero no sale en el informe
        val oficial = listOf("01:88:C3:D3:12:32:B9:F8:66:A0:D5:34:20:90:F8:75:E4:31:8C:5D:0A:D6:DE:83:57:5C:0F:8D:93:EA:64:CC")
        val eset = Ficha("com.eset.ems2.gp", "ESET Mobile Security", sistema = false, deTienda = true,
            accesibilidad = true, administrador = true, sinOptimizarBateria = true, todosLosArchivos = true,
            notificaciones = true, certificados256 = oficial, concedidos = setOf(Evaluacion.UBICACION_FONDO))
        assertNull(ev.evalua(eset))
        // El mismo paquete firmado por otro, fuera de la tienda y sin icono, se juzga como cualquiera
        val falso = eset.copy(certificados256 = listOf("AA".repeat(32)), deTienda = false, conIcono = false)
        assertTrue(ev.evalua(falso) != null)
        // Y si lleva el certificado de un stalkerware, la firma va antes que la lista de confianza
        val espia = firmas.familias.first { it.tipo == Tipo.STALKERWARE && it.certificados.isNotEmpty() }
        assertEquals(Bloque.STALKERWARE, ev.evalua(eset.copy(certificados = espia.certificados.take(1)))!!.bloque)
    }

    @Test
    fun unEspiaQueNoSeEscondeSigueSaliendo() {
        // Con icono y nombre propio, pero lee la pantalla y las notificaciones a la vez
        val f = Ficha("com.vigila.todo", "Vigilante", sistema = false, deTienda = false,
            accesibilidad = true, notificaciones = true, sinOptimizarBateria = true,
            concedidos = setOf(Evaluacion.MICRO, Evaluacion.UBICACION_FONDO))
        assertEquals(Bloque.SOSPECHOSO, ev.evalua(f)!!.bloque)
    }

    @Test
    fun sinCapacidadDeEspiarNoEsSospechosa() {
        // Muchos puntos pero ni accesibilidad, ni notificaciones, ni administrador
        val f = Ficha("com.juego", "Juego", sistema = false, conIcono = false, deTienda = false,
            sinOptimizarBateria = true, concedidos = setOf(Evaluacion.MICRO, Evaluacion.CAMARA))
        assertNull(ev.evalua(f))
    }

    @Test
    fun lasDelSistemaNoSeJuzganPorConducta() {
        val f = Ficha("com.android.systemui", "System UI", sistema = true, conIcono = false,
            accesibilidad = true, notificaciones = true, administrador = true,
            concedidos = setOf(Evaluacion.MICRO, Evaluacion.CAMARA, Evaluacion.UBICACION_FONDO))
        assertNull(ev.evalua(f))
    }

    @Test
    fun subdominioDeUnC2() {
        val red = listOf(Contacto("com.notas", "x1.protocol-a610.copy9.com"))
        val h = ev.evalua(limpia("com.notas", "Notas"), red)!!
        assertEquals(Bloque.STALKERWARE, h.bloque)
        assertTrue(h.motivos.any { it is Motivo.C2 })
    }

    @Test
    fun unC2NoSeCuentaTambienComoWeb() {
        val red = listOf(Contacto("com.notas", "protocol-a610.copy9.com"))
        val h = ev.evalua(limpia("com.notas", "Notas"), red)!!
        assertTrue(h.motivos.any { it is Motivo.C2 })
        assertTrue(h.motivos.none { it is Motivo.Conducta && it.cual == Rasgo.WEB_DEL_FABRICANTE })
    }

    @Test
    fun dominioNuevoQueResuelveAUnaIpDeC2() {
        val red = listOf(Contacto("com.notas", "nunca-visto.example", respuestas = listOf("69.64.74.239")))
        val h = ev.evalua(limpia("com.notas", "Notas"), red)!!
        assertEquals(Bloque.STALKERWARE, h.bloque)
        val m = h.motivos.filterIsInstance<Motivo.IpDeC2>().single()
        assertEquals("69.64.74.239", m.ip)
        assertEquals("TheTruthSpy", m.familia.nombre)
    }

    @Test
    fun conexionDirectaAUnaIpDeC2() {
        val h = ev.evalua(limpia("com.notas"), listOf(Contacto("com.notas", "69.64.74.239")))
        assertNotNull(h)
    }

    @Test
    fun c2DeUnPaqueteQueNoEstaEnLaListaNoSePierde() {
        val red = listOf(Contacto("com.fantasma", "my.thetruthspy.com"))
        val inf = ev.analiza(listOf(limpia("org.mozilla.firefox", "Firefox")), red)
        assertEquals(listOf("my.thetruthspy.com"), inf.redSinDueno.map { it.contacto.destino })
        assertTrue(inf.redSinDueno.single().motivos.isNotEmpty())
    }

    @Test
    fun informeConRedSinDuenoYCarpetas() {
        val red = listOf(
            Contacto(null, "my.thetruthspy.com"),
            Contacto(null, "www.wikipedia.org"),
        )
        val carpetas = listOf(
            Carpeta("/storage/emulated/0/.sysdata", ficheros = 40, grabaciones = 12, imagenes = 0, basesDeDatos = 1, conNomedia = true, hace = 0),
            Carpeta("/storage/emulated/0/DCIM/.thumbnails", ficheros = 900, grabaciones = 0, imagenes = 900, basesDeDatos = 0, conNomedia = true, hace = 0),
        )
        val inf = ev.analiza(listOf(limpia("org.mozilla.firefox", "Firefox")), red, carpetas)
        assertTrue(inf.hallazgos.isEmpty())
        assertEquals(listOf("my.thetruthspy.com"), inf.redSinDueno.map { it.contacto.destino })
        assertEquals(listOf("/storage/emulated/0/.sysdata"), inf.carpetas.map { it.ruta })
        assertTrue(!inf.limpio)
    }

    @Test
    fun carpetaOcultaSeAtribuyeASuApp() {
        val f = limpia("com.systemservice")
        val c = Carpeta("/storage/emulated/0/.com.systemservice/rec", 8, grabaciones = 8, imagenes = 0, basesDeDatos = 0, conNomedia = true, hace = 0)
        val inf = ev.analiza(listOf(f), carpetas = listOf(c))
        assertTrue(inf.carpetas.isEmpty())
        val h = inf.hallazgos.single()
        assertTrue(h.motivos.any { it is Motivo.Conducta && it.cual == Rasgo.CARPETA_OCULTA })
    }

    @Test
    fun carpetaDeUnaAppLimpiaNoSePierde() {
        val c = Carpeta("/storage/emulated/0/.org.mozilla.firefox", 6, grabaciones = 6, imagenes = 0, basesDeDatos = 0, conNomedia = true, hace = 0)
        val inf = ev.analiza(listOf(limpia("org.mozilla.firefox", "Firefox")), carpetas = listOf(c))
        assertTrue(inf.hallazgos.isEmpty())
        assertEquals(listOf(c.ruta), inf.carpetas.map { it.ruta })
    }

    @Test
    fun paqueteCortoNoSeAtribuyePorTrozos() {
        val f = Ficha("com.a", "A", sistema = false, deTienda = false, notificaciones = true, administrador = true, sinOptimizarBateria = true)
        val c = Carpeta("/storage/emulated/0/.com.android.backup", 9, grabaciones = 9, imagenes = 0, basesDeDatos = 0, conNomedia = true, hace = 0)
        val inf = ev.analiza(listOf(f), carpetas = listOf(c))
        val h = inf.hallazgos.single()
        assertTrue(h.motivos.none { it is Motivo.Conducta && it.cual == Rasgo.CARPETA_OCULTA })
        assertEquals(1, inf.carpetas.size)
    }

    @Test
    fun navegadorQueAbreLaWebDeMspyNoEsStalkerware() {
        val chrome = Ficha("com.android.chrome", "Chrome", sistema = true)
        assertNull(ev.evalua(chrome, listOf(Contacto("com.android.chrome", "www.mspy.com"))))
        val otro = Ficha("org.mozilla.firefox", "Firefox", sistema = false, deTienda = true)
        assertNull(ev.evalua(otro, listOf(Contacto("org.mozilla.firefox", "copy9.com"))))
    }

    @Test
    fun webDelFabricanteYTraficoConstante() {
        val f = Ficha("com.abc", "Bloc", sistema = false, deTienda = false, notificaciones = true)
        val red = listOf(Contacto("com.abc", "www.mspy.com"), Contacto("com.abc", "api.ejemplo.net", veces = 9))
        val h = ev.evalua(f, red)
        // La web del fabricante no es una firma: puede ser alguien leyendo sobre mSpy
        assertTrue(h == null || h.bloque == Bloque.SOSPECHOSO)
        if (h != null) {
            val r = h.motivos.filterIsInstance<Motivo.Conducta>().map { it.cual }
            assertTrue(Rasgo.TRAFICO_CONSTANTE in r)
        }
    }

    @Test
    fun ordenDelInforme() {
        val fichas = listOf(
            Ficha("com.abc.def", "Linterna", sistema = false, deTienda = false,
                notificaciones = true, administrador = true, sinOptimizarBateria = true),
            limpia("org.findmykids.app"),
            limpia("com.systemservice"),
        )
        val bloques = ev.analiza(fichas).hallazgos.map { it.bloque }
        assertEquals(listOf(Bloque.STALKERWARE, Bloque.CONTROL_PARENTAL, Bloque.SOSPECHOSO), bloques)
    }

    @Test
    fun instaladorOlvidadoEnDescargas() {
        val bueno = Instalador("/storage/emulated/0/Download/juego.apk", "00".repeat(32))
        val malo = Instalador("/storage/emulated/0/Download/update.apk",
            "2f3bc9ebe8c249f0416f5b0367f34b4b8f6aaa7d351dc5b4912fe2558491b6b7")
        val conYara = Instalador("/storage/emulated/0/Download/x.apk", null, listOf("mspy"))
        val inf = ev.analiza(emptyList(), instaladores = listOf(bueno, malo, conYara))
        assertEquals(listOf(malo.ruta, conYara.ruta), inf.instaladores.map { it.instalador.ruta })
        assertEquals("HelloSpy", (inf.instaladores[0].motivos.single() as Motivo.Muestra).familia.nombre)
        assertTrue(!inf.limpio)
    }

    @Test
    fun disfracesDeNombre() {
        listOf("System Update", "Servicio Wi-Fi", "Google Services Framework", "Actualización de seguridad", "WiFi Sync")
            .forEach { assertTrue(it, Evaluacion.pareceDelSistema(it)) }
        listOf("WhatsApp", "Calculadora", "Spotify", "Banco Santander")
            .forEach { assertTrue(it, !Evaluacion.pareceDelSistema(it)) }
    }

    // Perfiles sacados de las muestras reales instaladas en el emulador (auditoría 2026-12-07)
    private val boot = setOf(Evaluacion.ARRANQUE)
    private val letMeSpy = Ficha("com.variante.nueva1", "LetMeSpy", sistema = false, deTienda = false, pedidos = boot,
        concedidos = setOf("android.permission.READ_SMS", "android.permission.RECEIVE_SMS", "android.permission.READ_CALL_LOG",
            "android.permission.PROCESS_OUTGOING_CALLS", "android.permission.READ_CONTACTS", Evaluacion.UBICACION_FONDO,
            "android.permission.ACCESS_FINE_LOCATION"))

    @Test
    fun stalkerwareQueSoloPidePermisosNormales() {
        val h = ev.evalua(letMeSpy)!!
        assertEquals(Bloque.SOSPECHOSO, h.bloque)
        assertEquals(setOf(Dato.SMS, Dato.LLAMADAS, Dato.UBICACION), h.lee.keys)
        assertTrue(!h.bloque.tildada)
    }

    @Test
    fun siTrabajaSinQueLaAbranEsEspionaje() {
        val f = letMeSpy.copy(abiertaEnSemana = false, enviado = 30L shl 20, enPantalla = 0)
        val h = ev.evalua(f)!!
        assertEquals(Bloque.ESPIONAJE, h.bloque)
        val r = h.motivos.filterIsInstance<Motivo.Conducta>().map { it.cual }
        assertTrue(Rasgo.SIN_ABRIR in r && Rasgo.ENVIO_EN_FONDO in r)
        // El motivo lleva los días de verdad, y si nunca se abrió desde que se instaló
        fun detalle(x: Ficha) = ev.evalua(x)!!.motivos.filterIsInstance<Motivo.Conducta>().first { it.cual == Rasgo.SIN_ABRIR }.detalle
        assertEquals("23", detalle(f.copy(diasSinAbrir = 23)))
        assertEquals("nunca:40", detalle(f.copy(diasSinAbrir = 40, nuncaAbierta = true)))
        assertEquals("", detalle(f))
    }

    @Test
    fun archivosYUbicacionComoShadySpy() {
        val f = Ficha("com.variante.nueva2", "ShadySpy", sistema = false, deTienda = false, todosLosArchivos = true,
            pedidos = setOf("android.permission.FOREGROUND_SERVICE"),
            concedidos = setOf("android.permission.ACCESS_FINE_LOCATION", "android.permission.READ_MEDIA_IMAGES"))
        val h = ev.evalua(f)!!
        assertEquals(Bloque.SOSPECHOSO, h.bloque)
        assertEquals(setOf(Dato.ARCHIVOS, Dato.UBICACION), h.lee.keys)
    }

    @Test
    fun notificacionesYUbicacionComoTrackView() {
        val f = Ficha("com.variante.nueva3", "TrackView", sistema = false, deTienda = false, notificaciones = true,
            sinOptimizarBateria = true, pedidos = boot,
            concedidos = setOf(Evaluacion.UBICACION_FONDO, Evaluacion.MICRO, Evaluacion.CAMARA))
        assertEquals(Bloque.SOSPECHOSO, ev.evalua(f)!!.bloque)
    }

    @Test
    fun mensajeriaBajadaDeSuWebNoSale() {
        // WhatsApp o Telegram desde su web: cámara, micro, fotos, contactos y ubicación en directo
        val f = Ficha("com.whatsapp", "WhatsApp", sistema = false, deTienda = false, abiertaEnSemana = true,
            pedidos = boot + setOf("android.permission.FOREGROUND_SERVICE", "android.permission.FOREGROUND_SERVICE_LOCATION"),
            concedidos = setOf(Evaluacion.MICRO, Evaluacion.CAMARA, "android.permission.READ_CONTACTS",
                "android.permission.READ_MEDIA_IMAGES", "android.permission.ACCESS_FINE_LOCATION"),
            enviado = 450L shl 20, enPantalla = 5L * 3600 * 1000)
        assertNull(ev.evalua(f))
    }

    @Test
    fun lasDeTiendaNoSalenPorLoQueLeen() {
        assertNull(ev.evalua(letMeSpy.copy(deTienda = true)))
    }

    @Test
    fun accesibilidadQueLeeWhatsapp() {
        val f = Ficha("com.notas", "Notas", sistema = false, deTienda = false, accesibilidad = true, leeVentanas = true,
            accesibilidadVigila = listOf("com.whatsapp", "com.instagram.android", "com.android.chrome"),
            concedidos = setOf(Evaluacion.MICRO))
        val h = ev.evalua(f)
        assertEquals("com.whatsapp, com.instagram.android", ev.lee(f)[Dato.MENSAJES])
        // Lee mensajes y tiene micro, pero a la vista: no basta para la regla nueva ni para la de puntos
        assertNull(h)
        assertEquals(Bloque.ESPIONAJE, ev.evalua(f.copy(conIcono = false))!!.bloque)
    }

    @Test
    fun tecladoDeFueraEsDatoAjeno() {
        val f = Ficha("com.teclas", "Teclado", sistema = false, deTienda = false, teclado = true,
            concedidos = setOf("android.permission.READ_SMS"))
        assertEquals(setOf(Dato.TECLADO, Dato.SMS), ev.lee(f).keys)
        assertEquals(Bloque.SOSPECHOSO, ev.evalua(f)!!.bloque)
    }

    @Test
    fun ipsCompartidasDeCloudflareNoSonC2() {
        assertTrue(Compartidas.es("104.26.15.56"))
        assertTrue(Compartidas.es("172.67.73.2"))
        assertTrue(!Compartidas.es("176.9.42.16"))
        assertTrue(!Compartidas.es("no es una ip"))
        // aleteia.org resolvía a tres IPs que Echap tiene como C2 de iKeyMonitor
        val navegador = Ficha("org.mozilla.firefox", "Firefox", sistema = false, deTienda = true)
        val red = listOf(Contacto("org.mozilla.firefox", "aleteia.org", listOf("104.26.14.56", "104.26.15.56", "172.67.73.2")))
        assertNull(ev.evalua(navegador, red))
        assertTrue(indice.ipsDeC2().none(Compartidas::es))
        assertTrue(indice.ipsDeC2().isNotEmpty())
    }

    @Test
    fun mensajeriaOficialSeReconocePorSuCertificado() {
        // Tal como las lee el emulador: registro de llamadas, SMS recibidos, ubicación en directo
        val pedidos = setOf("android.permission.FOREGROUND_SERVICE", "android.permission.FOREGROUND_SERVICE_LOCATION")
        val concedidos = setOf("android.permission.READ_CALL_LOG", "android.permission.RECEIVE_SMS",
            "android.permission.ACCESS_FINE_LOCATION", Evaluacion.MICRO, Evaluacion.CAMARA)
        val whatsapp = Ficha("com.whatsapp", "WhatsApp", sistema = false, deTienda = false, pedidos = pedidos,
            concedidos = concedidos, certificados = listOf("38A0F7D505FE18FEC64FBF343ECAAAF310DBD799", "8B0DEBF9516AF037C9BE2F539584B97FE9781764"))
        assertNull(ev.evalua(whatsapp))
        // El mismo paquete firmado por otro no es WhatsApp: se juzga como cualquiera
        val falsa = whatsapp.copy(certificados = listOf("0000000000000000000000000000000000000000"),
            concedidos = concedidos + "android.permission.READ_SMS")
        assertEquals(Bloque.SOSPECHOSO, ev.evalua(falsa)!!.bloque)
    }

    @Test
    fun recibirSmsNoEsLeerLaBandeja() {
        val f = Ficha("com.banco", "Banco", sistema = false, deTienda = false,
            concedidos = setOf("android.permission.RECEIVE_SMS", "android.permission.ACCESS_FINE_LOCATION"))
        assertTrue(Dato.SMS !in ev.lee(f))
    }

    @Test
    fun appLegitimaNoCaePorUnaListaConSuPaquete() {
        // Una lista de firmas que trae por error el paquete de WhatsApp: la de verdad, con el
        // certificado de WhatsApp, no sale como stalkerware. Una copia firmada por otro, sí.
        val mala = Familia("Mala", Tipo.STALKERWARE, paquetes = listOf("com.whatsapp"),
            certificados = listOf("38A0F7D505FE18FEC64FBF343ECAAAF310DBD799"))
        val ev = Evaluacion(Indice(Firmas(Firmas.FORMATO, "", "", listOf(mala), emptyMap())))
        val buena = Ficha("com.whatsapp", "WhatsApp", sistema = false, deTienda = false,
            certificados = listOf("38A0F7D505FE18FEC64FBF343ECAAAF310DBD799"))
        assertNull(ev.evalua(buena))
        // Por el paquete sí cae una copia firmada por otro
        val copia = buena.copy(certificados = listOf("0000000000000000000000000000000000000000"))
        assertEquals(Bloque.STALKERWARE, ev.evalua(copia)!!.bloque)
    }

    @Test
    fun dominiosCompartidosNoSonC2() {
        // Si una lista trae entero un dominio que reparte subdominios, no puede marcar a todos
        val mala = Familia("Mala", Tipo.STALKERWARE, c2 = C2(dominios = listOf("appspot.com", "com", "12d60.appspot.com")))
        val i = Indice(Firmas(Firmas.FORMATO, "", "", listOf(mala), emptyMap()))
        assertTrue(i.c2("cualquiera.appspot.com").isEmpty())
        assertTrue(i.c2("ejemplo.com").isEmpty())
        assertEquals("Mala", i.c2("12d60.appspot.com").single().nombre)
    }
}
