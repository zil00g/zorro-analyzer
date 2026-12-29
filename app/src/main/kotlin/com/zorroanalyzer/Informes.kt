/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer

import android.content.Context
import com.zorroanalyzer.motor.Bloque
import com.zorroanalyzer.motor.Carpeta
import com.zorroanalyzer.motor.Contacto
import com.zorroanalyzer.motor.Dato
import com.zorroanalyzer.motor.Familia
import com.zorroanalyzer.motor.Ficha
import com.zorroanalyzer.motor.Hallazgo
import com.zorroanalyzer.motor.HallazgoInstalador
import com.zorroanalyzer.motor.HallazgoRed
import com.zorroanalyzer.motor.Informe
import com.zorroanalyzer.motor.Instalador
import com.zorroanalyzer.motor.Motivo
import com.zorroanalyzer.motor.Rasgo
import com.zorroanalyzer.motor.Tipo
import com.zorroanalyzer.motor.Uso
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

// Los informes se guardan en la carpeta privada de la app, que solo puede leer Zorro Analyzer y
// que no entra en las copias de seguridad. Así no se pierden al ir a Ajustes ni al volver atrás,
// y siguen ahí hasta que la persona los limpia. Un JSON por caso, con org.json de Android.
object Informes {
    private const val CARPETA = "informes"
    private const val FORMATO = 1

    class Resumen(val id: String, val inicio: Long, val hallazgos: Int, val limpio: Boolean)

    private fun carpeta(ctx: Context) = File(ctx.filesDir, CARPETA)

    fun guarda(ctx: Context, caso: Caso) = runCatching {
        val d = carpeta(ctx).apply { mkdirs() }
        val tmp = File(d, caso.id + ".nuevo")
        tmp.writeText(json(ctx, caso).toString())
        tmp.renameTo(File(d, caso.id + ".json"))
    }

    fun abre(ctx: Context, id: String): Caso? = runCatching {
        // El id va en el nombre del fichero: no se acepta nada que pueda salir de la carpeta
        require(Regex("[A-Za-z0-9-]+").matches(id))
        caso(ctx, JSONObject(File(carpeta(ctx), "$id.json").readText()))
    }.getOrNull()

    // Del más nuevo al más viejo. Los que no se puedan leer no salen.
    fun lista(ctx: Context): List<Resumen> =
        carpeta(ctx).listFiles { f -> f.name.endsWith(".json") }.orEmpty().mapNotNull { f ->
            runCatching {
                val o = JSONObject(f.readText())
                Resumen(o.getString("id"), o.getLong("inicio"), o.getInt("hallazgos"), o.getBoolean("limpio"))
            }.getOrNull()
        }.sortedByDescending { it.inicio }

    fun limpia(ctx: Context) = carpeta(ctx).deleteRecursively()

    // ---- a JSON ----

    private fun json(ctx: Context, c: Caso) = JSONObject().apply {
        put("formato", FORMATO)
        put("id", c.id)
        put("inicio", c.inicio)
        put("fin", c.fin)
        put("dispositivo", c.dispositivo)
        put("android", c.android)
        put("firmas", c.firmas)
        put("apps", c.apps)
        put("hallazgos", c.informe.hallazgos.count { it.bloque.alarma } + c.informe.instaladores.size +
            c.informe.carpetas.size + c.informe.redSinDueno.size)
        put("limpio", c.informe.limpio)
        put("informe", informe(c.informe))
        put("avisos", lista(c.avisos) { JSONObject().put("aviso", it.aviso.name).put("detalle", it.detalle) })
        put("enOtroEspacio", lista(c.enOtroEspacio, ::ficha))
        put("pasos", JSONObject().apply { c.pasos.forEach { (f, p) -> paso(ctx, p)?.let { put(f.name, it) } } })
        put("commit", c.commit)
        put("commitTrails", c.commitTrails)
        put("sinAccesoDeUso", c.sinAccesoDeUso)
        c.redCapturada?.let { put("redCapturada", it) }
        put("redPrevista", c.redPrevista)
    }

    private fun <T> lista(l: Collection<T>, f: (T) -> Any): JSONArray = JSONArray().apply { l.forEach { put(f(it)) } }

    private fun textos(l: Collection<String>) = lista(l) { it }

    // Los motivos de las fases omitidas son recursos de texto. Se guarda su nombre y no su número,
    // que cambia de una versión de la app a otra.
    private fun paso(ctx: Context, p: Paso): JSONObject? = when (p) {
        is Paso.Hecha -> JSONObject().put("hecha", p.detalle)
        is Paso.Omitida -> JSONObject().put("omitida", ctx.resources.getResourceEntryName(p.motivo))
        else -> null
    }

    private fun informe(i: Informe) = JSONObject().apply {
        put("hallazgos", lista(i.hallazgos) { h ->
            JSONObject()
                .put("ficha", ficha(h.ficha))
                .put("bloque", h.bloque.name)
                .put("motivos", lista(h.motivos, ::motivo))
                .put("lee", JSONObject().apply { h.lee.forEach { (d, s) -> put(d.name, s) } })
        })
        put("carpetas", lista(i.carpetas) { c ->
            JSONObject().put("ruta", c.ruta).put("ficheros", c.ficheros).put("grabaciones", c.grabaciones)
                .put("imagenes", c.imagenes).put("basesDeDatos", c.basesDeDatos).put("conNomedia", c.conNomedia).put("hace", c.hace)
        })
        put("redSinDueno", lista(i.redSinDueno) { r ->
            JSONObject().put("contacto", contacto(r.contacto)).put("motivos", lista(r.motivos, ::motivo))
        })
        put("instaladores", lista(i.instaladores) { h ->
            val a = h.instalador
            JSONObject().put("ruta", a.ruta).put("sha256", a.sha256 ?: JSONObject.NULL).put("reglasYara", textos(a.reglasYara))
                .put("bytes", a.bytes).put("modificado", a.modificado).put("motivos", lista(h.motivos, ::motivo))
        })
    }

    private fun contacto(c: Contacto) = JSONObject()
        .put("paquete", c.paquete ?: JSONObject.NULL).put("destino", c.destino)
        .put("respuestas", textos(c.respuestas)).put("veces", c.veces)

    // De la familia solo hace falta lo que sale en el informe: el nombre y qué tipo de programa es
    private fun familia(f: Familia) = JSONObject().put("nombre", f.nombre).put("tipo", f.tipo.name)

    private fun motivo(m: Motivo): JSONObject = when (m) {
        is Motivo.Paquete -> JSONObject().put("m", "paquete").put("familia", familia(m.familia))
        is Motivo.Certificado -> JSONObject().put("m", "certificado").put("sha1", m.sha1).put("familia", familia(m.familia))
        is Motivo.Muestra -> JSONObject().put("m", "muestra").put("sha256", m.sha256).put("familia", familia(m.familia))
        is Motivo.Yara -> JSONObject().put("m", "yara").put("regla", m.regla)
        is Motivo.C2 -> JSONObject().put("m", "c2").put("destino", m.destino).put("familia", familia(m.familia))
        is Motivo.IpDeC2 -> JSONObject().put("m", "ipdec2").put("dominio", m.dominio).put("ip", m.ip).put("familia", familia(m.familia))
        is Motivo.Conducta -> JSONObject().put("m", "conducta").put("cual", m.cual.name).put("detalle", m.detalle)
        is Motivo.Conocida -> JSONObject().put("m", "conocida").put("uso", m.uso.name)
    }

    private fun ficha(f: Ficha) = JSONObject().apply {
        put("paquete", f.paquete)
        put("nombre", f.nombre)
        put("sistema", f.sistema)
        put("certificados", textos(f.certificados))
        put("certificados256", textos(f.certificados256))
        put("sha256", f.sha256 ?: JSONObject.NULL)
        put("reglasYara", textos(f.reglasYara))
        put("conIcono", f.conIcono)
        put("accesibilidad", f.accesibilidad)
        put("notificaciones", f.notificaciones)
        put("administrador", f.administrador)
        put("sinOptimizarBateria", f.sinOptimizarBateria)
        put("deTienda", f.deTienda ?: JSONObject.NULL)
        put("concedidos", textos(f.concedidos))
        put("usos24h", f.usos24h ?: JSONObject.NULL)
        put("enOtroEspacio", f.enOtroEspacio)
        put("instalada", f.instalada ?: JSONObject.NULL)
        put("actualizada", f.actualizada ?: JSONObject.NULL)
        put("instaladaDesde", f.instaladaDesde ?: JSONObject.NULL)
        put("pedidos", textos(f.pedidos))
        put("accesibilidadVigila", f.accesibilidadVigila?.let(::textos) ?: JSONObject.NULL)
        put("leeVentanas", f.leeVentanas)
        put("todosLosArchivos", f.todosLosArchivos)
        put("superposicion", f.superposicion)
        put("teclado", f.teclado)
        put("enviado", f.enviado ?: JSONObject.NULL)
        put("enPantalla", f.enPantalla ?: JSONObject.NULL)
        put("abiertaEnSemana", f.abiertaEnSemana ?: JSONObject.NULL)
        put("diasSinAbrir", f.diasSinAbrir ?: JSONObject.NULL)
        put("nuncaAbierta", f.nuncaAbierta)
    }

    // ---- de JSON ----

    private fun caso(ctx: Context, o: JSONObject) = Caso(
        id = o.getString("id"),
        inicio = o.getLong("inicio"),
        fin = o.getLong("fin"),
        dispositivo = o.getString("dispositivo"),
        android = o.getString("android"),
        firmas = o.getString("firmas"),
        apps = o.getInt("apps"),
        informe = informe(o.getJSONObject("informe")),
        avisos = objetos(o.getJSONArray("avisos")) { Hallado(Aviso.valueOf(it.getString("aviso")), it.getString("detalle")) },
        enOtroEspacio = objetos(o.getJSONArray("enOtroEspacio"), ::ficha),
        pasos = o.getJSONObject("pasos").let { p ->
            Fase.entries.associateWith { f -> p.optJSONObject(f.name)?.let { paso(ctx, it) } ?: Paso.Pendiente }
        },
        commit = o.getString("commit"),
        commitTrails = o.optString("commitTrails"),
        sinAccesoDeUso = o.optBoolean("sinAccesoDeUso"),
        redCapturada = if (o.has("redCapturada")) o.getInt("redCapturada") else null,
        redPrevista = o.optInt("redPrevista"),
    )

    private fun <T> objetos(a: JSONArray, f: (JSONObject) -> T): List<T> = (0 until a.length()).map { f(a.getJSONObject(it)) }

    private fun cadenas(a: JSONArray): List<String> = (0 until a.length()).map { a.getString(it) }

    private fun JSONObject.texto(k: String): String? = if (isNull(k)) null else getString(k)

    private fun JSONObject.largo(k: String): Long? = if (isNull(k)) null else getLong(k)

    // Se busca por nombre a propósito: el número del recurso cambia entre versiones de la app
    @Suppress("DiscouragedApi")
    private fun paso(ctx: Context, o: JSONObject): Paso = when {
        o.has("hecha") -> Paso.Hecha(o.getString("hecha"))
        else -> {
            val id = ctx.resources.getIdentifier(o.getString("omitida"), "string", ctx.packageName)
            Paso.Omitida(if (id != 0) id else R.string.omitida_error)
        }
    }

    private fun informe(o: JSONObject) = Informe(
        hallazgos = objetos(o.getJSONArray("hallazgos")) { h ->
            Hallazgo(
                ficha(h.getJSONObject("ficha")),
                Bloque.valueOf(h.getString("bloque")),
                objetos(h.getJSONArray("motivos"), ::motivo),
                h.getJSONObject("lee").let { l -> l.keys().asSequence().associate { Dato.valueOf(it) to l.getString(it) } },
            )
        },
        carpetas = objetos(o.getJSONArray("carpetas")) { c ->
            Carpeta(c.getString("ruta"), c.getInt("ficheros"), c.getInt("grabaciones"), c.getInt("imagenes"),
                c.getInt("basesDeDatos"), c.getBoolean("conNomedia"), c.getLong("hace"))
        },
        redSinDueno = objetos(o.getJSONArray("redSinDueno")) { r ->
            HallazgoRed(contacto(r.getJSONObject("contacto")), objetos(r.getJSONArray("motivos"), ::motivo))
        },
        instaladores = objetos(o.getJSONArray("instaladores")) { h ->
            HallazgoInstalador(
                Instalador(h.getString("ruta"), h.texto("sha256"), cadenas(h.getJSONArray("reglasYara")), h.getLong("bytes"), h.getLong("modificado")),
                objetos(h.getJSONArray("motivos"), ::motivo),
            )
        },
    )

    private fun contacto(o: JSONObject) =
        Contacto(o.texto("paquete"), o.getString("destino"), cadenas(o.getJSONArray("respuestas")), o.getInt("veces"))

    private fun familia(o: JSONObject) = Familia(o.getString("nombre"), Tipo.valueOf(o.getString("tipo")))

    private fun motivo(o: JSONObject): Motivo = when (val m = o.getString("m")) {
        "paquete" -> Motivo.Paquete(familia(o.getJSONObject("familia")))
        "certificado" -> Motivo.Certificado(o.getString("sha1"), familia(o.getJSONObject("familia")))
        "muestra" -> Motivo.Muestra(o.getString("sha256"), familia(o.getJSONObject("familia")))
        "yara" -> Motivo.Yara(o.getString("regla"))
        "c2" -> Motivo.C2(o.getString("destino"), familia(o.getJSONObject("familia")))
        "ipdec2" -> Motivo.IpDeC2(o.getString("dominio"), o.getString("ip"), familia(o.getJSONObject("familia")))
        "conducta" -> Motivo.Conducta(Rasgo.valueOf(o.getString("cual")), o.getString("detalle"))
        "conocida" -> Motivo.Conocida(Uso.valueOf(o.getString("uso")))
        else -> error("motivo desconocido: $m")
    }

    private fun ficha(o: JSONObject) = Ficha(
        paquete = o.getString("paquete"),
        nombre = o.getString("nombre"),
        sistema = o.getBoolean("sistema"),
        certificados = cadenas(o.getJSONArray("certificados")),
        certificados256 = cadenas(o.getJSONArray("certificados256")),
        sha256 = o.texto("sha256"),
        reglasYara = cadenas(o.getJSONArray("reglasYara")),
        conIcono = o.getBoolean("conIcono"),
        accesibilidad = o.getBoolean("accesibilidad"),
        notificaciones = o.getBoolean("notificaciones"),
        administrador = o.getBoolean("administrador"),
        sinOptimizarBateria = o.getBoolean("sinOptimizarBateria"),
        deTienda = if (o.isNull("deTienda")) null else o.getBoolean("deTienda"),
        concedidos = cadenas(o.getJSONArray("concedidos")).toSet(),
        usos24h = if (o.isNull("usos24h")) null else o.getInt("usos24h"),
        enOtroEspacio = o.getBoolean("enOtroEspacio"),
        instalada = o.largo("instalada"),
        actualizada = o.largo("actualizada"),
        instaladaDesde = o.texto("instaladaDesde"),
        pedidos = cadenas(o.getJSONArray("pedidos")).toSet(),
        accesibilidadVigila = if (o.isNull("accesibilidadVigila")) null else cadenas(o.getJSONArray("accesibilidadVigila")),
        leeVentanas = o.getBoolean("leeVentanas"),
        todosLosArchivos = o.getBoolean("todosLosArchivos"),
        superposicion = o.getBoolean("superposicion"),
        teclado = o.getBoolean("teclado"),
        enviado = o.largo("enviado"),
        enPantalla = o.largo("enPantalla"),
        abiertaEnSemana = if (o.isNull("abiertaEnSemana")) null else o.getBoolean("abiertaEnSemana"),
        diasSinAbrir = if (o.isNull("diasSinAbrir")) null else o.getInt("diasSinAbrir"),
        nuncaAbierta = o.optBoolean("nuncaAbierta"),
    )
}
