/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.motor

// Las firmas preparadas para buscar rápido. Un mismo paquete o certificado puede estar en
// varias familias (son marcas distintas del mismo fabricante), por eso todo devuelve listas.
class Indice(val firmas: Firmas) {
    private val porPaquete = HashMap<String, MutableList<Familia>>()
    private val porCertificado = HashMap<String, MutableList<Familia>>()
    private val porC2 = HashMap<String, MutableList<Familia>>()
    private val porIp = HashMap<String, MutableList<Familia>>()
    private val porWeb = HashMap<String, MutableList<Familia>>()

    init {
        for (f in firmas.familias) {
            f.paquetes.forEach { porPaquete.getOrPut(it) { mutableListOf() } += f }
            f.certificados.forEach { porCertificado.getOrPut(huella(it)) { mutableListOf() } += f }
            // Echap pone algunas webs comerciales también como C2. Esas no cuentan como firma:
            // si no, un navegador que abre la web de mSpy saldría como stalkerware.
            val webs = f.webs.map(::dominio).toSet()
            f.c2.dominios.map(::dominio).filter { it !in webs && concreto(it) }.forEach { porC2.getOrPut(it) { mutableListOf() } += f }
            f.c2.ips.filterNot(Compartidas::es).forEach { porIp.getOrPut(it.trim()) { mutableListOf() } += f }
            f.webs.map(::dominio).filter(::concreto).forEach { porWeb.getOrPut(it) { mutableListOf() } += f }
        }
    }

    fun paquete(p: String): List<Familia> = porPaquete[p].orEmpty()

    fun certificado(sha1: String): List<Familia> = porCertificado[huella(sha1)].orEmpty()

    fun muestra(sha256: String): Familia? =
        firmas.muestras[sha256.trim().lowercase()]?.let { firmas.familias[it] }

    fun ip(ip: String): List<Familia> = porIp[ip.trim()].orEmpty()

    // Las IPs de C2 que se pueden vigilar en la captura: sin las compartidas por miles de webs
    fun ipsDeC2(): List<String> = porIp.keys.sorted()

    // Vale el dominio exacto o cualquier subdominio suyo: "a.b.mspy.com" cae en "mspy.com"
    fun c2(nombre: String): List<Familia> = busca(porC2, nombre)

    fun web(nombre: String): List<Familia> = busca(porWeb, nombre)

    private fun busca(mapa: Map<String, List<Familia>>, nombre: String): List<Familia> {
        var d = dominio(nombre)
        while (d.isNotEmpty()) {
            mapa[d]?.let { return it }
            val punto = d.indexOf('.')
            if (punto < 0) break
            d = d.substring(punto + 1)
        }
        return emptyList()
    }

    companion object {
        fun dominio(d: String) = d.trim().lowercase().trimEnd('.')

        // Un dominio sin punto o uno de los que reparten subdominios a cualquiera haría saltar a
        // miles de webs que no tienen nada que ver: si una lista lo trae entero, no se usa
        fun concreto(d: String) = '.' in d && d !in COMPARTIDOS

        private val COMPARTIDOS = setOf(
            "ddns.net", "duckdns.org", "no-ip.com", "no-ip.org", "no-ip.biz", "no-ip.info", "hopto.org",
            "zapto.org", "servehttp.com", "sytes.net", "myftp.org", "ngrok.io", "ngrok-free.app",
            "appspot.com", "firebaseio.com", "firebaseapp.com", "web.app", "herokuapp.com", "github.io",
            "blogspot.com", "000webhostapp.com", "netlify.app", "vercel.app", "pages.dev", "workers.dev",
            "cloudfront.net", "amazonaws.com", "azurewebsites.net", "googleapis.com", "glitch.me",
        )

        // Acepta "ab:cd:…" o "abcd…" en cualquier caja
        fun huella(c: String) = c.replace(":", "").trim().uppercase()
    }
}
