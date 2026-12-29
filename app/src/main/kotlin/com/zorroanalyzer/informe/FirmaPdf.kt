/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.informe

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

// Firma un PDF dentro del propio fichero, como lo hacen Acrobat y los demás: se le añade al final
// una actualización con un objeto de firma, un campo de firma en la primera página y el catálogo
// con su formulario. La firma cubre todo el fichero menos el hueco donde va ella misma.
// Está hecho para el PDF que genera Android (tabla de objetos clásica, sin objetos comprimidos).
object FirmaPdf {
    // Lo que se reserva para la firma CMS: la cadena de la atestación y el sello de tiempo caben de sobra
    private const val HUECO = 32 * 1024

    fun firma(pdf: ByteArray, unixMs: Long, motivo: String, cms: (ByteArray) -> ByteArray): ByteArray {
        val t = String(pdf, Charsets.ISO_8859_1)
        val anterior = Regex("startxref\\s+(\\d+)\\s+%%EOF\\s*$").find(t)?.groupValues?.get(1)?.toLong()
            ?: throw IOException("PDF sin startxref")
        val trailer = t.substring(t.lastIndexOf("trailer"))
        if ("/Encrypt" in trailer) throw IOException("PDF cifrado")
        val tam = numero(trailer, "/Size (\\d+)")
        val raiz = numero(trailer, "/Root (\\d+) 0 R")
        val info = Regex("/Info (\\d+) 0 R").find(trailer)?.groupValues?.get(1)
        val catalogo = objeto(t, raiz)
        val paginas = numero(catalogo, "/Pages (\\d+) 0 R")
        val primera = numero(objeto(t, paginas), "/Kids\\s*\\[\\s*(\\d+) 0 R")
        val pagina = objeto(t, primera)
        if ("/Annots" in pagina || "/AcroForm" in catalogo) throw IOException("el PDF ya tiene formularios o anotaciones")

        val nFirma = tam
        val nCampo = tam + 1
        val partes = linkedMapOf<Int, String>()
        partes[nFirma] = "<</Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached" +
            " /Name (Zorro Analyzer) /Reason ${utf16(motivo)} /M (${fecha(unixMs)})" +
            " /ByteRange [0 ${"0".repeat(10)} ${"0".repeat(10)} ${"0".repeat(10)}]" +
            " /Contents <${"0".repeat(HUECO * 2)}>>>"
        partes[nCampo] = "<</Type /Annot /Subtype /Widget /FT /Sig /T (Firma) /V $nFirma 0 R" +
            " /F 132 /Rect [0 0 0 0] /P $primera 0 R>>"
        partes[primera] = sinCierre(pagina) + " /Annots [$nCampo 0 R]>>"
        partes[raiz] = sinCierre(catalogo) + " /AcroForm <</Fields [$nCampo 0 R] /SigFlags 3>>>>"

        // La actualización se escribe al final, con su propia tabla de objetos que apunta a la anterior
        val sb = StringBuilder("\n")
        val donde = sortedMapOf<Int, Long>()
        for ((n, cuerpo) in partes) {
            donde[n] = pdf.size + sb.length.toLong()
            sb.append("$n 0 obj\n$cuerpo\nendobj\n")
        }
        val tabla = pdf.size + sb.length.toLong()
        sb.append("xref\n")
        for ((n, pos) in donde) sb.append("$n 1\n").append("%010d 00000 n \n".format(pos))
        sb.append("trailer\n<</Size ${tam + 2} /Root $raiz 0 R")
        info?.let { sb.append(" /Info $it 0 R") }
        sb.append(" /Prev $anterior>>\nstartxref\n$tabla\n%%EOF\n")

        val salida = ByteArrayOutputStream().apply { write(pdf); write(sb.toString().toByteArray(Charsets.ISO_8859_1)) }.toByteArray()

        // Lo que cubre la firma: todo menos el hueco de /Contents, con sus < >
        val texto = String(salida, Charsets.ISO_8859_1)
        val inicio = texto.indexOf("/Contents <", pdf.size) + "/Contents ".length
        val fin = texto.indexOf('>', inicio) + 1
        val rango = "0 %010d %010d %010d".format(inicio, fin, salida.size - fin)
        val posRango = texto.indexOf("/ByteRange [", pdf.size) + "/ByteRange [".length
        rango.toByteArray(Charsets.ISO_8859_1).copyInto(salida, posRango)

        val cubierto = ByteArrayOutputStream().apply {
            write(salida, 0, inicio)
            write(salida, fin, salida.size - fin)
        }.toByteArray()
        val firma = cms(cubierto)
        if (firma.size > HUECO) throw IOException("la firma no cabe en el hueco reservado")
        val hex = firma.joinToString("") { "%02X".format(it) }
        hex.toByteArray(Charsets.ISO_8859_1).copyInto(salida, inicio + 1)
        return salida
    }

    private fun numero(texto: String, patron: String): Int =
        Regex(patron).find(texto)?.groupValues?.get(1)?.toInt() ?: throw IOException("PDF sin $patron")

    private fun objeto(t: String, n: Int): String =
        Regex("(?s)(?:^|\\n)$n 0 obj\\s*(.*?)\\s*endobj").findAll(t).lastOrNull()?.groupValues?.get(1)
            ?: throw IOException("PDF sin el objeto $n")

    // El diccionario sin el ">>" del final, para añadirle entradas
    private fun sinCierre(d: String): String {
        val i = d.lastIndexOf(">>")
        if (i < 0) throw IOException("diccionario PDF raro")
        return d.substring(0, i)
    }

    // Texto en UTF-16 como pide PDF para lo que no es ASCII: <FEFF...>
    private fun utf16(s: String) = "<FEFF" + s.toByteArray(Charsets.UTF_16BE).joinToString("") { "%02X".format(it) } + ">"

    private fun fecha(ms: Long): String =
        "D:" + SimpleDateFormat("yyyyMMddHHmmss", Locale.ROOT).apply { timeZone = TimeZone.getTimeZone("UTC") }.format(Date(ms)) + "Z"
}
