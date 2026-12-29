/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.informe

import android.content.Context
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import android.os.Build
import android.text.Layout
import android.text.StaticLayout
import android.text.TextPaint
import androidx.core.content.res.ResourcesCompat
import androidx.core.graphics.withTranslation
import com.zorroanalyzer.R
import java.io.ByteArrayOutputStream

// Maqueta un informe en páginas A4: cada bloque se mide antes de dibujarlo, así se sabe cuántas
// páginas salen y el pie puede decir "página 2 de 5".
class Maqueta(private val ctx: Context, private val pie: (Int, Int) -> String) {
    private val base = ResourcesCompat.getFont(ctx, R.font.inconsolata) ?: Typeface.MONOSPACE
    private val logo = BitmapFactory.decodeResource(ctx.resources, R.drawable.zorro)
    private val bloques = mutableListOf<Bloque>()

    private fun letra(peso: Int) =
        if (Build.VERSION.SDK_INT >= 28) Typeface.create(base, peso, false)
        else Typeface.create(base, if (peso >= 600) Typeface.BOLD else Typeface.NORMAL)

    private fun pincel(t: Float, peso: Int = 400, color: Int = TEXTO) = TextPaint(Paint.ANTI_ALIAS_FLAG).apply {
        typeface = letra(peso)
        textSize = t
        this.color = color
    }

    private fun capa(texto: String, p: TextPaint, ancho: Int): StaticLayout =
        StaticLayout.Builder.obtain(texto, 0, texto.length, p, ancho)
            .setAlignment(Layout.Alignment.ALIGN_NORMAL)
            .setLineSpacing(1.5f, 1f)
            .build()

    private abstract class Bloque {
        abstract fun alto(): Float
        abstract fun dibuja(c: Canvas, y: Float)
    }

    fun titulo(texto: String) {
        val l = capa(texto, pincel(17f, 600), ANCHO)
        bloques += object : Bloque() {
            override fun alto() = l.height + 10f
            override fun dibuja(c: Canvas, y: Float) = capa(c, l, MARGEN, y + 4)
        }
    }

    fun apartado(texto: String, color: Int = SECUNDARIO) {
        val p = pincel(8.5f, 600, color).apply { letterSpacing = 0.12f }
        bloques += object : Bloque() {
            override fun alto() = 26f
            override fun dibuja(c: Canvas, y: Float) {
                val fondo = Paint().apply { this.color = FONDO }
                c.drawRect(MARGEN, y + 8, MARGEN + ANCHO, y + 24, fondo)
                c.drawRect(MARGEN, y + 8, MARGEN + 2.5f, y + 24, Paint().apply { this.color = color })
                c.drawText(texto.uppercase(), MARGEN + 9, y + 19.5f, p)
            }
        }
    }

    // Etiqueta a la izquierda y valor a la derecha, que puede ocupar varias líneas
    fun campo(etiqueta: String, valor: String) {
        val e = capa(etiqueta, pincel(8f, 400, SECUNDARIO), ETIQUETA - 8)
        val v = capa(valor, pincel(8f, 500), ANCHO - ETIQUETA)
        bloques += object : Bloque() {
            override fun alto() = maxOf(e.height, v.height) + 4f
            override fun dibuja(c: Canvas, y: Float) {
                capa(c, e, MARGEN, y + 2)
                capa(c, v, MARGEN + ETIQUETA, y + 2)
            }
        }
    }

    fun parrafo(texto: String, tam: Float = 8.5f, peso: Int = 400, color: Int = TEXTO, sangria: Float = 0f) {
        val l = capa(texto, pincel(tam, peso, color), (ANCHO - sangria).toInt())
        bloques += object : Bloque() {
            override fun alto() = l.height + 4f
            override fun dibuja(c: Canvas, y: Float) = capa(c, l, MARGEN + sangria, y + 2)
        }
    }

    fun espacio(alto: Float = 8f) {
        bloques += object : Bloque() {
            override fun alto() = alto
            override fun dibuja(c: Canvas, y: Float) {}
        }
    }

    private fun capa(c: Canvas, l: StaticLayout, x: Float, y: Float) = c.withTranslation(x, y) { l.draw(this) }

    // Reparte los bloques en páginas y devuelve el PDF ya escrito
    fun pdf(): ByteArray {
        val paginas = mutableListOf<MutableList<Pair<Bloque, Float>>>(mutableListOf())
        var y = ARRIBA
        for (b in bloques) {
            if (y + b.alto() > ABAJO && paginas.last().isNotEmpty()) {
                paginas += mutableListOf<Pair<Bloque, Float>>()
                y = ARRIBA
            }
            paginas.last() += b to y
            y += b.alto()
        }
        val doc = PdfDocument()
        paginas.forEachIndexed { i, bloquesDeLaPagina ->
            val pagina = doc.startPage(PdfDocument.PageInfo.Builder(A4_ANCHO, A4_ALTO, i + 1).create())
            val c = pagina.canvas
            membrete(c)
            bloquesDeLaPagina.forEach { (b, alto) -> b.dibuja(c, alto) }
            val p = pincel(7f, 400, TENUE)
            c.drawLine(MARGEN, ABAJO + 12, MARGEN + ANCHO, ABAJO + 12, Paint().apply { color = LINEA; strokeWidth = 0.5f })
            c.drawText(pie(i + 1, paginas.size), MARGEN, ABAJO + 24, p)
            doc.finishPage(pagina)
        }
        val salida = ByteArrayOutputStream()
        doc.writeTo(salida)
        doc.close()
        return salida.toByteArray()
    }

    private fun membrete(c: Canvas) {
        c.drawBitmap(logo, null, RectF(MARGEN, 30f, MARGEN + 34, 64f), Paint(Paint.FILTER_BITMAP_FLAG))
        c.drawText(ctx.getString(R.string.app_name), MARGEN + 44, 46f, pincel(15f, 600))
        c.drawText(ctx.getString(R.string.subtitulo), MARGEN + 44, 59f, pincel(8f, 400, SECUNDARIO))
        c.drawLine(MARGEN, 74f, MARGEN + ANCHO, 74f, Paint().apply { color = LINEA; strokeWidth = 0.6f })
    }

    companion object {
        // A4 en puntos de PDF
        const val A4_ANCHO = 595
        const val A4_ALTO = 842
        private const val MARGEN = 48f
        private const val ANCHO = A4_ANCHO - 2 * 48
        private const val ETIQUETA = 150
        private const val ARRIBA = 86f
        private const val ABAJO = A4_ALTO - 60f
        private val TEXTO = Color.rgb(0x1b, 0x1d, 0x1f)
        private val SECUNDARIO = Color.rgb(0x5f, 0x63, 0x68)
        private val TENUE = Color.rgb(0x8a, 0x8e, 0x93)
        private val FONDO = Color.rgb(0xec, 0xee, 0xf0)
        private val LINEA = Color.rgb(0xc9, 0xcc, 0xd0)
        val ROJO = Color.rgb(0xb3, 0x26, 0x1e)
        val VERDE = Color.rgb(0x2e, 0x6b, 0x3a)
        val AMBAR = Color.rgb(0x8a, 0x5a, 0x00)
    }
}
