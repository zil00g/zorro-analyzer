/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.AppOpsManager
import android.app.admin.DevicePolicyManager
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import android.os.PowerManager
import android.os.Process
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import android.view.inputmethod.InputMethodManager
import com.zorroanalyzer.motor.Ficha
import java.io.File
import java.security.MessageDigest

// Lee del teléfono lo que el motor necesita de cada app. Solo lee: no toca nada.
class Lector(private val ctx: Context) {
    private val pm = ctx.packageManager

    // Lo que dice el teléfono de todas las apps a la vez: se lee una sola vez por análisis
    class Contexto(
        val conIcono: Set<String>,
        val accesibilidad: Set<String>,
        val notificaciones: Set<String>,
        val administradores: Set<String>,
        val usos: Map<String, Int>?,
        // Por paquete: las apps que vigila su accesibilidad (vacío = todas) y si lee las ventanas
        val vigila: Map<String, Pair<List<String>, Boolean>>,
        val teclados: Set<String>,
        // Por uid: bytes enviados en 30 días. Por paquete: milisegundos en pantalla en 30 días.
        val enviado: Map<Int, Long>?,
        val enPantalla: Map<String, Long>?,
        val abiertasEnSemana: Set<String>?,
        // Por paquete: la última vez que estuvo en pantalla en el último año
        val ultimaVista: Map<String, Long>?,
    )

    class Firmas(val certificados: List<String>, val certificados256: List<String>, val sha256: String?)

    // Todo de una vez, para las pruebas. La app usa los pasos por separado para enseñar el avance.
    fun apps(avance: (Int, Int) -> Unit = { _, _ -> }): List<Ficha> {
        val t0 = System.nanoTime()
        val todas = paquetes()
        tiempos["instaladas"] = (System.nanoTime() - t0) / 1_000_000
        val firmas = todas.mapIndexed { i, p -> avance(i, todas.size); firmas(p) }
        avance(todas.size, todas.size)
        val ctx = contexto()
        return todas.indices.map { ficha(todas[it], firmas[it], ctx) }
            .also { tiempos["total"] = (System.nanoTime() - t0) / 1_000_000 }
    }

    // Milisegundos de cada parte de la última lectura, para medir
    val tiempos = LinkedHashMap<String, Long>()

    // Paso 1: qué hay instalado, sin contar a Zorro
    fun paquetes(): List<PackageInfo> = instaladas().filter { it.packageName != ctx.packageName && it.applicationInfo != null }

    // Paso 2: certificados y hash del APK
    fun firmas(p: PackageInfo): Firmas {
        val ai = p.applicationInfo!!
        val sistema = ai.flags and ApplicationInfo.FLAG_SYSTEM != 0
        val aqui = ai.flags and ApplicationInfo.FLAG_INSTALLED != 0
        // El hash solo de lo que se instaló fuera de una tienda, que es por donde entra el stalkerware y
        // lo que traen las muestras. Lo de las tiendas se coteja por paquete y certificado: leer entero
        // cada APK de Google Play son varios GB en cada análisis. También lo que está en otro espacio.
        val hash = !sistema && (!aqui || deTienda(fuente(p.packageName), false) != true)
        return Firmas(certificados(p, "SHA-1"), certificados(p, "SHA-256"), if (hash) sha256(ai.sourceDir) else null)
    }

    // Paso 3: servicios activos, administradores y actividad
    fun contexto(): Contexto {
        val uso = accesoDeUso(ctx)
        return Contexto(
            conIcono(), accesibilidad(), notificaciones(), administradores(), usos24h(),
            vigila(), teclados(), if (uso) enviado() else null, if (uso) enPantalla() else null,
            if (uso) abiertasEnSemana() else null, if (uso) ultimaVista() else null,
        )
    }

    fun ficha(p: PackageInfo, f: Firmas, c: Contexto): Ficha {
        val ai = p.applicationInfo!!
        val sistema = ai.flags and ApplicationInfo.FLAG_SYSTEM != 0
        val aqui = ai.flags and ApplicationInfo.FLAG_INSTALLED != 0
        val energia = ctx.getSystemService(PowerManager::class.java)
        val fuente = fuente(p.packageName)
        return Ficha(
            paquete = p.packageName,
            nombre = nombre(ai),
            sistema = sistema,
            certificados = f.certificados,
            certificados256 = f.certificados256,
            sha256 = f.sha256,
            conIcono = p.packageName in c.conIcono,
            accesibilidad = p.packageName in c.accesibilidad,
            notificaciones = p.packageName in c.notificaciones,
            administrador = p.packageName in c.administradores,
            sinOptimizarBateria = runCatching { energia.isIgnoringBatteryOptimizations(p.packageName) }.getOrDefault(false),
            deTienda = deTienda(fuente, sistema),
            concedidos = concedidos(p),
            usos24h = c.usos?.get(p.packageName) ?: c.usos?.let { 0 },
            enOtroEspacio = !aqui,
            instalada = p.firstInstallTime.takeIf { it > 0 },
            actualizada = p.lastUpdateTime.takeIf { it > 0 },
            instaladaDesde = fuente?.second,
            pedidos = p.requestedPermissions.orEmpty().toSet(),
            accesibilidadVigila = c.vigila[p.packageName]?.first,
            leeVentanas = c.vigila[p.packageName]?.second == true,
            todosLosArchivos = Build.VERSION.SDK_INT >= 30 && permitida(OP_ARCHIVOS, ai.uid, p.packageName),
            superposicion = permitida(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, ai.uid, p.packageName),
            teclado = p.packageName in c.teclados,
            enviado = c.enviado?.let { it[ai.uid] ?: 0 },
            enPantalla = c.enPantalla?.let { it[p.packageName] ?: 0 },
            // Una app instalada hace menos de 7 días no puede llevar 7 días sin abrirse: no se sabe
            abiertaEnSemana = c.abiertasEnSemana?.let { p.packageName in it }
                ?.takeIf { it || System.currentTimeMillis() - p.firstInstallTime >= 7 * DIA },
            diasSinAbrir = c.ultimaVista?.let { sinAbrir(p, it[p.packageName] ?: 0) }?.first,
            nuncaAbierta = c.ultimaVista?.let { sinAbrir(p, it[p.packageName] ?: 0) }?.second == true,
        )
    }

    // Cuántos días lleva sin verse en pantalla y si no se ha visto nunca desde que se instaló.
    // Android guarda poco más de un año de uso: si no hay rastro y la app es más vieja, solo se
    // puede decir que no se ha abierto en el último año.
    private fun sinAbrir(p: PackageInfo, vista: Long): Pair<Int, Boolean> {
        val ahora = System.currentTimeMillis()
        val instalada = p.firstInstallTime
        return when {
            vista > instalada -> ((ahora - vista) / DIA).toInt() to false
            ahora - instalada < 365 * DIA -> ((ahora - instalada) / DIA).toInt() to true
            else -> 365 to false
        }
    }

    // Un permiso especial que la persona concede a mano en Ajustes (todos los archivos, mostrar
    // encima de otras apps). Android deja consultar el de cualquier app.
    private fun permitida(op: String, uid: Int, paquete: String): Boolean = runCatching {
        val ops = ctx.getSystemService(AppOpsManager::class.java)
        val modo = if (Build.VERSION.SDK_INT >= 29) {
            ops.unsafeCheckOpNoThrow(op, uid, paquete)
        } else {
            @Suppress("DEPRECATION")
            ops.checkOpNoThrow(op, uid, paquete)
        }
        modo == AppOpsManager.MODE_ALLOWED
    }.getOrDefault(false)

    // Qué apps vigila cada servicio de accesibilidad activo y si puede leer el contenido de las ventanas
    private fun vigila(): Map<String, Pair<List<String>, Boolean>> = runCatching {
        val activos = componentes(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES).toSet()
        val am = ctx.getSystemService(AccessibilityManager::class.java)
        am.installedAccessibilityServiceList.mapNotNull { info ->
            val paquete = info.resolveInfo?.serviceInfo?.packageName ?: return@mapNotNull null
            if (paquete !in activos) return@mapNotNull null
            val lee = info.capabilities and AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT != 0
            paquete to (info.packageNames?.toList().orEmpty() to lee)
        }.groupBy({ it.first }, { it.second }).mapValues { (_, l) ->
            // Si tiene varios servicios, cuenta lo que más ve
            val todas = l.any { it.first.isEmpty() }
            (if (todas) emptyList() else l.flatMap { it.first }.distinct()) to l.any { it.second }
        }
    }.getOrDefault(emptyMap())

    private fun teclados(): Set<String> = runCatching {
        ctx.getSystemService(InputMethodManager::class.java).enabledInputMethodList.map { it.packageName }.toSet()
    }.getOrDefault(emptySet())

    // Lo que ha enviado cada app en 30 días, por wifi y por datos móviles. Lo da Android con el
    // acceso de uso.
    private fun enviado(): Map<Int, Long>? = runCatching {
        val nsm = ctx.getSystemService(NetworkStatsManager::class.java)
        val ahora = System.currentTimeMillis()
        val porUid = HashMap<Int, Long>()
        for (tipo in listOf(ConnectivityManager.TYPE_WIFI, ConnectivityManager.TYPE_MOBILE)) {
            val s = runCatching { nsm.querySummary(tipo, null, ahora - 30L * DIA, ahora) }.getOrNull() ?: continue
            val b = NetworkStats.Bucket()
            s.use {
                while (it.hasNextBucket()) {
                    it.getNextBucket(b)
                    porUid.merge(b.uid, b.txBytes, Long::plus)
                }
            }
        }
        porUid
    }.getOrNull()

    // Cuánto tiempo estuvo cada app a la vista en 30 días. Antes de Android 10 solo se sabe el
    // tiempo en primer plano, que también cuenta sus servicios: entonces no se usa.
    private fun enPantalla(): Map<String, Long>? = runCatching {
        if (Build.VERSION.SDK_INT < 29) return null
        val usm = ctx.getSystemService(UsageStatsManager::class.java)
        val ahora = System.currentTimeMillis()
        usm.queryAndAggregateUsageStats(ahora - 30L * DIA, ahora).mapValues { it.value.totalTimeVisible }
    }.getOrNull()

    // La última vez que cada app estuvo a la vista. Antes de Android 10 solo hay la última vez que
    // se usó, que también cuenta sus servicios en primer plano. Se miran los resúmenes diarios,
    // semanales, mensuales y anuales y se queda la fecha más reciente: con un año de rango
    // Android elige solo los anuales, que pueden ir atrasados respecto a los diarios.
    private fun ultimaVista(): Map<String, Long>? = runCatching {
        val usm = ctx.getSystemService(UsageStatsManager::class.java)
        val ahora = System.currentTimeMillis()
        val ultima = HashMap<String, Long>()
        listOf(
            UsageStatsManager.INTERVAL_DAILY, UsageStatsManager.INTERVAL_WEEKLY,
            UsageStatsManager.INTERVAL_MONTHLY, UsageStatsManager.INTERVAL_YEARLY,
        ).forEach { intervalo ->
            usm.queryUsageStats(intervalo, ahora - 365 * DIA, ahora).orEmpty().forEach { s ->
                val vista = if (Build.VERSION.SDK_INT >= 29) s.lastTimeVisible else s.lastTimeUsed
                if (vista <= ahora && vista > (ultima[s.packageName] ?: 0)) ultima[s.packageName] = vista
            }
        }
        ultima
    }.getOrNull()

    private fun abiertasEnSemana(): Set<String>? = runCatching {
        val usm = ctx.getSystemService(UsageStatsManager::class.java)
        val ahora = System.currentTimeMillis()
        val eventos = usm.queryEvents(ahora - 7 * DIA, ahora)
        val abiertas = HashSet<String>()
        val e = UsageEvents.Event()
        while (eventos.hasNextEvent()) {
            eventos.getNextEvent(e)
            if (e.eventType == UsageEvents.Event.ACTIVITY_RESUMED) abiertas += e.packageName
        }
        abiertas
    }.getOrNull()

    private fun nombre(ai: ApplicationInfo): String =
        runCatching { ai.loadLabel(pm).toString() }.getOrDefault(ai.packageName)

    // Con MATCH_UNINSTALLED_PACKAGES salen también las que están en otro espacio del teléfono
    private fun instaladas(): List<PackageInfo> {
        var flags = PackageManager.GET_PERMISSIONS or PackageManager.MATCH_UNINSTALLED_PACKAGES
        flags = flags or if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else firmasViejas()
        return if (Build.VERSION.SDK_INT >= 33) {
            pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getInstalledPackages(flags)
        }
    }

    @Suppress("DEPRECATION")
    private fun firmasViejas() = PackageManager.GET_SIGNATURES

    private fun certificados(p: PackageInfo, algoritmo: String): List<String> {
        val firmas = if (Build.VERSION.SDK_INT >= 28) {
            val s = p.signingInfo ?: return emptyList()
            if (s.hasMultipleSigners()) s.apkContentsSigners else s.signingCertificateHistory
        } else {
            @Suppress("DEPRECATION")
            p.signatures
        }
        return firmas.orEmpty().map { hex(MessageDigest.getInstance(algoritmo).digest(it.toByteArray())) }.distinct()
    }

    private fun sha256(ruta: String?): String? = ruta?.let { Almacen.sha256(File(it)) }

    // Las que tienen algo que se abre desde el cajón de aplicaciones. Las que desactivan su
    // icono para esconderse no salen aquí.
    private fun conIcono(): Set<String> {
        val i = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val lista = if (Build.VERSION.SDK_INT >= 33) {
            pm.queryIntentActivities(i, PackageManager.ResolveInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentActivities(i, 0)
        }
        return lista.map { it.activityInfo.packageName }.toSet()
    }

    private fun accesibilidad(): Set<String> {
        val am = ctx.getSystemService(AccessibilityManager::class.java)
        val porApi = am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            .mapNotNull { it.resolveInfo?.serviceInfo?.packageName }
        // También lo que dice el ajuste, por si el servicio está activado pero caído
        return (porApi + componentes(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)).toSet()
    }

    private fun notificaciones(): Set<String> = componentes("enabled_notification_listeners").toSet()

    // Los ajustes guardan listas como "paquete/clase:paquete/clase"
    private fun componentes(clave: String): List<String> {
        val v = runCatching { Settings.Secure.getString(ctx.contentResolver, clave) }.getOrNull() ?: return emptyList()
        return v.split(':').mapNotNull { it.substringBefore('/').trim().ifEmpty { null } }
    }

    private fun administradores(): Set<String> {
        val dpm = ctx.getSystemService(DevicePolicyManager::class.java)
        return dpm.activeAdmins.orEmpty().map { it.packageName }.toSet()
    }

    // Quién instaló la app y, desde Android 11, desde qué app se lanzó la instalación: si el APK vino
    // por un chat, sale el chat. null si Android no lo dice.
    private fun fuente(paquete: String): Pair<String?, String?>? = runCatching {
        if (Build.VERSION.SDK_INT >= 30) {
            pm.getInstallSourceInfo(paquete).let { it.installingPackageName to it.initiatingPackageName }
        } else {
            @Suppress("DEPRECATION")
            pm.getInstallerPackageName(paquete) to null
        }
    }.getOrNull()

    private fun deTienda(fuente: Pair<String?, String?>?, sistema: Boolean): Boolean? {
        // El instalador lo puede poner quien instala por adb ("pm install -i com.android.vending").
        // Quién lanzó la instalación no se puede falsear: si no fue una tienda, no viene de una tienda.
        val (quien, lanzo) = fuente ?: return null
        // Las del sistema no tienen instalador y no se juzgan por esto
        if (quien == null) return if (sistema) null else false
        return quien in TIENDAS && (lanzo == null || lanzo in TIENDAS)
    }

    private fun concedidos(p: PackageInfo): Set<String> {
        val pedidos = p.requestedPermissions ?: return emptySet()
        val estado = p.requestedPermissionsFlags ?: return emptySet()
        return pedidos.indices
            .filter { estado[it] and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0 }
            .map { pedidos[it] }
            .toSet()
    }

    // Cuántas veces se puso en marcha cada app en las últimas 24 horas. Solo si la persona ha
    // dado el acceso de uso; si no, null y el motor no lo tiene en cuenta.
    private fun usos24h(): Map<String, Int>? {
        if (!accesoDeUso(ctx)) return null
        val usm = ctx.getSystemService(UsageStatsManager::class.java)
        val ahora = System.currentTimeMillis()
        val eventos = usm.queryEvents(ahora - 24 * 60 * 60 * 1000L, ahora)
        val cuenta = HashMap<String, Int>()
        val e = UsageEvents.Event()
        while (eventos.hasNextEvent()) {
            eventos.getNextEvent(e)
            if (e.eventType in ARRANQUES) cuenta.merge(e.packageName, 1, Int::plus)
        }
        return cuenta
    }

    companion object {
        // Tiendas de las que se fía el análisis: Google Play, las de los fabricantes y F-Droid
        val TIENDAS = setOf(
            "com.android.vending",
            "com.google.android.feedback",
            "com.sec.android.app.samsungapps",
            "com.huawei.appmarket",
            "com.xiaomi.market",
            "com.xiaomi.mipicks",
            "com.oppo.market",
            "com.heytap.market",
            "com.bbk.appstore",
            "com.amazon.venezia",
            "org.fdroid.fdroid",
            "com.aurora.store",
        )

        private const val DIA = 24 * 60 * 60 * 1000L
        private const val OP_ARCHIVOS = "android:manage_external_storage"

        // 1 = actividad en primer plano (ACTIVITY_RESUMED, antes MOVE_TO_FOREGROUND, con el mismo
        // número en todas las versiones), 19 = servicio en primer plano arrancado
        private val ARRANQUES = setOf(1, 19)

        fun accesoDeUso(ctx: Context): Boolean {
            val ops = ctx.getSystemService(AppOpsManager::class.java)
            val modo = if (Build.VERSION.SDK_INT >= 29) {
                ops.unsafeCheckOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), ctx.packageName)
            } else {
                @Suppress("DEPRECATION")
                ops.checkOpNoThrow(AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), ctx.packageName)
            }
            return modo == AppOpsManager.MODE_ALLOWED
        }

        fun hex(b: ByteArray) = b.joinToString("") { "%02X".format(it) }
    }
}
