/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer

import android.app.admin.DevicePolicyManager
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Process
import android.os.UserManager
import android.provider.Settings
import java.io.File
import java.security.KeyStore

// Lo que no es de ninguna app en concreto pero dice algo del teléfono
enum class Aviso {
    ROOT,
    ARRANQUE_DESBLOQUEADO,
    DEPURACION_USB,
    OPCIONES_DESARROLLO,
    CERTIFICADOS_DE_USUARIO,
    VPN_ACTIVA,
    PROXY,
    DNS_PRIVADO,
    ESPACIO_APARTE,
    GESTIONADO,
}

class Hallado(val aviso: Aviso, val detalle: String = "")

class Telefono(private val ctx: Context) {

    fun avisos(): List<Hallado> {
        val a = mutableListOf<Hallado>()
        root()?.let { a += Hallado(Aviso.ROOT, it) }
        if (propiedad("ro.boot.verifiedbootstate") == "orange") a += Hallado(Aviso.ARRANQUE_DESBLOQUEADO)
        if (global(Settings.Global.ADB_ENABLED)) a += Hallado(Aviso.DEPURACION_USB)
        if (global(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED)) a += Hallado(Aviso.OPCIONES_DESARROLLO)
        certificadosDeUsuario().takeIf { it > 0 }?.let { a += Hallado(Aviso.CERTIFICADOS_DE_USUARIO, it.toString()) }
        red(a)
        espacios().takeIf { it > 0 }?.let { a += Hallado(Aviso.ESPACIO_APARTE, it.toString()) }
        gestor()?.let { a += Hallado(Aviso.GESTIONADO, it) }
        return a
    }

    // Rastros de root que se pueden ver sin serlo. Magisk puede esconderse; si se esconde bien
    // no se verá, y así se dice en el informe.
    private fun root(): String? {
        val su = listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su", "/system/sbin/su", "/vendor/bin/su")
            .firstOrNull { File(it).exists() }
        if (su != null) return su
        if (Build.TAGS?.contains("test-keys") == true) return "test-keys"
        val magisk = runCatching { ctx.packageManager.getPackageInfo("com.topjohnwu.magisk", 0); "Magisk" }.getOrNull()
        return magisk
    }

    private fun propiedad(nombre: String): String? = runCatching {
        val p = ProcessBuilder("getprop", nombre).redirectErrorStream(true).start()
        p.inputStream.bufferedReader().use { it.readText().trim() }.also { p.waitFor() }
    }.getOrNull()?.ifEmpty { null }

    private fun global(clave: String) =
        runCatching { Settings.Global.getInt(ctx.contentResolver, clave, 0) == 1 }.getOrDefault(false)

    // Un certificado raíz instalado a mano permite a quien lo puso leer el tráfico cifrado
    private fun certificadosDeUsuario(): Int = runCatching {
        val ks = KeyStore.getInstance("AndroidCAStore")
        ks.load(null)
        ks.aliases().toList().count { it.startsWith("user:") }
    }.getOrDefault(0)

    private fun red(a: MutableList<Hallado>) {
        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        val cap = cm.activeNetwork?.let { cm.getNetworkCapabilities(it) }
        if (cap?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true) a += Hallado(Aviso.VPN_ACTIVA)
        cm.defaultProxy?.let { a += Hallado(Aviso.PROXY, "${it.host}:${it.port}") }
        // Con un DNS privado fijo las consultas van cifradas a ese servidor y la captura no las ve.
        // Las conexiones directas a IPs de C2 se siguen viendo.
        if (Build.VERSION.SDK_INT >= 28) {
            cm.activeNetwork?.let { cm.getLinkProperties(it) }?.privateDnsServerName?.let { a += Hallado(Aviso.DNS_PRIVADO, it) }
        }
    }

    // Perfiles del mismo usuario: perfil de trabajo, Carpeta segura, Espacio privado...
    // Un usuario distinto, como el Segundo espacio de Xiaomi, no se ve desde aquí.
    private fun espacios(): Int {
        val um = ctx.getSystemService(UserManager::class.java)
        return um.userProfiles.count { it != Process.myUserHandle() }
    }

    // Si alguna app es dueña del dispositivo o del perfil, puede controlarlo casi todo
    private fun gestor(): String? {
        val dpm = ctx.getSystemService(DevicePolicyManager::class.java)
        return dpm.activeAdmins.orEmpty().map { it.packageName }.firstOrNull {
            dpm.isDeviceOwnerApp(it) || dpm.isProfileOwnerApp(it)
        }
    }
}
