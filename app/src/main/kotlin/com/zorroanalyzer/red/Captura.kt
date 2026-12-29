/*
 * Zorro Analyzer - auditoría de stalkerware en Android
 * Copyright (C) 2026 zil00g <zil00g@protonmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package com.zorroanalyzer.red

import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import com.zorroanalyzer.motor.Contacto
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

// VPN local que solo ve el DNS y las IPs de C2 conocidas. Zorro hace de servidor DNS: cada
// consulta se apunta con la app que la hizo y se reenvía al DNS de la red, sin terceros.
// El resto del tráfico ni entra en el túnel.
class Captura : VpnService() {
    private var tunel: ParcelFileDescriptor? = null
    private var trabajo = trabajadores()
    @Volatile private var sigue = false

    override fun onStartCommand(i: Intent?, flags: Int, id: Int): Int {
        if (i?.action == PARA) {
            para()
            return START_NOT_STICKY
        }
        if (sigue) return START_NOT_STICKY
        if (trabajo.isShutdown) trabajo = trabajadores()
        val ips = i?.getStringArrayExtra(IPS_C2).orEmpty()
        val b = Builder()
            .setSession("Zorro Analyzer")
            .addAddress(DIRECCION, 32)
            .addDnsServer(DNS)
            .addRoute(DNS, 32)
            .setBlocking(true)
        // Una conexión directa a un C2 conocido entra en el túnel, se apunta y no sale
        ips.filter { it.contains('.') }.forEach { runCatching { b.addRoute(it, 32) } }
        runCatching { b.addDisallowedApplication(packageName) }
        // Otra VPN siempre activa o un permiso retirado: no hay túnel y el análisis lo dice
        tunel = runCatching { b.establish() }.getOrNull()
        if (tunel == null) {
            Registro.estado.set(Registro.FALLIDA)
            stopSelf()
            return START_NOT_STICKY
        }
        sigue = true
        activa = this
        Registro.empieza()
        thread(name = "captura") { lee() }
        return START_NOT_STICKY
    }

    private fun lee() {
        val fd = tunel?.fileDescriptor ?: return
        val entra = FileInputStream(fd)
        val sale = FileOutputStream(fd)
        val buf = ByteArray(32767)
        while (sigue) {
            val n = runCatching { entra.read(buf) }.getOrElse { -1 }
            if (n <= 0) break
            val p = Ipv4(buf.copyOf(n), n)
            if (!p.valido) continue
            // Cualquier app puede meter por el túnel un paquete roto o cortado: se descarta y la
            // captura sigue. Al parar, el último que llegue ya no encuentra con quién trabajar.
            runCatching {
                when {
                    p.protocolo == Ipv4.UDP && p.largo >= p.cabecera + 8 && p.puertoDestino == 53 && p.destino.hostAddress == DNS ->
                        trabajo.execute { responde(p, sale) }
                    p.esSyn && p.destino.hostAddress != DNS -> Registro.apunta(dueno(OsConstants.IPPROTO_TCP, p), p.destino.hostAddress ?: "", emptyList())
                }
            }
        }
    }

    private fun responde(p: Ipv4, sale: FileOutputStream) {
        val pregunta = p.datosUdp() ?: return
        val nombre = Dns.pregunta(pregunta)
        val quien = dueno(OsConstants.IPPROTO_UDP, p)
        val respuesta = reenvia(pregunta)
        if (nombre != null) Registro.apunta(quien, nombre, respuesta?.let { Dns.ips(it) }.orEmpty())
        if (respuesta != null) synchronized(sale) { runCatching { sale.write(Ipv4.respuestaUdp(p, respuesta)) } }
    }

    // Al DNS de la red de verdad, saliendo por ella y fuera del túnel
    private fun reenvia(pregunta: ByteArray): ByteArray? {
        val (red, servidor) = dnsDeLaRed() ?: return null
        return runCatching {
            DatagramSocket().use { s ->
                protect(s)
                red.bindSocket(s)
                s.soTimeout = 4000
                s.send(DatagramPacket(pregunta, pregunta.size, servidor, 53))
                val buf = ByteArray(4096)
                val r = DatagramPacket(buf, buf.size)
                s.receive(r)
                buf.copyOf(r.length)
            }
        }.getOrNull()
    }

    private fun dnsDeLaRed(): Pair<Network, InetAddress>? {
        val cm = getSystemService(ConnectivityManager::class.java)
        @Suppress("DEPRECATION")
        for (red in cm.allNetworks) {
            val cap = cm.getNetworkCapabilities(red) ?: continue
            if (cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            if (!cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            val dns = cm.getLinkProperties(red)?.dnsServers.orEmpty()
            val v4 = dns.firstOrNull { it is Inet4Address } ?: dns.firstOrNull() ?: continue
            return red to v4
        }
        return null
    }

    // Qué app abrió la conexión. Android lo dice desde la versión 10; antes no se sabe.
    private fun dueno(protocolo: Int, p: Ipv4): String? {
        if (Build.VERSION.SDK_INT < 29) return null
        return runCatching {
            val cm = getSystemService(ConnectivityManager::class.java)
            val uid = cm.getConnectionOwnerUid(
                protocolo,
                InetSocketAddress(p.origen, p.puertoOrigen),
                InetSocketAddress(p.destino, p.puertoDestino),
            )
            if (uid < 0) null else packageManager.getPackagesForUid(uid)?.firstOrNull()
        }.getOrNull()
    }

    fun para() {
        if (activa === this) activa = null
        sigue = false
        runCatching { tunel?.close() }
        tunel = null
        trabajo.shutdownNow()
        stopSelf()
    }

    override fun onRevoke() = para()

    override fun onDestroy() {
        para()
        super.onDestroy()
    }

    companion object {
        // Cuatro hilos y una cola con tope. Si una app inunda el túnel de consultas, las que no caben
        // se descartan: Zorro no se queda sin memoria y esa app ya ha quedado apuntada.
        private fun trabajadores(): ExecutorService =
            ThreadPoolExecutor(4, 4, 0, TimeUnit.MILLISECONDS, ArrayBlockingQueue(256), ThreadPoolExecutor.DiscardPolicy())

        const val PARA = "com.zorroanalyzer.PARA_CAPTURA"
        const val IPS_C2 = "ips_c2"
        private const val DIRECCION = "10.111.0.2"
        private const val DNS = "10.111.0.53"

        // Se para con una llamada directa y no con startService: con la app en segundo plano
        // Android no deja arrancar servicios y la VPN se quedaría encendida
        @Volatile var activa: Captura? = null
    }
}

// Lo que se ha visto durante la captura, compartido entre el servicio y el análisis
object Registro {
    private data class Clave(val paquete: String?, val destino: String)

    private val vistos = ConcurrentHashMap<Clave, Pair<AtomicInteger, MutableSet<String>>>()
    val consultas = AtomicInteger()

    // Si el túnel llegó a levantarse: el análisis no espera diez minutos a una VPN que no existe
    const val ESPERANDO = 0
    const val ACTIVA = 1
    const val FALLIDA = 2
    val estado = AtomicInteger(ESPERANDO)

    fun prepara() {
        vistos.clear()
        consultas.set(0)
        estado.set(ESPERANDO)
    }

    fun empieza() {
        vistos.clear()
        consultas.set(0)
        estado.set(ACTIVA)
    }

    // Una app que pregunta por miles de nombres inventados no puede llenar la memoria: pasado el
    // tope, lo nuevo solo se cuenta. Lo ya visto se sigue sumando.
    private const val MAX_DESTINOS = 20_000
    private const val MAX_IPS = 32

    fun apunta(paquete: String?, destino: String, ips: List<String>) {
        if (destino.isEmpty()) return
        consultas.incrementAndGet()
        val clave = Clave(paquete, destino)
        val v = vistos[clave] ?: if (vistos.size >= MAX_DESTINOS) return else
            vistos.getOrPut(clave) { AtomicInteger() to ConcurrentHashMap.newKeySet() }
        v.first.incrementAndGet()
        if (v.second.size < MAX_IPS) v.second.addAll(ips.take(MAX_IPS))
    }

    fun contactos(): List<Contacto> = vistos.map { (k, v) -> Contacto(k.paquete, k.destino, v.second.toList(), v.first.get()) }
}
