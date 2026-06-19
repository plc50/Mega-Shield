// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.vpn

import android.app.Service
import android.content.Intent
import android.net.VpnService
import android.os.IBinder
import android.util.Log
import com.poloo.megashield.MegaShieldApp
import com.poloo.megashield.core.dispatcher.DispatchResult
import com.poloo.megashield.core.dispatcher.PacketDispatcher
import com.poloo.megashield.core.dns.resolver.UdpDnsResolver
import com.poloo.megashield.core.dns.resolver.UdpDnsTransport
import com.poloo.megashield.core.rules.RuleEngine
import com.poloo.megashield.data.blocklist.BlocklistRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException

/**
 * Servicio VPN local de MegaShield.
 *
 * Responsabilidades v0.1:
 *  - Arrancar como foreground service con notificación persistente.
 *  - Configurar `VpnService.Builder` (IP VPN privada, rutas v4/v6, DNS server,
 *    MTU 1500).
 *  - Establecer el TUN con `establish()` y guardar el `ParcelFileDescriptor`.
 *  - Loop TUN→dispatcher: lee paquetes del TUN, los pasa a [PacketDispatcher],
 *    escribe las respuestas de vuelta al TUN.
 *  - Implementar [SocketProtector] para el resolver DNS upstream (B6).
 *  - Publicar estado [VpnState] vía [state] (companion holder) para que
 *    `VpnController` lo exponga a la UI sin binding.
 *  - Manejar `ACTION_STOP` para parar limpiamente:
 *    `stopService()` no destruye un VpnService por el binding del sistema).
 *
 * Limitaciones v0.1:
 *  - Sólo DNS UDP/53 IPv4 se procesa (PacketParser). TCP, IPv6 y no-DNS se
 *    dropan. El dispositivo no tiene Internet general, sólo resolución DNS.
 *  - No DoH/DoT (UDP/53 en claro al upstream). No MITM TLS. No root.
 */
class MegaShieldVpnService : VpnService(), SocketProtector {

    private val serviceScope = CoroutineScope(
        SupervisorJob() + Dispatchers.Default
    )

    private var tun: TunDevice? = null
    private var dispatcherJob: Job? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        Log.i(TAG, "onStartCommand intent=$intent flags=$flags startId=$startId")
        // La acción STOP permite cerrar TUN y foreground service explícitamente.
        // context.stopService() no destruye un VpnService inmediatamente
        // porque el sistema mantiene un binding BIND_VPN_SERVICE. Enviar
        // un intent con action=STOP permite al servicio cerrar el TUN,
        // quitar el foreground y llamar stopSelf() proactivamente.
        if (intent?.action == ACTION_STOP) {
            Log.i(TAG, "onStartCommand: STOP action received.")
            stopVpn()
            stopSelf()
            return START_NOT_STICKY
        }
        if (_serviceState.value is VpnState.Active || _serviceState.value is VpnState.Starting) {
            Log.w(TAG, "Already active/starting; ignoring duplicate start.")
            return START_NOT_STICKY
        }
        startVpn()
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        Log.i(TAG, "onDestroy")
        stopVpn()
        serviceScope.cancel()
        super.onDestroy()
    }

    override fun onRevoke() {
        // El sistema revoca la VPN (p. ej. otra app toma la VPN).
        Log.w(TAG, "onRevoke: VPN revoked by system.")
        stopVpn()
        super.onRevoke()
    }

    // --- SocketProtector -----------------------------------------------------

    override fun protect(socket: java.net.DatagramSocket): Boolean {
        return try {
            super@MegaShieldVpnService.protect(socket)
        } catch (e: Exception) {
            Log.e(TAG, "protect(DatagramSocket) threw: ${e.message}")
            false
        }.also { ok ->
            if (!ok) Log.e(TAG, "protect(DatagramSocket) returned false — caller must abort socket (R-LOOP).")
        }
    }

    override fun protect(socket: java.net.Socket): Boolean {
        return try {
            super@MegaShieldVpnService.protect(socket)
        } catch (e: Exception) {
            Log.e(TAG, "protect(Socket) threw: ${e.message}")
            false
        }.also { ok ->
            if (!ok) Log.e(TAG, "protect(Socket) returned false — caller must abort socket (R-LOOP).")
        }
    }

    // --- VPN lifecycle -------------------------------------------------------

    private fun startVpn() {
        serviceScope.launch {
            _serviceState.value = VpnState.Starting
            try {
                startForeground(
                    VpnNotificationFactory.NOTIFICATION_ID,
                    VpnNotificationFactory.build(this@MegaShieldVpnService)
                )
                val builder = configureBuilder()
                val pfd = builder.establish()
                tun = TunDevice.from(pfd)
                _serviceState.value = VpnState.Active
                Log.i(TAG, "VPN active. TUN established (fd=${pfd?.fd}). Starting DNS dispatcher (B7).")
                startDispatcherLoop()
            } catch (e: SecurityException) {
                Log.e(TAG, "startVpn SecurityException (VPN permission?): ${e.message}")
                _serviceState.value = VpnState.Error("VPN permission denied")
                cleanupTun()
                stopForeground(STOP_FOREGROUND_REMOVE)
            } catch (e: IllegalArgumentException) {
                Log.e(TAG, "startVpn establish failed: ${e.message}")
                _serviceState.value = VpnState.Error("TUN establish failed: ${e.message}")
                cleanupTun()
                stopForeground(STOP_FOREGROUND_REMOVE)
            } catch (e: Exception) {
                Log.e(TAG, "startVpn unexpected: ${e.message}")
                _serviceState.value = VpnState.Error("VPN start failed")
                cleanupTun()
                stopForeground(STOP_FOREGROUND_REMOVE)
            }
        }
    }

    private fun stopVpn() {
        if (_serviceState.value is VpnState.Inactive) return
        _serviceState.value = VpnState.Stopping
        cleanupTun()
        stopForeground(STOP_FOREGROUND_REMOVE)
        _serviceState.value = VpnState.Inactive
        Log.i(TAG, "VPN stopped.")
    }

    private fun cleanupTun() {
        dispatcherJob?.cancel()
        dispatcherJob = null
        try {
            tun?.close()
        } catch (e: Exception) {
            Log.w(TAG, "cleanupTun: ${e.message}")
        }
        tun = null
    }

    /**
     * Loop principal del dispatcher DNS-first (B7).
     *
     * Lee paquetes del TUN, los pasa por [PacketDispatcher], y escribe
     * las respuestas de vuelta al TUN. Se ejecuta en [Dispatchers.IO]
     * dentro de [serviceScope]. Se cancela al parar la VPN.
     *
     * Ensamblaje DI manual (ADR-0007):
     *  - BlocklistRepository carga listas desde res/raw.
     *  - SettingsRepository lee upstream desde SharedPreferences.
     *  - UdpDnsTransport con this@MegaShieldVpnService como SocketProtector.
     *  - UdpDnsResolver con el transporte.
     *  - RuleEngine con el RuleSet del BlocklistRepository.
     *  - PacketDispatcher con RuleEngine + Resolver + upstream + EventLogger.
     */
    private fun startDispatcherLoop() {
        val pfd = tun?.fileDescriptor
        if (pfd == null) {
            Log.e(TAG, "startDispatcherLoop: TUN fd is null")
            return
        }

        // DI manual (ADR-0007). Usar deps compartidas desde MegaShieldApp
        // para que la UI observe los mismos EventLogger/Settings.
        val app = applicationContext as MegaShieldApp
        val blocklistRepo = BlocklistRepository()
        val loadResult = blocklistRepo.load(this@MegaShieldVpnService)
        Log.i(TAG, "Blocklist loaded: ${loadResult.blockRulesValid} block, ${loadResult.allowRulesValid} allow rules.")

        val upstream = app.settingsRepository.getUpstream()

        val transport = UdpDnsTransport(this@MegaShieldVpnService)
        val resolver = UdpDnsResolver(transport)
        val ruleEngine = RuleEngine(loadResult.ruleSet)

        val dispatcher = PacketDispatcher(ruleEngine, resolver, upstream, app.eventLogger)

        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(TUN_BUFFER_SIZE)

        dispatcherJob = serviceScope.launch(Dispatchers.IO) {
            Log.i(TAG, "Dispatcher loop started.")
            while (isActive) {
                try {
                    val length = input.read(buffer)
                    if (length <= 0) continue

                    val packet = buffer.copyOf(length)
                    val result = dispatcher.dispatch(packet)

                    when (result) {
                        is DispatchResult.Response -> {
                            try {
                                output.write(result.packet)
                                output.flush()
                            } catch (e: IOException) {
                                Log.w(TAG, "Dispatcher write error: ${e.message}")
                            }
                        }
                        is DispatchResult.Ignored -> { /* drop */ }
                        is DispatchResult.Error -> {
                            Log.w(TAG, "Dispatch error: ${result.reason}")
                        }
                    }
                } catch (e: IOException) {
                    if (isActive) Log.w(TAG, "Dispatcher read error: ${e.message}")
                    break
                } catch (e: Exception) {
                    Log.e(TAG, "Dispatcher unexpected error: ${e.message}")
                    // No romper el loop por un paquete malo.
                }
            }
            Log.i(TAG, "Dispatcher loop ended.")
            try { input.close() } catch (_: Exception) {}
            try { output.close() } catch (_: Exception) {}
        }
    }

    /**
     * Configura el [VpnService.Builder] para el TUN local.
     *
     * - IP VPN privada: [VPN_ADDRESS_V4]/32 (RFC 1918, no enrutable).
     * - Rutas: 0.0.0.0/0 (todo IPv4) y ::/0 (todo IPv6).
     * - DNS server: [VPN_DNS_SERVER] (dummy dentro del rango VPN). Fuerza al
     *   sistema a rutear las queries DNS UDP/53 por el TUN para que el
     *   PacketDispatcher las intercepte. Sin addDnsServer(), Android
     *   resuelve DNS fuera de la VPN y el bloqueador no funciona.
     *   (sin esta entrada el dispatcher queda vacío porque las queries
     *   bypassaban el TUN.)
     * - No se configura DNS server IPv6: el PacketParser v0.1 sólo maneja
     *   IPv4/UDP/53; un DNS server IPv6 causaría queries IPv6 al TUN que
     *   se droparían (NotDns) y rompería la resolución.
     * - MTU: [VPN_MTU] (Ethernet estándar).
     */
    private fun configureBuilder(): Builder {
        return Builder().apply {
            addAddress(VPN_ADDRESS_V4, 32)
            addRoute("0.0.0.0", 0)
            addDnsServer(VPN_DNS_SERVER)
            // IPv6: razonable en v0.1. Si hay dispositivos sin IPv6, establish
            // puede fallar; se captura en startVpn.
            try {
                addAddress(VPN_ADDRESS_V6, 128)
                addRoute("::", 0)
            } catch (e: Exception) {
                Log.w(TAG, "IPv6 route not added: ${e.message}")
            }
            setMtu(VPN_MTU)
            setSession("MegaShield")
        }
    }

    companion object {
        private const val TAG = "MegaShield/VpnService"
        internal const val ACTION_STOP = "com.poloo.megashield.STOP_VPN"

        // State holder compartido para que VpnController
        // pueda exponerlo a la UI sin necesidad de bind al servicio.
        // El servicio actualiza este flow; el controller lo observa.
        internal val _serviceState: MutableStateFlow<VpnState> =
            MutableStateFlow(VpnState.Inactive)
        val state: StateFlow<VpnState> = _serviceState.asStateFlow()

        // --- VPN configuration constants ------------------------------------

        // IP virtual del dispositivo dentro del túnel (RFC 1918, no enrutable).
        private const val VPN_ADDRESS_V4 = "10.10.10.1"
        // DNS server dummy dentro del rango VPN (distinto a VPN_ADDRESS_V4).
        // Fuerza al sistema a rutear queries DNS UDP/53 por el TUN para que
        // el PacketDispatcher las intercepte. Sin addDnsServer(), Android
        // resuelve DNS fuera de la VPN y el bloqueador no funciona.
        private const val VPN_DNS_SERVER = "10.10.10.2"
        // IPv6 address virtual (ULA fc00::/7, no enrutable).
        private const val VPN_ADDRESS_V6 = "fd00::1"
        // MTU estándar Ethernet.
        private const val VPN_MTU = 1500
        // Tamaño del buffer de lectura del TUN (máximo paquete IPv4 = 65535,
        // pero 32767 es suficiente y alinea con práctica común).
        private const val TUN_BUFFER_SIZE = 32767
    }
}
