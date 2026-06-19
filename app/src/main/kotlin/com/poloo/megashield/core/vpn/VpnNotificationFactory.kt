// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.core.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import com.poloo.megashield.R

/**
 * Factory para la notificación foreground de MegaShield (B2, texto honesto B9).
 *
 * Requisitos:
 *  - Canal persistente (IMPORTANCE_LOW: no suena, no molesta).
 *  - Notificación no cancelable mientras la VPN esté activa.
 *  - Tap abre la app (MainActivity).
 *  - Sin analytics, sin acciones de tracking.
 *
 * El texto es honesto: desde B7 el motor DNS está activo, así que la
 * notificación dice "Local DNS filtering active. No general traffic
 * forwarding (v0.1)." — sin claims de protección total ni forwarding.
 */
object VpnNotificationFactory {

    const val CHANNEL_ID = "megashield_vpn_status"
    const val NOTIFICATION_ID = 1

    /**
     * Crea (o asegura que existe) el canal de notificación.
     * Idempotente: seguro llamar varias veces.
     */
    fun ensureChannel(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = context.getSystemService(NotificationManager::class.java)
            val existing = manager?.getNotificationChannel(CHANNEL_ID)
            if (existing == null) {
                val channel = NotificationChannel(
                    CHANNEL_ID,
                    "MegaShield VPN status",
                    NotificationManager.IMPORTANCE_LOW
                ).apply {
                    description = "Persistent notification while MegaShield VPN is running."
                    setShowBadge(false)
                }
                manager.createNotificationChannel(channel)
            }
        }
    }

    /**
     * Construye la notificación foreground.
     *
     * Texto honesto (B9): "Local DNS filtering active. No general traffic
     * forwarding (v0.1)." Refleja el estado real desde B7 (motor DNS activo)
     * y la limitación v0.1 (sin forwarding de tráfico no-DNS).
     */
    fun build(context: Context): Notification {
        ensureChannel(context)

        val openAppIntent = context.packageManager.getLaunchIntentForPackage(
            context.packageName
        ) ?: Intent().apply {
            setClassName(context, "com.poloo.megashield.ui.MainActivity")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        }

        val pendingIntent = PendingIntent.getActivity(
            context,
            0,
            openAppIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        return NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification_key)
            .setContentTitle(context.getString(R.string.vpn_notification_title))
            .setContentText(context.getString(R.string.vpn_notification_text))
            .setOngoing(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setShowWhen(false)
            .setContentIntent(pendingIntent)
            .build()
    }
}
