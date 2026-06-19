// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.ui.home

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.poloo.megashield.MegaShieldApp
import com.poloo.megashield.R
import com.poloo.megashield.core.dns.resolver.DnsUpstreamId
import com.poloo.megashield.core.logging.DnsEvent
import com.poloo.megashield.core.logging.EventDecision
import com.poloo.megashield.core.vpn.VpnState
import androidx.compose.ui.platform.LocalContext

/**
 * Pantalla Home de MegaShield (B8).
 *
 * Muestra:
 *  - Nombre "MegaShield" + subtítulo "DNS-first local privacy firewall".
 *  - Estado VPN real (Inactive/Starting/Active/Stopping/Error).
 *  - Aviso visible de limitación DNS-first (no claims falsos).
 *  - Botón Start/Stop (deshabilitado durante transiciones).
 *  - Mensaje de privacidad ("No telemetry. No Firebase. No ads.").
 *  - Upstream DNS actual con selector simple Quad9/Cloudflare.
 *  - Últimos 5 eventos DNS locales (sin payload raw, sin IP de app).
 */
@Composable
fun HomeScreen(
    viewModel: HomeViewModel = viewModel(factory = HomeViewModelFactory)
) {
    val vpnState by viewModel.vpnState.collectAsState()
    val permissionEvent by viewModel.pendingPermission.collectAsState()
    val upstreamId by viewModel.upstreamId.collectAsState()
    val recentEvents by viewModel.recentEvents.collectAsState()

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == android.app.Activity.RESULT_OK) {
            viewModel.startAfterPermission()
        }
        viewModel.consumePermissionEvent()
    }

    LaunchedEffect(permissionEvent) {
        when (val ev = permissionEvent) {
            is HomeUiEvent.PermissionNeeded -> {
                vpnPermissionLauncher.launch(ev.intent)
            }
            HomeUiEvent.Consumed -> { /* no-op */ }
        }
    }

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.surface
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(24.dp)
                .verticalScroll(rememberScrollState()),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            // --- Título ---
            Text(
                text = stringResource(R.string.home_title),
                fontSize = 32.sp,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.primary,
                textAlign = TextAlign.Center
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = stringResource(R.string.home_subtitle),
                fontSize = 14.sp,
                color = MaterialTheme.colorScheme.onSurface,
                textAlign = TextAlign.Center
            )
            Spacer(modifier = Modifier.height(16.dp))

            // --- Estado VPN ---
            Text(
                text = vpnStateLabel(vpnState),
                fontSize = 18.sp,
                fontWeight = FontWeight.Medium,
                color = vpnStateColor(vpnState),
                textAlign = TextAlign.Center
            )
            Spacer(modifier = Modifier.height(16.dp))

            // --- Botones ---
            val canStart = vpnState is VpnState.Inactive || vpnState is VpnState.Error
            val canStop = vpnState is VpnState.Active || vpnState is VpnState.Starting

            Button(
                onClick = { viewModel.start() },
                enabled = canStart,
                colors = ButtonDefaults.buttonColors(
                    containerColor = MaterialTheme.colorScheme.primary,
                    contentColor = MaterialTheme.colorScheme.onPrimary
                ),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(stringResource(R.string.home_start_vpn))
            }
            Spacer(modifier = Modifier.height(8.dp))
            OutlinedButton(
                onClick = { viewModel.stop() },
                enabled = canStop,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(stringResource(R.string.home_stop_vpn))
            }

            // --- Aviso limitación DNS-first ---
            Spacer(modifier = Modifier.height(16.dp))
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.errorContainer
                ),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = stringResource(R.string.home_dns_first_warning),
                    fontSize = 13.sp,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.padding(12.dp)
                )
            }

            // --- Mensaje de privacidad ---
            Spacer(modifier = Modifier.height(12.dp))
            Text(
                text = stringResource(R.string.home_privacy_message),
                fontSize = 13.sp,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f),
                textAlign = TextAlign.Center
            )

            HorizontalDivider(modifier = Modifier.padding(vertical = 16.dp))

            // --- Upstream DNS selector ---
            Text(
                text = stringResource(R.string.home_upstream_label),
                fontSize = 14.sp,
                fontWeight = FontWeight.Medium,
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(modifier = Modifier.height(8.dp))
            UpstreamSelector(
                currentId = upstreamId,
                onSelect = { viewModel.setUpstream(it) }
            )
            if (vpnState is VpnState.Active || vpnState is VpnState.Starting) {
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = stringResource(R.string.home_changes_apply_restart),
                    fontSize = 12.sp,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f)
                )
            }

            HorizontalDivider(modifier = Modifier.padding(vertical = 16.dp))

            // --- Eventos DNS locales ---
            Text(
                text = stringResource(R.string.home_recent_events),
                fontSize = 14.sp,
                fontWeight = FontWeight.Medium,
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(modifier = Modifier.height(8.dp))
            if (recentEvents.isEmpty()) {
                Text(
                    text = stringResource(R.string.home_no_events),
                    fontSize = 13.sp,
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.5f),
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth()
                )
            } else {
                RecentEventsList(events = recentEvents.takeLast(5))
            }
        }
    }
}

@Composable
private fun UpstreamSelector(
    currentId: String,
    onSelect: (DnsUpstreamId) -> Unit
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        UpstreamOption(
            label = stringResource(R.string.home_upstream_quad9),
            isSelected = currentId == DnsUpstreamId.QUAD9.value,
            onSelect = { onSelect(DnsUpstreamId.QUAD9) }
        )
        UpstreamOption(
            label = stringResource(R.string.home_upstream_cloudflare),
            isSelected = currentId == DnsUpstreamId.CLOUDFLARE.value,
            onSelect = { onSelect(DnsUpstreamId.CLOUDFLARE) }
        )
    }
}

@Composable
private fun UpstreamOption(
    label: String,
    isSelected: Boolean,
    onSelect: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        RadioButton(selected = isSelected, onClick = onSelect)
        Text(
            text = label,
            fontSize = 14.sp,
            color = MaterialTheme.colorScheme.onSurface
        )
    }
}

@Composable
private fun RecentEventsList(events: List<DnsEvent>) {
    Column(modifier = Modifier.fillMaxWidth()) {
        for (event in events.asReversed()) {
            EventRow(event)
            Spacer(modifier = Modifier.height(4.dp))
        }
    }
}

@Composable
private fun EventRow(event: DnsEvent) {
    val decisionLabel = when (event.decision) {
        EventDecision.ALLOW -> "ALLOW"
        EventDecision.BLOCK -> "BLOCK"
        EventDecision.ERROR -> "ERROR"
    }
    val domain = event.domain ?: "(unknown)"
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            text = domain,
            fontSize = 12.sp,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.weight(1f)
        )
        Text(
            text = decisionLabel,
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold,
            color = when (event.decision) {
                EventDecision.BLOCK -> MaterialTheme.colorScheme.error
                EventDecision.ALLOW -> MaterialTheme.colorScheme.primary
                EventDecision.ERROR -> MaterialTheme.colorScheme.error
            }
        )
    }
}

@Composable
private fun vpnStateColor(state: VpnState) = when (state) {
    is VpnState.Active -> MaterialTheme.colorScheme.primary
    is VpnState.Error -> MaterialTheme.colorScheme.error
    else -> MaterialTheme.colorScheme.onSurface
}

private fun vpnStateLabel(state: VpnState): String = when (state) {
    is VpnState.Inactive -> "VPN inactive"
    is VpnState.Starting -> "VPN starting…"
    is VpnState.Active -> "VPN active"
    is VpnState.Stopping -> "VPN stopping…"
    is VpnState.Error -> "VPN error: ${state.message}"
}
