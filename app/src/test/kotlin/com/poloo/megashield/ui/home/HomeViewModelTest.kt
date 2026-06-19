// =============================================================================
// MegaShield — Local-first Android privacy, DNS blocker, firewall and anti-tracking app
// Copyright (c) 2026 poloo
// Licensed under the Apache-2.0 License. See LICENSE for details.
// =============================================================================

package com.poloo.megashield.ui.home

import android.content.Intent
import com.poloo.megashield.core.dns.resolver.DnsUpstreamId
import com.poloo.megashield.core.logging.DnsEvent
import com.poloo.megashield.core.logging.EventDecision
import com.poloo.megashield.core.logging.EventLogger
import com.poloo.megashield.core.settings.SettingsRepository
import com.poloo.megashield.core.settings.SettingsStore
import com.poloo.megashield.core.vpn.StartResult
import com.poloo.megashield.core.vpn.VpnControl
import com.poloo.megashield.core.vpn.VpnState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Tests de [HomeViewModel] (B8) con fakes (sin Context, sin VpnService real).
 */
class HomeViewModelTest {

    private val testDispatcher = StandardTestDispatcher()

    @Before
    fun setUp() {
        Dispatchers.setMain(testDispatcher)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    private fun newViewModel(
        vpnControl: VpnControl = FakeVpnControl(),
        store: SettingsStore = InMemoryStore()
    ): HomeViewModel {
        val settingsRepo = SettingsRepository(store)
        val logger = FakeEventLogger()
        return HomeViewModel(vpnControl, settingsRepo, logger)
    }

    @Test
    fun initialState_isInactive() {
        val vm = newViewModel()
        assertEquals(VpnState.Inactive, vm.vpnState.value)
    }

    @Test
    fun start_changesStateToStarting() = runTest(testDispatcher) {
        val control = FakeVpnControl(startResult = StartResult.Started)
        val vm = newViewModel(control)

        vm.start()
        advanceUntilIdle()
        assertEquals(VpnState.Starting, vm.vpnState.value)
    }

    @Test
    fun start_needsPermission_emitsPermissionEvent() = runTest(testDispatcher) {
        val control = FakeVpnControl(
            startResult = StartResult.NeedsPermission(Intent("android.net.VpnService"))
        )
        val vm = newViewModel(control)

        vm.start()
        advanceUntilIdle()

        assertTrue(vm.pendingPermission.value is HomeUiEvent.PermissionNeeded)
    }

    @Test
    fun start_error_changesStateToError() = runTest(testDispatcher) {
        val control = FakeVpnControl(startResult = StartResult.Error("test error"))
        val vm = newViewModel(control)

        vm.start()
        advanceUntilIdle()

        assertTrue(vm.vpnState.value is VpnState.Error)
        assertEquals("test error", (vm.vpnState.value as VpnState.Error).message)
    }

    @Test
    fun stop_changesStateToStopping() = runTest(testDispatcher) {
        val control = FakeVpnControl(startResult = StartResult.Started)
        val vm = newViewModel(control)

        vm.start()
        advanceUntilIdle()
        vm.stop()
        advanceUntilIdle()

        assertEquals(VpnState.Stopping, vm.vpnState.value)
    }

    @Test
    fun defaultUpstream_isQuad9() {
        val vm = newViewModel()
        assertEquals("quad9", vm.upstreamId.value)
    }

    @Test
    fun setUpstream_updatesUpstreamId() {
        val store = InMemoryStore()
        val vm = newViewModel(store = store)

        vm.setUpstream(DnsUpstreamId.CLOUDFLARE)

        assertEquals("cloudflare", vm.upstreamId.value)
        // Verificar que se persistió en el store.
        val newRepo = SettingsRepository(store)
        assertEquals(DnsUpstreamId.CLOUDFLARE, newRepo.getUpstream().id)
    }

    @Test
    fun invalidStoredUpstream_fallsBackToQuad9() {
        val store = InMemoryStore()
        store.putString("upstream_id", "invalid")
        val vm = newViewModel(store = store)

        assertEquals("quad9", vm.upstreamId.value)
    }

    // === Fakes ===

    /**
     * Fake que simula las transiciones de estado del VpnService real.
     * - start() → Started: transiciona a Starting (como el servicio real).
     * - start() → Error: transiciona a Error (como el controller real).
     * - stop(): transiciona a Stopping (como el servicio real).
     */
    private class FakeVpnControl(
        private val startResult: StartResult = StartResult.Started
    ) : VpnControl {
        var stopCalled = false
        private val _state = MutableStateFlow<VpnState>(VpnState.Inactive)
        override val state: StateFlow<VpnState> = _state.asStateFlow()

        override fun start(): StartResult {
            when (startResult) {
                is StartResult.Started -> _state.value = VpnState.Starting
                is StartResult.Error -> _state.value = VpnState.Error(startResult.message)
                is StartResult.NeedsPermission -> { /* no state change */ }
            }
            return startResult
        }
        override fun startAfterPermission(): StartResult = start()
        override fun stop(): Boolean {
            stopCalled = true
            _state.value = VpnState.Stopping
            return true
        }
    }

    private class InMemoryStore : SettingsStore {
        private val data = mutableMapOf<String, String>()
        override fun getString(key: String, default: String): String = data[key] ?: default
        override fun putString(key: String, value: String) { data[key] = value }
    }

    private class FakeEventLogger : EventLogger {
        private val _eventsFlow = MutableStateFlow<List<DnsEvent>>(emptyList())
        override val eventsFlow: StateFlow<List<DnsEvent>> = _eventsFlow.asStateFlow()
        override fun log(event: DnsEvent) {
            _eventsFlow.value = _eventsFlow.value + event
        }
        override fun events(): List<DnsEvent> = _eventsFlow.value
    }
}
