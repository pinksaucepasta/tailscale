// Copyright (c) Paperboat contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"net/netip"
	"testing"
	"time"

	"tailscale.com/net/stun"
	"tailscale.com/tstime/mono"
)

// A lost direct path must start relay discovery on the next send or heartbeat, not up
// to discoverUDPRelayPathsInterval (30 s) after the last discovery: until then the
// peer stays on DERP and never answers on the relay (peerrelay starvation test :460).
func TestDirectLossStartsRelayDiscoveryAtOnce(t *testing.T) {
	for _, viaLossWindow := range []bool{false, true} {
		c := newConn(t.Logf)
		c.relayManager.hasPeerRelayServers.Store(true)
		now := mono.Now()
		direct := epAddr{ap: netip.MustParseAddrPort("192.0.2.1:41641")}
		ep := &endpoint{c: c, relayCapable: true, bestAddr: addrQuality{epAddr: direct},
			trustBestAddrUntil: now.Add(-time.Second), lastUDPRelayPathDiscovery: now.Add(-5 * time.Second),
			sentPing: map[stun.TxID]sentPing{}, endpointState: map[netip.AddrPort]*endpointState{}}
		if viaLossWindow {
			ep.trustBestAddrUntil = now.Add(time.Minute)
			for range heartbeatLossyAt {
				ep.noteHeartbeatResultLocked(direct.ap, true)
			}
		} else {
			txid := stun.NewTxID()
			ep.sentPing[txid] = sentPing{to: direct, at: now, timer: time.NewTimer(time.Hour), purpose: pingHeartbeat}
			ep.discoPingTimeout(txid)
		}
		if ep.bestAddr.ap.IsValid() {
			t.Fatalf("viaLossWindow=%v: lost direct path kept as bestAddr", viaLossWindow)
		}
		if !ep.wantUDPRelayPathDiscoveryLocked(mono.Now()) {
			t.Fatalf("viaLossWindow=%v: direct loss left relay discovery throttled for discoverUDPRelayPathsInterval", viaLossWindow)
		}
	}
}
