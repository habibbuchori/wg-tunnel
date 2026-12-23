package mikrotik

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

type mockRouterOS struct {
	mu           sync.Mutex
	nextID       int
	ifaces       []map[string]string
	addrs        []map[string]string
	peers        []map[string]string
	routes       []map[string]string
	filters      []map[string]string
	nats         []map[string]string
	addressLists []map[string]string
}

func newMockRouterOS() *mockRouterOS {
	return &mockRouterOS{
		nextID: 10,
		peers: []map[string]string{
			{".id": "*1", "interface": "wg-pusat", "public-key": "EXISTING_KEY", "comment": "To ExistingPeer"},
			{".id": "*2", "interface": "wg-pusat", "public-key": "STALE_WGP_KEY", "comment": "To StalePeer"},
			{".id": "*3", "interface": "wg-pusat", "public-key": "MANUAL_KEY", "comment": "manual-non-wgp"},
		},
		filters: []map[string]string{
			{".id": "*5", "chain": "forward", "action": "drop", "comment": "WGP-ACL:wg-pusat old-drop"},
			{".id": "*9", "chain": "input", "action": "drop", "comment": "existing-user-rule"},
		},
	}
}

func (m *mockRouterOS) allocID() string {
	m.nextID++
	return "*" + strconv.Itoa(m.nextID)
}

func (m *mockRouterOS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u, p, ok := r.BasicAuth()
	if !ok || u != "admin" || p != "secret123" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	writeJSON := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	readBody := func() map[string]string {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		return body
	}

	path := strings.TrimPrefix(r.URL.Path, "/rest")
	switch {
	case path == "/system/identity" && r.Method == http.MethodGet:
		writeJSON(map[string]string{"name": "MikroTik-Pusat"})
	case path == "/system/resource" && r.Method == http.MethodGet:
		writeJSON(map[string]string{"version": "7.16.2 (stable)", "board-name": "RB5009UG+S+"})
	case path == "/interface/wireguard" && r.Method == http.MethodGet:
		writeJSON(m.ifaces)
	case path == "/interface/wireguard" && r.Method == http.MethodPut:
		b := readBody()
		b[".id"] = m.allocID()
		m.ifaces = append(m.ifaces, b)
		writeJSON(b)
	case path == "/ip/address" && r.Method == http.MethodGet:
		writeJSON(m.addrs)
	case path == "/ip/address" && r.Method == http.MethodPut:
		b := readBody()
		b[".id"] = m.allocID()
		m.addrs = append(m.addrs, b)
		writeJSON(b)
	case path == "/interface/wireguard/peers" && r.Method == http.MethodGet:
		writeJSON(m.peers)
	case path == "/interface/wireguard/peers" && r.Method == http.MethodPut:
		b := readBody()
		b[".id"] = m.allocID()
		m.peers = append(m.peers, b)
		writeJSON(b)
	case strings.HasPrefix(path, "/interface/wireguard/peers/") && r.Method == http.MethodPatch:
		id := strings.TrimPrefix(path, "/interface/wireguard/peers/")
		b := readBody()
		for _, p := range m.peers {
			if p[".id"] == id {
				for k, v := range b {
					p[k] = v
				}
				writeJSON(p)
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	case strings.HasPrefix(path, "/interface/wireguard/peers/") && r.Method == http.MethodDelete:
		id := strings.TrimPrefix(path, "/interface/wireguard/peers/")
		kept := make([]map[string]string, 0, len(m.peers))
		for _, p := range m.peers {
			if p[".id"] != id {
				kept = append(kept, p)
			}
		}
		m.peers = kept
		w.WriteHeader(http.StatusNoContent)
	case path == "/ip/route" && r.Method == http.MethodGet:
		writeJSON(m.routes)
	case path == "/ip/route" && r.Method == http.MethodPut:
		b := readBody()
		b[".id"] = m.allocID()
		m.routes = append(m.routes, b)
		writeJSON(b)
	case path == "/ip/firewall/filter" && r.Method == http.MethodGet:
		writeJSON(m.filters)
	case path == "/ip/firewall/filter" && r.Method == http.MethodPut:
		b := readBody()
		b[".id"] = m.allocID()
		if pb := b["place-before"]; pb != "" {
			if pb == "0" {
				// Simulate real RouterOS REST API rejecting numeric "0"!
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"detail":"no such item"}`))
				return
			}
			inserted := false
			next := make([]map[string]string, 0, len(m.filters)+1)
			for _, f := range m.filters {
				if f[".id"] == pb && !inserted {
					next = append(next, b)
					inserted = true
				}
				next = append(next, f)
			}
			if !inserted {
				next = append(next, b)
			}
			m.filters = next
		} else {
			m.filters = append(m.filters, b)
		}
		writeJSON(b)
	case strings.HasPrefix(path, "/ip/firewall/filter/") && r.Method == http.MethodDelete:
		id := strings.TrimPrefix(path, "/ip/firewall/filter/")
		kept := make([]map[string]string, 0, len(m.filters))
		for _, f := range m.filters {
			if f[".id"] != id {
				kept = append(kept, f)
			}
		}
		m.filters = kept
		w.WriteHeader(http.StatusNoContent)
	case path == "/ip/firewall/nat" && r.Method == http.MethodGet:
		writeJSON(m.nats)
	case path == "/ip/firewall/nat" && r.Method == http.MethodPut:
		b := readBody()
		b[".id"] = m.allocID()
		m.nats = append(m.nats, b)
		writeJSON(b)
	case path == "/ip/firewall/address-list" && r.Method == http.MethodGet:
		writeJSON(m.addressLists)
	case path == "/ip/firewall/address-list" && r.Method == http.MethodPut:
		b := readBody()
		b[".id"] = m.allocID()
		m.addressLists = append(m.addressLists, b)
		writeJSON(b)
	case path == "/ip/firewall/connection" && r.Method == http.MethodGet:
		writeJSON([]map[string]string{
			{
				"protocol": "tcp", "src-address": "192.168.10.25:51000", "dst-address": "192.168.0.111:443",
				"orig-bytes": "1200", "repl-bytes": "8800", "orig-packets": "10", "repl-packets": "20",
				"tcp-state": "established", "seen-reply": "true",
			},
			{
				"protocol": "tcp", "src-address": "192.168.10.25:51001", "dst-address": "192.168.0.111:443",
				"orig-bytes": "300", "repl-bytes": "1200", "orig-packets": "3", "repl-packets": "5",
				"tcp-state": "established", "seen-reply": "true",
			},
			{
				"protocol": "icmp", "src-address": "10.100.0.2", "dst-address": "192.168.0.111",
				"orig-bytes": "168", "repl-bytes": "168", "orig-packets": "2", "repl-packets": "2",
				"seen-reply": "true",
			},
			{
				"protocol": "tcp", "src-address": "192.168.99.5:40000", "dst-address": "8.8.8.8:443",
				"orig-bytes": "999999", "repl-bytes": "999999", "orig-packets": "100", "repl-packets": "100",
				"seen-reply": "true",
			},
		})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestMikroTikTestConnectionAndSyncNode(t *testing.T) {
	mock := newMockRouterOS()
	ts := httptest.NewServer(mock)
	defer ts.Close()

	target := TargetConfig{URL: ts.URL, Username: "admin", Password: "secret123"}

	// 1. TestConnection happy path
	tr, err := TestConnection(context.Background(), target)
	if err != nil {
		t.Fatalf("TestConnection failed: %v", err)
	}
	if !tr.OK || tr.Identity != "MikroTik-Pusat" || tr.PeerCount != 3 {
		t.Fatalf("unexpected TestResult: %+v", tr)
	}

	// 2. TestConnection wrong password
	if _, err := TestConnection(context.Background(), TargetConfig{URL: ts.URL, Username: "admin", Password: "wrong"}); err == nil {
		t.Fatal("expected auth error for wrong password")
	}

	// 3. Full sync with peers (1 update, 1 add, 1 prune while preserving manual non-WGP peer) + ACL ordering
	res, err := SyncNode(context.Background(), SyncRequest{
		Target:            target,
		InterfaceName:     "wg-pusat",
		Mode:              "full",
		ListenPort:        51820,
		PrivateKey:        "PRIV_KEY_TEST",
		TunnelAddressCIDR: "10.100.0.1/24",
		NodeComment:       "WG-Panel: MikroTik-Pusat",
		Peers: []PeerSpec{
			{Name: "ExistingPeer", PublicKey: "EXISTING_KEY", EndpointAddress: "203.0.113.10", EndpointPort: 40000, AllowedAddress: "10.100.0.2/32", KeepaliveSec: 25, Comment: "To ExistingPeer"},
			{Name: "NewPeer", PublicKey: "NEW_KEY", EndpointAddress: "203.0.113.10", EndpointPort: 40001, AllowedAddress: "10.100.0.3/32,192.168.20.0/24", KeepaliveSec: 25, Comment: "To NewPeer"},
		},
		Routes: []RouteSpec{
			{DstAddress: "192.168.20.0/24", Comment: "WG Route via NewPeer"},
		},
		IncludeFirewall:   true,
		PruneRemovedPeers: true,
		ACL: &ACLSpec{
			Tag: "WGP-ACL:wg-pusat",
			AddressLists: []ACLAddressListItem{
				{List: "WGP-MEM-USERS", Address: "10.100.0.2/32", Comment: "WGP-ACL:wg-pusat member Users"},
				{List: "WGP-DST-USERS", Address: "192.168.0.111/32", Comment: "WGP-ACL:wg-pusat target Users"},
			},
			FilterRules: []ACLFilterRule{
				{Chain: "input", InInterface: "wg-pusat", Action: "accept", Comment: "WGP-ACL:wg-pusat input"},
				{Chain: "forward", InInterface: "wg-pusat", SrcAddressList: "WGP-MEM-USERS", DstAddressList: "WGP-DST-USERS", Action: "accept", Comment: "WGP-ACL:wg-pusat allow Users"},
				{Chain: "forward", InInterface: "wg-pusat", Action: "drop", Comment: "WGP-ACL:wg-pusat drop-others"},
			},
			NatRules: []ACLNatRule{
				{Chain: "srcnat", SrcAddressList: "WGP-MEM-USERS", DstAddressList: "WGP-DST-USERS", Action: "masquerade", Comment: "WGP-ACL:wg-pusat nat Users"},
			},
		},
	})
	if err != nil {
		t.Fatalf("SyncNode failed: %v", err)
	}
	if !res.InterfaceCreated || !res.AddressAdded || res.PeersAdded != 1 || res.PeersUpdated != 1 || res.PeersRemoved != 1 || res.RoutesAdded != 1 || res.AclRulesApplied != 3 || res.NatRulesApplied != 1 {
		t.Fatalf("unexpected SyncResult: %+v", res)
	}

	// Verify exact top-to-bottom filter ordering: input -> allow -> drop -> existing-user-rule!
	mock.mu.Lock()
	if len(mock.filters) != 4 {
		mock.mu.Unlock()
		t.Fatalf("expected 4 filter rules, got %d: %+v", len(mock.filters), mock.filters)
	}
	wantOrder := []string{
		"WGP-ACL:wg-pusat input",
		"WGP-ACL:wg-pusat allow Users",
		"WGP-ACL:wg-pusat drop-others",
		"existing-user-rule",
	}
	for i, want := range wantOrder {
		if mock.filters[i]["comment"] != want {
			mock.mu.Unlock()
			t.Fatalf("filter[%d] comment=%q want=%q", i, mock.filters[i]["comment"], want)
		}
	}

	// Verify manual non-WGP peer was NOT pruned
	foundManual := false
	for _, p := range mock.peers {
		if p["public-key"] == "MANUAL_KEY" {
			foundManual = true
		}
	}
	mock.mu.Unlock()
	if !foundManual {
		t.Fatal("manual non-WGP peer was unexpectedly deleted")
	}

	// 4. FetchConnections filters to VPN/branch CIDRs, aggregates ephemeral ports, parses ICMP, and sorts by bytes
	connRes, err := FetchConnections(context.Background(), ConnectionsRequest{
		Target:             target,
		FilterCidrs:        []string{"10.100.0.0/24", "192.168.10.0/24"},
		IncludeAll:         false,
		AggregateByService: true,
		Limit:              100,
	})
	if err != nil {
		t.Fatalf("FetchConnections failed: %v", err)
	}
	if connRes.TotalRawCount != 4 || connRes.MatchedCount != 3 || len(connRes.Connections) != 2 {
		t.Fatalf("unexpected FetchConnections counts: %+v", connRes)
	}
	top := connRes.Connections[0]
	if top.SrcIP != "192.168.10.25" || top.DstIP != "192.168.0.111" || top.DstPort != 443 || top.ConnectionCount != 2 || top.TotalBytes != 11500 {
		t.Fatalf("unexpected top aggregated connection: %+v", top)
	}
	if connRes.Connections[1].Protocol != "icmp" || connRes.Connections[1].DstPort != 0 {
		t.Fatalf("unexpected ICMP flow: %+v", connRes.Connections[1])
	}
}
