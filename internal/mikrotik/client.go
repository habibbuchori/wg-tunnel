package mikrotik

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// TargetConfig describes the admin's local/VPN MikroTik RouterOS v7 REST endpoint.
// Passwords are used solely for Basic Auth over this local client and are NEVER logged.
type TargetConfig struct {
	URL         string `json:"url"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	InsecureTLS bool   `json:"insecureTls"`
}

// TestResult summarizes connectivity and RouterOS v7 capability inspection.
type TestResult struct {
	OK                  bool     `json:"ok"`
	Identity            string   `json:"identity"`
	Version             string   `json:"version"`
	BoardName           string   `json:"boardName"`
	WireGuardInterfaces []string `json:"wireGuardInterfaces"`
	PeerCount           int      `json:"peerCount"`
}

// PeerSpec defines a desired WireGuard peer on MikroTik.
type PeerSpec struct {
	Name            string `json:"name"`
	PublicKey       string `json:"publicKey"`
	PresharedKey    string `json:"presharedKey,omitempty"`
	EndpointAddress string `json:"endpointAddress"`
	EndpointPort    int    `json:"endpointPort"`
	AllowedAddress  string `json:"allowedAddress"`
	KeepaliveSec    int    `json:"keepaliveSec"`
	Comment         string `json:"comment"`
}

// RouteSpec defines a desired static route via the WireGuard interface.
type RouteSpec struct {
	DstAddress string `json:"dstAddress"`
	Comment    string `json:"comment"`
}

// ACLAddressListItem defines a managed RouterOS address-list entry.
type ACLAddressListItem struct {
	List    string `json:"list"`
	Address string `json:"address"`
	Comment string `json:"comment"`
}

// ACLFilterRule defines a managed RouterOS firewall filter rule (ordered top-to-bottom).
type ACLFilterRule struct {
	Chain           string `json:"chain"`
	InInterface     string `json:"inInterface,omitempty"`
	OutInterface    string `json:"outInterface,omitempty"`
	ConnectionState string `json:"connectionState,omitempty"`
	SrcAddressList  string `json:"srcAddressList,omitempty"`
	DstAddressList  string `json:"dstAddressList,omitempty"`
	Action          string `json:"action"`
	Comment         string `json:"comment"`
}

// ACLNatRule defines a managed RouterOS firewall srcnat rule.
type ACLNatRule struct {
	Chain          string `json:"chain"`
	OutInterface   string `json:"outInterface,omitempty"`
	SrcAddressList string `json:"srcAddressList,omitempty"`
	DstAddressList string `json:"dstAddressList,omitempty"`
	Action         string `json:"action"`
	Comment        string `json:"comment"`
}

// ACLSpec encapsulates all managed WGP-ACL:<iface> firewall items.
type ACLSpec struct {
	Tag          string               `json:"tag"`
	AddressLists []ACLAddressListItem `json:"addressLists"`
	FilterRules  []ACLFilterRule      `json:"filterRules"`
	NatRules     []ACLNatRule         `json:"natRules"`
}

// SyncRequest describes a full or incremental idempotent sync to MikroTik RouterOS v7.
type SyncRequest struct {
	Target            TargetConfig `json:"target"`
	InterfaceName     string       `json:"interfaceName"`
	Mode              string       `json:"mode"` // "full" | "sync"
	ListenPort        int          `json:"listenPort"`
	PrivateKey        string       `json:"privateKey,omitempty"`
	TunnelAddressCIDR string       `json:"tunnelAddressCidr"`
	NodeComment       string       `json:"nodeComment"`
	Peers             []PeerSpec   `json:"peers"`
	Routes            []RouteSpec  `json:"routes"`
	IncludeFirewall   bool         `json:"includeFirewall"`
	PruneRemovedPeers bool         `json:"pruneRemovedPeers"`
	ACL               *ACLSpec     `json:"acl,omitempty"`
}

// SyncStep reports a single operation executed against RouterOS.
type SyncStep struct {
	Action string `json:"action"`
	Detail string `json:"detail"`
	OK     bool   `json:"ok"`
}

// SyncResult returns exact counts and step log from SyncNode.
type SyncResult struct {
	OK               bool       `json:"ok"`
	RouterIdentity   string     `json:"routerIdentity"`
	RouterVersion    string     `json:"routerVersion"`
	InterfaceCreated bool       `json:"interfaceCreated"`
	InterfaceUpdated bool       `json:"interfaceUpdated"`
	AddressAdded     bool       `json:"addressAdded"`
	PeersAdded       int        `json:"peersAdded"`
	PeersUpdated     int        `json:"peersUpdated"`
	PeersRemoved     int        `json:"peersRemoved"`
	RoutesAdded      int        `json:"routesAdded"`
	AclRulesApplied  int        `json:"aclRulesApplied"`
	NatRulesApplied  int        `json:"natRulesApplied"`
	Steps            []SyncStep `json:"steps"`
}

// NormalizeBaseURL validates and normalizes a MikroTik URL (e.g. "192.168.0.1" -> "http://192.168.0.1").
func NormalizeBaseURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("alamat MikroTik wajib diisi (contoh: http://192.168.0.1 atau https://10.100.0.1)")
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("alamat MikroTik tidak valid: %q", raw)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.Path = strings.TrimSuffix(u.Path, "/rest")
	u.RawQuery = ""
	u.Fragment = ""
	return strings.TrimRight(u.String(), "/"), nil
}

type restClient struct {
	baseURL  string
	username string
	password string
	http     *http.Client
}

func newRESTClient(target TargetConfig) (*restClient, error) {
	base, err := NormalizeBaseURL(target.URL)
	if err != nil {
		return nil, err
	}
	user := strings.TrimSpace(target.Username)
	if user == "" {
		return nil, errors.New("username MikroTik wajib diisi")
	}

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: target.InsecureTLS, //nolint:gosec // explicit admin opt-in for RouterOS self-signed www-ssl
		},
	}
	return &restClient{
		baseURL:  base,
		username: user,
		password: target.Password,
		http: &http.Client{
			Transport: tr,
			Timeout:   15 * time.Second,
		},
	}, nil
}

func (c *restClient) do(ctx context.Context, method, path string, body any, out any) error {
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+"/rest"+path, bodyReader)
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.username, c.password)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("gagal terhubung ke MikroTik (%s): pastikan layanan www/www-ssl aktif dan PC ini dapat menjangkau IP MikroTik (%v)", c.baseURL, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return fmt.Errorf("gagal membaca respon MikroTik: %w", err)
	}

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return errors.New("autentikasi MikroTik ditolak (401/403): periksa username/password dan pastikan user memiliki izin rest-api & write")
	}
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("endpoint REST API tidak ditemukan (%s): pastikan RouterOS versi 7.1 atau lebih baru", path)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var rosErr struct {
			Detail  string `json:"detail"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(respBytes, &rosErr)
		msg := strings.TrimSpace(rosErr.Detail)
		if msg == "" {
			msg = strings.TrimSpace(rosErr.Message)
		}
		if msg == "" {
			msg = strings.TrimSpace(string(respBytes))
		}
		return fmt.Errorf("MikroTik menolak %s %s (HTTP %d): %s", method, path, resp.StatusCode, msg)
	}

	if out != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("format respon MikroTik tidak valid pada %s: %w", path, err)
		}
	}
	return nil
}

// TestConnection verifies REST API reachability, RouterOS v7 version, and existing WireGuard interfaces.
func TestConnection(ctx context.Context, target TargetConfig) (*TestResult, error) {
	c, err := newRESTClient(target)
	if err != nil {
		return nil, err
	}

	var identity struct {
		Name string `json:"name"`
	}
	if err := c.do(ctx, http.MethodGet, "/system/identity", nil, &identity); err != nil {
		return nil, err
	}

	var resource struct {
		Version   string `json:"version"`
		BoardName string `json:"board-name"`
	}
	if err := c.do(ctx, http.MethodGet, "/system/resource", nil, &resource); err != nil {
		return nil, err
	}

	var ifaces []struct {
		Name string `json:"name"`
	}
	if err := c.do(ctx, http.MethodGet, "/interface/wireguard", nil, &ifaces); err != nil {
		return nil, err
	}

	var peers []map[string]any
	if err := c.do(ctx, http.MethodGet, "/interface/wireguard/peers", nil, &peers); err != nil {
		return nil, err
	}

	names := make([]string, 0, len(ifaces))
	for _, inf := range ifaces {
		if inf.Name != "" {
			names = append(names, inf.Name)
		}
	}

	return &TestResult{
		OK:                  true,
		Identity:            identity.Name,
		Version:             resource.Version,
		BoardName:           resource.BoardName,
		WireGuardInterfaces: names,
		PeerCount:           len(peers),
	}, nil
}

// SyncNode applies WireGuard interface (when mode=="full"), peers, routes, and
// managed Firewall ACL/NAT rules idempotently via RouterOS v7 REST API.
func SyncNode(ctx context.Context, req SyncRequest) (*SyncResult, error) {
	c, err := newRESTClient(req.Target)
	if err != nil {
		return nil, err
	}

	iface := strings.TrimSpace(req.InterfaceName)
	if iface == "" {
		return nil, errors.New("nama interface WireGuard tidak boleh kosong")
	}

	res := &SyncResult{
		OK:    true,
		Steps: make([]SyncStep, 0, 12),
	}

	// Verify router identity & version first
	var identity struct {
		Name string `json:"name"`
	}
	if err := c.do(ctx, http.MethodGet, "/system/identity", nil, &identity); err != nil {
		return nil, err
	}
	var resource struct {
		Version string `json:"version"`
	}
	_ = c.do(ctx, http.MethodGet, "/system/resource", nil, &resource)
	res.RouterIdentity = identity.Name
	res.RouterVersion = resource.Version

	// Step 1: WireGuard Interface & Tunnel IP (full setup mode)
	if req.Mode == "full" {
		var ifaces []struct {
			ID   string `json:".id"`
			Name string `json:"name"`
		}
		if err := c.do(ctx, http.MethodGet, "/interface/wireguard", nil, &ifaces); err != nil {
			return nil, err
		}

		var existingID string
		for _, inf := range ifaces {
			if inf.Name == iface {
				existingID = inf.ID
				break
			}
		}

		port := req.ListenPort
		if port <= 0 {
			port = 51820
		}
		payload := map[string]string{
			"name":        iface,
			"listen-port": strconv.Itoa(port),
		}
		if req.NodeComment != "" {
			payload["comment"] = req.NodeComment
		}
		priv := strings.TrimSpace(req.PrivateKey)
		if priv != "" && !strings.HasPrefix(priv, "<") {
			payload["private-key"] = priv
		}

		if existingID == "" {
			if err := c.do(ctx, http.MethodPut, "/interface/wireguard", payload, nil); err != nil {
				return nil, err
			}
			res.InterfaceCreated = true
			res.Steps = append(res.Steps, SyncStep{Action: "interface", Detail: "Interface " + iface + " dibuat", OK: true})
		} else {
			delete(payload, "name")
			if err := c.do(ctx, http.MethodPatch, "/interface/wireguard/"+url.PathEscape(existingID), payload, nil); err != nil {
				return nil, err
			}
			res.InterfaceUpdated = true
			res.Steps = append(res.Steps, SyncStep{Action: "interface", Detail: "Interface " + iface + " diperbarui", OK: true})
		}

		if strings.TrimSpace(req.TunnelAddressCIDR) != "" {
			var addrs []struct {
				ID        string `json:".id"`
				Address   string `json:"address"`
				Interface string `json:"interface"`
			}
			if err := c.do(ctx, http.MethodGet, "/ip/address", nil, &addrs); err != nil {
				return nil, err
			}
			foundAddr := false
			for _, a := range addrs {
				if a.Interface == iface && a.Address == req.TunnelAddressCIDR {
					foundAddr = true
					break
				}
			}
			if !foundAddr {
				addrPayload := map[string]string{
					"address":   req.TunnelAddressCIDR,
					"interface": iface,
				}
				if req.NodeComment != "" {
					addrPayload["comment"] = req.NodeComment
				}
				if err := c.do(ctx, http.MethodPut, "/ip/address", addrPayload, nil); err != nil {
					return nil, err
				}
				res.AddressAdded = true
				res.Steps = append(res.Steps, SyncStep{Action: "address", Detail: "IP " + req.TunnelAddressCIDR + " dipasang pada " + iface, OK: true})
			}
		}
	}

	// Step 2: Sync WireGuard Peers
	var existingPeers []struct {
		ID        string `json:".id"`
		Interface string `json:"interface"`
		PublicKey string `json:"public-key"`
		Comment   string `json:"comment"`
	}
	if err := c.do(ctx, http.MethodGet, "/interface/wireguard/peers", nil, &existingPeers); err != nil {
		return nil, err
	}

	existingByPub := make(map[string]string)
	for _, p := range existingPeers {
		if p.Interface == iface && p.PublicKey != "" {
			existingByPub[p.PublicKey] = p.ID
		}
	}

	desiredPub := make(map[string]bool, len(req.Peers))
	for _, peer := range req.Peers {
		pub := strings.TrimSpace(peer.PublicKey)
		if pub == "" {
			continue
		}
		desiredPub[pub] = true

		keepalive := peer.KeepaliveSec
		if keepalive <= 0 {
			keepalive = 25
		}
		payload := map[string]string{
			"interface":            iface,
			"public-key":           pub,
			"endpoint-address":     strings.TrimSpace(peer.EndpointAddress),
			"endpoint-port":        strconv.Itoa(peer.EndpointPort),
			"allowed-address":      strings.TrimSpace(peer.AllowedAddress),
			"persistent-keepalive": strconv.Itoa(keepalive) + "s",
			"comment":              peer.Comment,
		}
		if strings.TrimSpace(peer.PresharedKey) != "" {
			payload["preshared-key"] = strings.TrimSpace(peer.PresharedKey)
		}

		if existingID, ok := existingByPub[pub]; ok {
			delete(payload, "interface")
			delete(payload, "public-key")
			if err := c.do(ctx, http.MethodPatch, "/interface/wireguard/peers/"+url.PathEscape(existingID), payload, nil); err != nil {
				return nil, err
			}
			res.PeersUpdated++
		} else {
			if err := c.do(ctx, http.MethodPut, "/interface/wireguard/peers", payload, nil); err != nil {
				return nil, err
			}
			res.PeersAdded++
		}
	}

	if req.PruneRemovedPeers {
		for _, p := range existingPeers {
			if p.Interface != iface || desiredPub[p.PublicKey] {
				continue
			}
			if !strings.HasPrefix(p.Comment, "To ") && !strings.HasPrefix(p.Comment, "WG-Panel:") {
				continue
			}
			if err := c.do(ctx, http.MethodDelete, "/interface/wireguard/peers/"+url.PathEscape(p.ID), nil, nil); err != nil {
				return nil, err
			}
			res.PeersRemoved++
		}
	}
	res.Steps = append(res.Steps, SyncStep{
		Action: "peers",
		Detail: fmt.Sprintf("Peers: +%d baru, %d diperbarui, -%d dihapus", res.PeersAdded, res.PeersUpdated, res.PeersRemoved),
		OK:     true,
	})

	// Step 3: Static Routes
	if len(req.Routes) > 0 {
		var existingRoutes []struct {
			DstAddress string `json:"dst-address"`
			Gateway    string `json:"gateway"`
		}
		if err := c.do(ctx, http.MethodGet, "/ip/route", nil, &existingRoutes); err != nil {
			return nil, err
		}
		hasRoute := func(dst string) bool {
			for _, er := range existingRoutes {
				if er.DstAddress == dst && er.Gateway == iface {
					return true
				}
			}
			return false
		}
		for _, rt := range req.Routes {
			if hasRoute(rt.DstAddress) {
				continue
			}
			if err := c.do(ctx, http.MethodPut, "/ip/route", map[string]string{
				"dst-address": rt.DstAddress,
				"gateway":     iface,
				"comment":     rt.Comment,
			}, nil); err != nil {
				return nil, err
			}
			res.RoutesAdded++
		}
		res.Steps = append(res.Steps, SyncStep{
			Action: "routes",
			Detail: fmt.Sprintf("Static routes: +%d ditambahkan", res.RoutesAdded),
			OK:     true,
		})
	}

	// Step 4: Self-healing Firewall ACL & Auto-NAT
	if req.IncludeFirewall && req.ACL != nil && strings.TrimSpace(req.ACL.Tag) != "" {
		tag := req.ACL.Tag

		// Clean only items managed by WG-Panel (comment starts with WGP-ACL:<iface>)
		if err := c.deleteTaggedItems(ctx, "/ip/firewall/filter", tag); err != nil {
			return nil, err
		}
		if err := c.deleteTaggedItems(ctx, "/ip/firewall/nat", tag); err != nil {
			return nil, err
		}
		if err := c.deleteTaggedItems(ctx, "/ip/firewall/address-list", tag); err != nil {
			return nil, err
		}

		// Populate address-lists
		for _, item := range req.ACL.AddressLists {
			if err := c.do(ctx, http.MethodPut, "/ip/firewall/address-list", map[string]string{
				"list":    item.List,
				"address": item.Address,
				"comment": item.Comment,
			}, nil); err != nil {
				return nil, err
			}
		}

		// Find top existing filter rule .id (NEVER send "place-before":"0" on REST API!)
		var remainingFilters []struct {
			ID string `json:".id"`
		}
		if err := c.do(ctx, http.MethodGet, "/ip/firewall/filter", nil, &remainingFilters); err != nil {
			return nil, err
		}
		topID := ""
		if len(remainingFilters) > 0 {
			topID = remainingFilters[0].ID
		}

		// Insert rules in FORWARD top-to-bottom order with place-before=topID
		// so each rule lands directly above the previous top rule in exact final order!
		for _, rule := range req.ACL.FilterRules {
			body := map[string]string{
				"chain":   rule.Chain,
				"action":  rule.Action,
				"comment": rule.Comment,
			}
			if rule.InInterface != "" {
				body["in-interface"] = rule.InInterface
			}
			if rule.OutInterface != "" {
				body["out-interface"] = rule.OutInterface
			}
			if rule.ConnectionState != "" {
				body["connection-state"] = rule.ConnectionState
			}
			if rule.SrcAddressList != "" {
				body["src-address-list"] = rule.SrcAddressList
			}
			if rule.DstAddressList != "" {
				body["dst-address-list"] = rule.DstAddressList
			}
			if topID != "" {
				body["place-before"] = topID
			}
			if err := c.do(ctx, http.MethodPut, "/ip/firewall/filter", body, nil); err != nil {
				return nil, err
			}
			res.AclRulesApplied++
		}

		// Populate NAT rules
		for _, nat := range req.ACL.NatRules {
			body := map[string]string{
				"chain":   nat.Chain,
				"action":  nat.Action,
				"comment": nat.Comment,
			}
			if nat.OutInterface != "" {
				body["out-interface"] = nat.OutInterface
			}
			if nat.SrcAddressList != "" {
				body["src-address-list"] = nat.SrcAddressList
			}
			if nat.DstAddressList != "" {
				body["dst-address-list"] = nat.DstAddressList
			}
			if err := c.do(ctx, http.MethodPut, "/ip/firewall/nat", body, nil); err != nil {
				return nil, err
			}
			res.NatRulesApplied++
		}

		res.Steps = append(res.Steps, SyncStep{
			Action: "firewall",
			Detail: fmt.Sprintf("Firewall ACL: %d filter rules & %d NAT rules diterapkan (%s)", res.AclRulesApplied, res.NatRulesApplied, tag),
			OK:     true,
		})
	}

	return res, nil
}

func (c *restClient) deleteTaggedItems(ctx context.Context, path, tagPrefix string) error {
	var items []struct {
		ID      string `json:".id"`
		Comment string `json:"comment"`
	}
	if err := c.do(ctx, http.MethodGet, path, nil, &items); err != nil {
		return err
	}
	for _, it := range items {
		if it.ID != "" && strings.HasPrefix(it.Comment, tagPrefix) {
			if err := c.do(ctx, http.MethodDelete, path+"/"+url.PathEscape(it.ID), nil, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// ConnectionsRequest fetches live connection tracking entries from MikroTik RouterOS v7
// strictly via the admin's local-ui (zero data sent to VPS).
type ConnectionsRequest struct {
	Target             TargetConfig `json:"target"`
	FilterCidrs        []string     `json:"filterCidrs"`
	IncludeAll         bool         `json:"includeAll"`
	AggregateByService bool         `json:"aggregateByService"`
	Limit              int          `json:"limit"`
}

// LiveConnectionFlow represents one connection (or aggregated service flow) from MikroTik.
type LiveConnectionFlow struct {
	SrcIP           string `json:"srcIp"`
	DstIP           string `json:"dstIp"`
	Protocol        string `json:"protocol"`
	DstPort         int    `json:"dstPort"`
	OrigBytes       uint64 `json:"origBytes"`
	ReplBytes       uint64 `json:"replBytes"`
	TotalBytes      uint64 `json:"totalBytes"`
	OrigPackets     uint64 `json:"origPackets"`
	ReplPackets     uint64 `json:"replPackets"`
	ConnectionCount int    `json:"connectionCount"`
	TCPState        string `json:"tcpState,omitempty"`
	Timeout         string `json:"timeout,omitempty"`
	SeenReply       bool   `json:"seenReply"`
}

// ConnectionsResult wraps live MikroTik connection flows with summary totals.
type ConnectionsResult struct {
	OK             bool                 `json:"ok"`
	RouterIdentity string               `json:"routerIdentity"`
	RouterVersion  string               `json:"routerVersion"`
	TotalRawCount  int                  `json:"totalRawCount"`
	MatchedCount   int                  `json:"matchedCount"`
	TotalBytes     uint64               `json:"totalBytes"`
	TotalPackets   uint64               `json:"totalPackets"`
	Connections    []LiveConnectionFlow `json:"connections"`
}

func splitAddrPort(raw string) (ip netip.Addr, port int) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, 0
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr(), int(ap.Port())
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr, 0
	}
	if idx := strings.LastIndex(s, ":"); idx > 0 {
		if addr, err := netip.ParseAddr(strings.Trim(s[:idx], "[]")); err == nil {
			p, _ := strconv.Atoi(s[idx+1:])
			return addr, p
		}
	}
	return netip.Addr{}, 0
}

func parseUint64Str(raw string) uint64 {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0
	}
	return n
}

func compilePrefixes(cidrs []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		c := strings.TrimSpace(raw)
		if c == "" {
			continue
		}
		if p, err := netip.ParsePrefix(c); err == nil {
			out = append(out, p.Masked())
		} else if ip, err := netip.ParseAddr(c); err == nil && ip.Is4() {
			out = append(out, netip.PrefixFrom(ip, 32))
		}
	}
	return out
}

func matchesAnyPrefix(prefixes []netip.Prefix, ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	for _, p := range prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// FetchConnections queries /rest/ip/firewall/connection on MikroTik RouterOS v7,
// filters to VPN/branch subnets (unless IncludeAll=true), optionally aggregates
// ephemeral source ports by (srcIp, dstIp, protocol, dstPort), and sorts by bytes.
func FetchConnections(ctx context.Context, req ConnectionsRequest) (*ConnectionsResult, error) {
	c, err := newRESTClient(req.Target)
	if err != nil {
		return nil, err
	}

	var identity struct {
		Name string `json:"name"`
	}
	if err := c.do(ctx, http.MethodGet, "/system/identity", nil, &identity); err != nil {
		return nil, err
	}
	var resource struct {
		Version string `json:"version"`
	}
	_ = c.do(ctx, http.MethodGet, "/system/resource", nil, &resource)

	var rawConns []struct {
		Protocol    string `json:"protocol"`
		SrcAddress  string `json:"src-address"`
		DstAddress  string `json:"dst-address"`
		OrigBytes   string `json:"orig-bytes"`
		ReplBytes   string `json:"repl-bytes"`
		OrigPackets string `json:"orig-packets"`
		ReplPackets string `json:"repl-packets"`
		TCPState    string `json:"tcp-state"`
		Timeout     string `json:"timeout"`
		SeenReply   string `json:"seen-reply"`
	}
	if err := c.do(ctx, http.MethodGet, "/ip/firewall/connection", nil, &rawConns); err != nil {
		return nil, err
	}

	prefixes := compilePrefixes(req.FilterCidrs)
	filterActive := !req.IncludeAll && len(prefixes) > 0

	type aggKey struct {
		srcIP    string
		dstIP    string
		protocol string
		dstPort  int
	}
	aggMap := make(map[aggKey]*LiveConnectionFlow)
	list := make([]LiveConnectionFlow, 0)
	matched := 0

	for _, rc := range rawConns {
		srcAddr, _ := splitAddrPort(rc.SrcAddress)
		dstAddr, dstPort := splitAddrPort(rc.DstAddress)
		if !srcAddr.IsValid() || !dstAddr.IsValid() {
			continue
		}
		if filterActive && !matchesAnyPrefix(prefixes, srcAddr) && !matchesAnyPrefix(prefixes, dstAddr) {
			continue
		}
		matched++

		proto := strings.ToLower(strings.TrimSpace(rc.Protocol))
		if proto == "" {
			proto = "unknown"
		}
		if proto == "icmp" {
			dstPort = 0
		}

		origB := parseUint64Str(rc.OrigBytes)
		replB := parseUint64Str(rc.ReplBytes)
		origP := parseUint64Str(rc.OrigPackets)
		replP := parseUint64Str(rc.ReplPackets)
		seenReply := strings.EqualFold(strings.TrimSpace(rc.SeenReply), "true") || replP > 0 || replB > 0

		if req.AggregateByService {
			k := aggKey{
				srcIP:    srcAddr.String(),
				dstIP:    dstAddr.String(),
				protocol: proto,
				dstPort:  dstPort,
			}
			it, ok := aggMap[k]
			if !ok {
				it = &LiveConnectionFlow{
					SrcIP:     k.srcIP,
					DstIP:     k.dstIP,
					Protocol:  k.protocol,
					DstPort:   k.dstPort,
					TCPState:  rc.TCPState,
					Timeout:   rc.Timeout,
					SeenReply: seenReply,
				}
				aggMap[k] = it
			}
			it.OrigBytes += origB
			it.ReplBytes += replB
			it.TotalBytes = it.OrigBytes + it.ReplBytes
			it.OrigPackets += origP
			it.ReplPackets += replP
			it.ConnectionCount++
			if seenReply {
				it.SeenReply = true
			}
			if it.TCPState == "" && rc.TCPState != "" {
				it.TCPState = rc.TCPState
			}
		} else {
			list = append(list, LiveConnectionFlow{
				SrcIP:           srcAddr.String(),
				DstIP:           dstAddr.String(),
				Protocol:        proto,
				DstPort:         dstPort,
				OrigBytes:       origB,
				ReplBytes:       replB,
				TotalBytes:      origB + replB,
				OrigPackets:     origP,
				ReplPackets:     replP,
				ConnectionCount: 1,
				TCPState:        rc.TCPState,
				Timeout:         rc.Timeout,
				SeenReply:       seenReply,
			})
		}
	}

	if req.AggregateByService {
		list = make([]LiveConnectionFlow, 0, len(aggMap))
		for _, it := range aggMap {
			list = append(list, *it)
		}
	}

	sort.Slice(list, func(i, j int) bool {
		if list[i].TotalBytes != list[j].TotalBytes {
			return list[i].TotalBytes > list[j].TotalBytes
		}
		return (list[i].OrigPackets + list[i].ReplPackets) > (list[j].OrigPackets + list[j].ReplPackets)
	})

	var totalBytes, totalPackets uint64
	for _, it := range list {
		totalBytes += it.TotalBytes
		totalPackets += it.OrigPackets + it.ReplPackets
	}

	limit := req.Limit
	if limit <= 0 {
		limit = 250
	}
	if limit > 1000 {
		limit = 1000
	}
	if len(list) > limit {
		list = list[:limit]
	}

	return &ConnectionsResult{
		OK:             true,
		RouterIdentity: identity.Name,
		RouterVersion:  resource.Version,
		TotalRawCount:  len(rawConns),
		MatchedCount:   matched,
		TotalBytes:     totalBytes,
		TotalPackets:   totalPackets,
		Connections:    list,
	}, nil
}
