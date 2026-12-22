package hub

import (
	"net/netip"
	"sync"
	"time"
)

const (
	statefulFlowTTL      = 120 * time.Second
	maxStatefulFlowCount = 16384
)

// ACLRule allows IPv4 traffic from any prefix in SrcCIDRs to any prefix in DstCIDRs.
type ACLRule struct {
	SrcCIDRs []string `json:"srcCidrs"`
	DstCIDRs []string `json:"dstCidrs"`
}

type compiledRule struct {
	src []netip.Prefix
	dst []netip.Prefix
}

type flowKey struct {
	src     netip.Addr
	dst     netip.Addr
	proto   uint8
	srcPort uint16
	dstPort uint16
}

// ACLRouter enforces L3 IPv4 peer-to-peer / peer-to-LAN access rules inside the VPS Hub,
// with a bounded stateful return-flow cache so allowed requests always receive replies.
type ACLRouter struct {
	mu      sync.RWMutex
	enforce bool
	rules   []compiledRule

	flowMu sync.Mutex
	flows  map[flowKey]time.Time
}

func NewACLRouter(enforce bool, rules []ACLRule) *ACLRouter {
	r := &ACLRouter{
		flows: make(map[flowKey]time.Time),
	}
	r.Update(enforce, rules)
	return r
}

func (a *ACLRouter) Update(enforce bool, rules []ACLRule) {
	compiled := make([]compiledRule, 0, len(rules))
	for _, rule := range rules {
		var cr compiledRule
		for _, raw := range rule.SrcCIDRs {
			if p, err := netip.ParsePrefix(raw); err == nil {
				cr.src = append(cr.src, p.Masked())
			} else if ip, err := netip.ParseAddr(raw); err == nil && ip.Is4() {
				cr.src = append(cr.src, netip.PrefixFrom(ip, 32))
			}
		}
		for _, raw := range rule.DstCIDRs {
			if p, err := netip.ParsePrefix(raw); err == nil {
				cr.dst = append(cr.dst, p.Masked())
			} else if ip, err := netip.ParseAddr(raw); err == nil && ip.Is4() {
				cr.dst = append(cr.dst, netip.PrefixFrom(ip, 32))
			}
		}
		if len(cr.src) > 0 && len(cr.dst) > 0 {
			compiled = append(compiled, cr)
		}
	}

	a.mu.Lock()
	a.enforce = enforce
	a.rules = compiled
	a.mu.Unlock()
}

func prefixSliceContains(list []netip.Prefix, ip netip.Addr) bool {
	for _, p := range list {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// AllowPacket evaluates whether a transit IPv4 packet is permitted under the current Hub ACL.
func (a *ACLRouter) AllowPacket(srcIP, dstIP netip.Addr, proto uint8, srcPort, dstPort uint16, now time.Time) bool {
	a.mu.RLock()
	enforce := a.enforce
	rules := a.rules
	a.mu.RUnlock()

	if !enforce {
		return true
	}

	// 1. Check forward ACL rules
	for _, rule := range rules {
		if prefixSliceContains(rule.src, srcIP) && prefixSliceContains(rule.dst, dstIP) {
			a.recordReturnFlow(flowKey{
				src:     dstIP,
				dst:     srcIP,
				proto:   proto,
				srcPort: dstPort,
				dstPort: srcPort,
			}, now)
			return true
		}
	}

	// 2. Check stateful return flow cache
	return a.matchReturnFlow(flowKey{
		src:     srcIP,
		dst:     dstIP,
		proto:   proto,
		srcPort: srcPort,
		dstPort: dstPort,
	}, now)
}

func (a *ACLRouter) recordReturnFlow(k flowKey, now time.Time) {
	a.flowMu.Lock()
	defer a.flowMu.Unlock()
	if len(a.flows) >= maxStatefulFlowCount {
		for fk, exp := range a.flows {
			if now.After(exp) {
				delete(a.flows, fk)
			}
		}
		if len(a.flows) >= maxStatefulFlowCount {
			// Evict a batch to stay strictly bounded in 512MB RAM environments
			removed := 0
			for fk := range a.flows {
				delete(a.flows, fk)
				removed++
				if removed >= 1024 {
					break
				}
			}
		}
	}
	a.flows[k] = now.Add(statefulFlowTTL)
}

func (a *ACLRouter) matchReturnFlow(k flowKey, now time.Time) bool {
	a.flowMu.Lock()
	defer a.flowMu.Unlock()
	exp, ok := a.flows[k]
	if !ok {
		return false
	}
	if now.After(exp) {
		delete(a.flows, k)
		return false
	}
	a.flows[k] = now.Add(statefulFlowTTL)
	return true
}
