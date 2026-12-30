// SPDX-License-Identifier: LGPL-3.0-or-later

package lsl

import "fmt"

// Protocol is what binds to a link. The legal bindings on `ether` and `raw`
// links are the table of `LNK-BIND-004` and no others; over a presented carrier
// they are the presenter's (`LNK-BIND-010`).
type Protocol uint8

// NoProtocol is a binding over a presented carrier that names no protocol of
// this layer (`LNK-BIND-010`). The presenter admits it and its selector keys
// it, as for any binding there; it is reported for no protocol, and no `ether`
// or `raw` link takes it.
const NoProtocol Protocol = 0

const (
	ProtoIPv4 Protocol = iota + 1
	ProtoIPv6
	ProtoARP
	ProtoIPX
	// ProtoLLC is the IEEE 802.2 service, and it is the sole binding an
	// `Ethernet_802.2` link may have (`LNK-BIND-005`). Protocols reach it by
	// registering a SAP with the LLC engine rather than by binding here.
	ProtoLLC
	// ProtoPPPoEDiscovery and ProtoPPPoESession are the two stages of PPP over
	// Ethernet (RFC 2516), each under its own EtherType. The session's binding
	// is the one a PPP engine converses over (`LNK-CAR-035`).
	ProtoPPPoEDiscovery
	ProtoPPPoESession
)

// Protocols returns the protocols this version names: the ones `LNK-BIND-004`
// lists, in its order. [NoProtocol] is not one of them.
func Protocols() []Protocol {
	return []Protocol{ProtoIPv4, ProtoIPv6, ProtoARP, ProtoIPX, ProtoLLC,
		ProtoPPPoEDiscovery, ProtoPPPoESession}
}

func (p Protocol) String() string {
	switch p {
	case ProtoIPv4:
		return "ipv4"
	case ProtoIPv6:
		return "ipv6"
	case ProtoARP:
		return "arp"
	case ProtoIPX:
		return "ipx"
	case ProtoLLC:
		return "llc"
	case ProtoPPPoEDiscovery:
		return "pppoe-discovery"
	case ProtoPPPoESession:
		return "pppoe-session"
	case NoProtocol:
		return "none"
	default:
		return fmt.Sprintf("Protocol(%d)", uint8(p))
	}
}

// SelectorForm says how a binding is selected within its link, which is a
// property of the encapsulation rather than of the protocol.
type SelectorForm uint8

const (
	// FormNone: the encapsulation has no selector, so the link bears exactly
	// one binding and the question does not arise.
	FormNone SelectorForm = iota + 1
	// FormEtherType: a 16-bit EtherType.
	FormEtherType
	// FormRawIPX: the fixed selector of an `Ethernet_802.3` link, whose
	// delivered and emitted payload must begin with the required `FF FF`.
	FormRawIPX
	// FormRaw: the selector named by a `host-fd` carrier declaration, which is
	// where a raw link's selector comes from rather than from the wire.
	FormRaw
	// FormPresented: a selector whose shape is a presenter's
	// (`LNK-FRAME-010`). This layer holds it, compares it and matches on it,
	// and never reads inside it -- Key is opaque octets carried in a string
	// because a string is the comparable one, and equality is the whole of
	// what the clause requires of it.
	FormPresented
)

// Selector is the normalized selector of `LNK-BIND-004`: what a binding matches
// on ingress and emits on egress. It is derived from the protocol and the link
// and is never configured, which is why a binding stores none.
// There was a FormSNAP until version 0.13, carrying a 24-bit OUI and a 16-bit
// protocol identifier. It went with the encapsulation that used it: a SNAP
// registration is now made with the sublayer of llc-layer, whose key those five
// octets are, and nothing this layer selects on is inside a protocol data unit.
type Selector struct {
	Form      SelectorForm
	EtherType uint16      // FormEtherType
	Raw       RawSelector // FormRaw
	Key       string      // FormPresented
}

// Key returns a presenter's selector for these octets (`LNK-FRAME-010`). It is
// a constructor rather than a struct literal so that the one field this layer
// does not interpret is also the one field a caller cannot set by accident on
// a selector of another form.
func Key(octets []byte) Selector {
	return Selector{Form: FormPresented, Key: string(octets)}
}

// Octets returns the selector's key. It is nil on every form but
// FormPresented, which has no meaning this layer could render.
func (s Selector) Octets() []byte {
	if s.Form != FormPresented {
		return nil
	}
	return []byte(s.Key)
}

func (s Selector) String() string {
	switch s.Form {
	case FormEtherType:
		return fmt.Sprintf("EtherType 0x%04X", s.EtherType)
	case FormRawIPX:
		return "fixed selector ipx, payload beginning FF FF"
	case FormRaw:
		return s.Raw.String()
	case FormPresented:
		return fmt.Sprintf("presenter's key %X", []byte(s.Key))
	default:
		return "none; the link's sole binding"
	}
}

// The EtherTypes of the binding table.
const (
	etherTypeIP   = 0x0800
	etherTypeARP  = 0x0806
	etherTypeIPX  = 0x8137
	etherTypeIPv6 = 0x86DD

	etherTypePPPoEDiscovery = 0x8863
	etherTypePPPoESession   = 0x8864
)

// selectorFor is the binding table of `LNK-BIND-004` as a function. A pair the
// table does not carry is refused: a binding is declared, never discovered, so
// there is no fallback to guess with.
func selectorFor(p Protocol, l *Link) (Selector, error) {
	if p == NoProtocol {
		return Selector{}, refuse("LNK-BIND-010",
			"a binding to a %s link names a protocol of this layer; naming none is for a binding "+
				"over a presented carrier, where the presenter admits it", l.nature)
	}
	if l.nature == NatureRaw {
		want := l.carrier.selector
		if (p == ProtoIPv4 && want == SelectorIPv4) || (p == ProtoIPv6 && want == SelectorIPv6) {
			return Selector{Form: FormRaw, Raw: want}, nil
		}
		// Under `ip` each datagram says its own version, so the link bears a
		// binding for each and a binding's selector is its version
		// (`LNK-BIND-004`).
		if want == SelectorIP && p == ProtoIPv4 {
			return Selector{Form: FormRaw, Raw: SelectorIPv4}, nil
		}
		if want == SelectorIP && p == ProtoIPv6 {
			return Selector{Form: FormRaw, Raw: SelectorIPv6}, nil
		}
		if p == ProtoIPv4 || p == ProtoIPv6 {
			return Selector{}, refuse("LNK-BIND-004",
				"this raw carrier declared the selector %s, so %s cannot also bind to its link", want, p)
		}
		return Selector{}, refuse("LNK-BIND-004", "%s does not bind to a raw link", p)
	}

	if l.encap == Ethernet8022 {
		if p != ProtoLLC {
			return Selector{}, refuse("LNK-BIND-005",
				"an Ethernet_802.2 link bears exactly one binding, llc, and %s is not it; "+
					"%s over LLC is a SAP registered with the LLC service, and the octets on the wire are unchanged", p, p)
		}
		return Selector{Form: FormNone}, nil
	}
	if p == ProtoLLC {
		return Selector{}, refuse("LNK-BIND-004", "the llc service binds to Ethernet_802.2 and not to %s", l.encap)
	}

	switch l.encap {
	case EthernetII:
		switch p {
		case ProtoIPv4:
			return Selector{Form: FormEtherType, EtherType: etherTypeIP}, nil
		case ProtoIPv6:
			return Selector{Form: FormEtherType, EtherType: etherTypeIPv6}, nil
		case ProtoARP:
			return Selector{Form: FormEtherType, EtherType: etherTypeARP}, nil
		case ProtoIPX:
			return Selector{Form: FormEtherType, EtherType: etherTypeIPX}, nil
		case ProtoPPPoEDiscovery:
			return Selector{Form: FormEtherType, EtherType: etherTypePPPoEDiscovery}, nil
		case ProtoPPPoESession:
			return Selector{Form: FormEtherType, EtherType: etherTypePPPoESession}, nil
		}
	case Ethernet8023:
		if p == ProtoIPX {
			return Selector{Form: FormRawIPX}, nil
		}
	}
	return Selector{}, refuse("LNK-BIND-004", "%s does not bind to %s", p, l.encap)
}

// binding is the engine's record of one protocol attached to one link. It is
// held here rather than on the link because the encapsulation is a link and not
// a key on a binding (`LNK-BIND-006`), and because a link owns exactly the five
// things `LNK-LNK-007` lists and a binding table is not one of them.
type binding struct {
	proto   Protocol
	link    *Link
	handler Handler
	groups  []NodeAddr

	// sel is the selector of a binding on an `sdu` link and the zero value on
	// every other, where it is derived instead (`LNK-BIND-010`).
	sel Selector

	// sdu is the user of a binding on an `sdu` link. It is a second field
	// rather than a type assertion on handler because handler is an adapter
	// this package made, and asserting on one's own wrapper is a way of asking
	// a question one already knows the answer to.
	sdu SDUHandler

	// presents is the carrier this binding backs, where it backs one
	// (`LNK-CAR-025`). A binding that presents delivers into that carrier's
	// ingress rather than to a handler, and has none -- unless its presenter
	// converses, and then the handler is the presenter's, told of this link
	// as any protocol on it is (`LNK-CAR-035`).
	presents *Carrier
}

// EtherBinding attaches a protocol to a framed link.
type EtherBinding struct{ b *binding }

// RawBinding attaches a protocol to an unframed link.
type RawBinding struct{ b *binding }

// Bind attaches a protocol to this link. A binding is declared and never
// discovered (`LNK-BIND-002`), and it is keyed by protocol within the link
// (`LNK-BIND-001`).
func (l *EtherLink) Bind(p Protocol, h Handler) (*EtherBinding, error) {
	b, err := l.bind(p, h)
	if err != nil {
		return nil, err
	}
	return &EtherBinding{b: b}, nil
}

// Bind attaches a protocol to this raw link.
func (l *RawLink) Bind(p Protocol, h Handler) (*RawBinding, error) {
	b, err := l.bind(p, h)
	if err != nil {
		return nil, err
	}
	return &RawBinding{b: b}, nil
}

func (l *Link) bind(p Protocol, h Handler) (*binding, error) {
	if h == nil {
		return nil, refuse("LNK-BIND-002", "a binding needs a handler; there is nothing to deliver to")
	}
	if _, err := selectorFor(p, l); err != nil {
		return nil, err
	}

	e := l.carrier.engine
	e.mu.Lock()
	defer e.mu.Unlock()
	if !l.declared() {
		return nil, refuse("LNK-LNK-013", "this link declaration has been removed")
	}
	for _, existing := range e.bindings[l] {
		if existing.proto == p {
			return nil, refuse("LNK-BIND-001", "%s is already bound to this link", p)
		}
		if l.nature == NatureEther && l.encap == Ethernet8022 {
			return nil, refuse("LNK-BIND-005", "an Ethernet_802.2 link bears exactly one binding")
		}
	}
	b := &binding{proto: p, link: l, handler: h}
	if e.bindings == nil {
		e.bindings = make(map[*Link][]*binding)
	}
	e.bindings[l] = append(e.bindings[l], b)
	return b, nil
}

// bindPresenting is [Link.bind] for the one binding that has no handler: the
// presentation is what it delivers into (`LNK-CAR-025`). It is unexported
// because the only way to reach it is [EtherLink.Present], which is what makes
// a presenter unable to present over an attachment it does not own.
func (l *Link) bindPresenting(p Protocol) (*binding, error) {
	if _, err := selectorFor(p, l); err != nil {
		return nil, err
	}
	e := l.carrier.engine
	e.mu.Lock()
	defer e.mu.Unlock()
	if !l.declared() {
		return nil, refuse("LNK-LNK-013", "this link declaration has been removed")
	}
	for _, existing := range e.bindings[l] {
		if existing.proto == p {
			return nil, refuse("LNK-BIND-001", "%s is already bound to this link", p)
		}
		if l.nature == NatureEther && l.encap == Ethernet8022 {
			return nil, refuse("LNK-BIND-005", "an Ethernet_802.2 link bears exactly one binding")
		}
	}
	b := &binding{proto: p, link: l}
	if e.bindings == nil {
		e.bindings = make(map[*Link][]*binding)
	}
	e.bindings[l] = append(e.bindings[l], b)
	return b, nil
}

// Protocol returns what this binding attaches.
func (b *EtherBinding) Protocol() Protocol { return b.b.proto }

// Protocol returns what this binding attaches.
func (b *RawBinding) Protocol() Protocol { return b.b.proto }

// Selector returns the normalized selector of `LNK-BIND-004`, derived from the
// protocol and the link. It is not stored: a binding carries no configuration
// (`LNK-BIND-007`) and the encapsulation is the link's (`LNK-BIND-006`).
func (b *EtherBinding) Selector() Selector { return b.b.selector() }

// Selector returns the raw selector the carrier declaration named.
func (b *RawBinding) Selector() Selector { return b.b.selector() }

func (b *binding) selector() Selector {
	if b.link.nature == NatureSDU {
		return b.sel
	}
	s, err := selectorFor(b.proto, b.link)
	if err != nil {
		// Unreachable: the pair was legal when the binding was declared and
		// neither half of it can change afterwards.
		panic("lsl: a declared binding became illegal: " + err.Error())
	}
	return s
}

// Snapshot returns the current view of this binding's link (`LNK-LNK-010`).
func (b *EtherBinding) Snapshot() Snapshot { return b.b.snapshot() }

// Snapshot returns the current view of this binding's link.
func (b *RawBinding) Snapshot() Snapshot { return b.b.snapshot() }

func (b *binding) snapshot() Snapshot {
	e := b.link.carrier.engine
	e.mu.Lock()
	defer e.mu.Unlock()
	return b.link.snapshot()
}

// Remove withdraws the binding. Every group subscription it holds goes with it,
// because a subscription is receive state this layer owns on behalf of the
// binding rather than something the binding owns (`LNK-BIND-008`).
func (b *EtherBinding) Remove() { b.b.remove() }

// Remove withdraws the binding.
func (b *RawBinding) Remove() { b.b.remove() }

func (b *binding) remove() {
	e := b.link.carrier.engine
	e.mu.Lock()
	kept := e.bindings[b.link][:0]
	for _, existing := range e.bindings[b.link] {
		if existing != b {
			kept = append(kept, existing)
		}
	}
	if len(kept) == 0 {
		delete(e.bindings, b.link)
	} else {
		e.bindings[b.link] = kept
	}
	b.groups = nil
	root := b.link.carrier.root()
	e.mu.Unlock()
	e.refreshGroups(root)
}

// BoundLinks reports the links a protocol is bound to, with each link's current
// snapshot (`LNK-BIND-003`). It is the call a protocol with something to
// announce uses to find its targets: an unsolicited advertisement has no
// request to echo, so the set of served links cannot be recovered from traffic
// (`LNK-BIND-002`).
func (e *Engine) BoundLinks(p Protocol) []Snapshot {
	if p == NoProtocol {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []Snapshot
	for _, c := range e.roots {
		c.collectBound(p, &out)
	}
	return out
}

func (c *Carrier) collectBound(p Protocol, out *[]Snapshot) {
	for _, l := range c.links {
		for _, b := range c.engine.bindings[l] {
			if b.proto == p {
				*out = append(*out, l.snapshot())
			}
			if b.presents != nil {
				b.presents.collectBound(p, out)
			}
		}
	}
	for _, ch := range c.children {
		ch.collectBound(p, out)
	}
}

// GroupReceiver is implemented by a backing resource that can be told which
// group node addresses must reach it. A root driver must arrange for every
// frame that could satisfy the current destination-acceptance set to be
// presented (`LNK-BIND-008`); a resource that cannot narrow its receive set at
// all satisfies that by presenting more, which is harmless because destination
// acceptance remains this engine's.
type GroupReceiver interface {
	SetReceiveGroups(groups []NodeAddr) error
}

// isGroup reports whether the address has the I/G bit set. Group membership is
// a property of the address, and the protocol computes which address it wants:
// this layer never derives one from a network-layer address (`LNK-BIND-009`).
func isGroup(a NodeAddr) bool { return a[0]&0x01 == 1 }

func isBroadcast(a NodeAddr) bool {
	return a == NodeAddr{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
}

// Subscribe adds a group node address to what this binding accepts. The address
// is supplied by the protocol rather than computed here.
func (b *EtherBinding) Subscribe(group NodeAddr) error {
	if !isGroup(group) {
		return refuse("LNK-BIND-008", "%s is an individual address, and only a group address is subscribed to", group)
	}
	if isBroadcast(group) {
		return refuse("LNK-BIND-009", "broadcast reception is implicit and requires no subscription")
	}
	e := b.b.link.carrier.engine
	e.mu.Lock()
	for _, g := range b.b.groups {
		if g == group {
			e.mu.Unlock()
			return nil
		}
	}
	b.b.groups = append(b.b.groups, group)
	root := b.b.link.carrier.root()
	e.mu.Unlock()
	return e.refreshGroups(root)
}

// Unsubscribe removes a group node address.
func (b *EtherBinding) Unsubscribe(group NodeAddr) error {
	e := b.b.link.carrier.engine
	e.mu.Lock()
	kept := b.b.groups[:0]
	for _, g := range b.b.groups {
		if g != group {
			kept = append(kept, g)
		}
	}
	b.b.groups = kept
	root := b.b.link.carrier.root()
	e.mu.Unlock()
	return e.refreshGroups(root)
}

// Groups returns the group addresses this binding is currently subscribed to.
func (b *EtherBinding) Groups() []NodeAddr {
	e := b.b.link.carrier.engine
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]NodeAddr, len(b.b.groups))
	copy(out, b.b.groups)
	return out
}

// refreshGroups tells the root's resource the union of every group any binding
// over it is subscribed to. It is a union rather than a per-binding set because
// a root driver presents frames to the engine and the engine decides who gets
// them; narrowing per binding at the driver would put destination acceptance
// below the boundary that owns it.
func (e *Engine) refreshGroups(root *Carrier) error {
	e.mu.Lock()
	gr, ok := root.res.(GroupReceiver)
	if !ok {
		e.mu.Unlock()
		return nil
	}
	seen := make(map[NodeAddr]bool)
	var union []NodeAddr
	root.collectGroups(seen, &union)
	e.mu.Unlock()
	return gr.SetReceiveGroups(union)
}

func (c *Carrier) collectGroups(seen map[NodeAddr]bool, out *[]NodeAddr) {
	for _, l := range c.links {
		for _, b := range c.engine.bindings[l] {
			for _, g := range b.groups {
				if !seen[g] {
					seen[g] = true
					*out = append(*out, g)
				}
			}
			if b.presents != nil {
				b.presents.collectGroups(seen, out)
			}
		}
	}
	for _, ch := range c.children {
		ch.collectGroups(seen, out)
	}
}

// subscribed reports whether this binding, or anything bound over a carrier it
// presents, asked for that group address. A presenting binding holds no
// subscriptions of its own and must still accept what its tenants asked for:
// the union goes down to the resource under `LNK-BIND-008`, and it is taken
// apart again one tier up by [Carrier.acceptUnit]. The engine lock is held.
func (b *binding) subscribed(dst NodeAddr) bool {
	for _, g := range b.groups {
		if g == dst {
			return true
		}
	}
	if b.presents == nil {
		return false
	}
	for _, l := range b.presents.links {
		for _, up := range b.presents.engine.bindings[l] {
			if up.subscribed(dst) {
				return true
			}
		}
	}
	return false
}
