// SPDX-License-Identifier: LGPL-3.0-or-later

package lsl

// Converser is a presenter that holds a session with a peer and presents the
// datagrams the session carries as a carrier bearing `raw` (`LNK-CAR-035`).
// PPP over Ethernet is the case: the session is RFC 2516's, what it carries is
// PPP, and what PPP carries is IP.
//
// Where a [Presenter] is a value on the path of a declaration, a Converser is
// on the path of every unit, and stands there as a driver stands beneath its
// own boundary. That is the whole difference, and it is why this layer still
// classifies nothing it does not own: what the session negotiated is read by
// the converser on octets it owns, and what crosses back is a datagram, whose
// version this layer reads as on any `raw` carrier (`LNK-FRAME-005`).
type Converser interface {
	// Converse is handed every unit the presenting binding is delivered, and
	// the node address it came from. It answers with the datagram the unit
	// carries, which this layer then accepts over the presented carrier in
	// the same delivery, or with nil for a unit that is the session's own.
	// The unit is owned for the duration of the call and no longer
	// (`LNK-DEL-008`), and so is the datagram, which may alias it.
	//
	// It runs where a handler runs: with no lock of this engine held, so it
	// may send on its own binding and say what its session is doing.
	Converse(src NodeAddr, unit []byte) []byte

	// Emit is handed every datagram a binding over the presented carrier
	// emits, after this layer's own preconditions (`LNK-DEL-006`). The
	// converser emits what its session makes of it on its own binding; the
	// datagram is the caller's for the duration of the call.
	Emit(datagram []byte) error

	// LinkChanged carries every observation of the link the presenting
	// binding is on. A converser is a protocol on that link and learns of a
	// change there first, which is how it knows its session cannot hold.
	LinkChanged(Event)
}

// ConverseDecl is what a conversing presenter declares with its carrier.
type ConverseDecl struct {
	// Selector is the one raw selector of the presented carrier's datagrams:
	// `ipv4`, `ipv6`, or `ip` where each says its own version (`LNK-CAR-010`).
	Selector RawSelector

	// HeaderLen is what the session adds to every datagram on the binding
	// below. The carrier's mtu is never more than that binding's ceiling less
	// this, whatever the session agreed (`LNK-CAR-035`).
	HeaderLen int
}

// Conversation is a conversing presenter's hold on what it presents: the
// carrier, its own binding, and the two things only it can say -- that its
// session holds, and that it has ended.
type Conversation struct {
	c *Carrier
}

// Converse declares a carrier bearing `raw`, backed by a binding on this link
// that the converser holds (`LNK-CAR-025`, `LNK-CAR-035`). The binding is made
// here, as [EtherLink.Present] makes one, so that a carrier cannot be presented
// over a binding somebody else holds.
//
// The carrier is absent until the converser says its session holds.
func (l *EtherLink) Converse(p Protocol, d ConverseDecl, cv Converser) (*Conversation, error) {
	if cv == nil {
		return nil, refuse("LNK-CAR-035", "a conversing presenter is the datapath of what it presents, and there is none")
	}
	if d.Selector != SelectorIPv4 && d.Selector != SelectorIPv6 && d.Selector != SelectorIP {
		return nil, refuse("LNK-CAR-010", "a raw carrier names exactly one selector: ipv4, ipv6, or ip")
	}
	if d.HeaderLen < 0 {
		return nil, refuse("LNK-CAR-035", "a session cannot add %d octets", d.HeaderLen)
	}
	b, err := l.Link.bindPresenting(p)
	if err != nil {
		return nil, err
	}
	e := l.carrier.engine
	e.mu.Lock()
	defer e.mu.Unlock()
	c := &Carrier{
		engine:   e,
		nature:   NatureRaw,
		prov:     ProvenancePresented,
		via:      b,
		conv:     cv,
		hdr:      d.HeaderLen,
		selector: d.Selector,
	}
	b.presents = c
	b.handler = conversing{cv}
	return &Conversation{c: c}, nil
}

// Carrier returns the presented carrier. Its one link is declared with
// [Carrier.DeclareRawLink], as on a root bearing `raw`.
func (v *Conversation) Carrier() *Carrier { return v.c }

// Hold says the session holds, with the mtu it agreed. The carrier becomes
// present, its link comes up, and the bindings over it are told so
// (`LNK-LNK-011`); a later Hold with another mtu is a change of the ceiling
// (`LNK-LNK-012`).
func (v *Conversation) Hold(mtu int) error {
	if mtu <= 0 {
		return refuse("LNK-CAR-035", "a session that holds carries a datagram of some size, not %d octets", mtu)
	}
	return v.say(true, mtu)
}

// End says the session has ended. The carrier is absent and its link down; the
// identity stands, because the binding does, and the next Hold is the same
// link coming up (`LNK-CAR-035`).
func (v *Conversation) End() { _ = v.say(false, v.c.stated) }

func (v *Conversation) say(held bool, mtu int) error {
	c := v.c
	e := c.engine
	e.mu.Lock()
	if !c.declared() {
		e.mu.Unlock()
		return c.withdrawn()
	}
	before := make(map[*Link]Snapshot)
	c.snapshots(before)
	c.held, c.stated = held, mtu
	e.queueChanges(before)
	e.mu.Unlock()
	e.flush()
	return nil
}

// Send emits one unit of the session on the presenting binding, to one peer.
// It is the converser's own binding, and it is sent as any `ether` binding's
// payload is (`LNK-DEL-005`).
func (v *Conversation) Send(dst NodeAddr, unit []byte) error {
	return v.c.via.emit(&dst, unit, 0)
}

// Snapshot returns the view of the link the presenting binding is on.
func (v *Conversation) Snapshot() Snapshot { return v.c.via.snapshot() }

// converse is the delivery of one unit to a conversing presenter, and of what
// it answers with one tier up. The dispatch lock is held, as for any delivery,
// and the engine lock is not.
func (c *Carrier) converse(src NodeAddr, unit []byte) {
	d := c.conv.Converse(src, unit)
	if d == nil {
		return
	}
	e := c.engine
	e.mu.Lock()
	if !c.declared() {
		e.mu.Unlock()
		return
	}
	got, reason := c.acceptDatagram(d, 0)
	if reason != dropNone {
		e.counters[reason]++
	}
	e.mu.Unlock()
	if got.h != nil {
		got.deliver()
	}
}

// conversing is the converser seen as the [Handler] of its own binding, so that
// it is announced to as any protocol on that link is. Units do not reach it
// through Deliver: the acceptance model hands them to [Converser.Converse], so
// that what it answers with is accepted in the same delivery.
type conversing struct{ cv Converser }

func (h conversing) Deliver(NodeAddr, []byte) {}

func (h conversing) LinkChanged(ev Event) { h.cv.LinkChanged(ev) }
