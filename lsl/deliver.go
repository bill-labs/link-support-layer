// SPDX-License-Identifier: LGPL-3.0-or-later

package lsl

// nodeAddrLen is the width of an Ethernet address, and the frame carries two of
// them before anything this layer has to decide about.
const nodeAddrLen = 6

// Addressing is how a frame was addressed: what its destination node address
// was, reported to a binding alongside the payload and the source
// (`LNK-DEL-011`).
//
// It describes the **address** and not the clause that admitted the frame, and
// the difference shows only on a promiscuous link. A protocol asking "was this
// a broadcast" and a protocol asking "did this get in because it was a
// broadcast" want different answers there, and it is the first question that is
// ever asked -- the second is about this layer's own reasoning, which no
// protocol has business acting on.
type Addressing uint8

const (
	// AddressedNone is a raw datagram: there is no link header, so there is
	// nothing it could have been addressed to (`LNK-DEL-003`). It is the zero
	// value because it is the true answer for a link that has no other, and
	// nothing else produces it.
	AddressedNone Addressing = iota

	// AddressedIndividual is the selected carrier's own node address.
	AddressedIndividual

	// AddressedBroadcast is the all-ones address.
	AddressedBroadcast

	// AddressedGroup is an address with the I/G bit set, whether or not any
	// binding on the link had subscribed to it.
	AddressedGroup

	// AddressedForeign is none of the three. Only a promiscuous link under
	// `LNK-LNK-017` ever sees one, because `LNK-DEL-002` admits no other frame
	// whose destination is outside that list.
	AddressedForeign
)

func (a Addressing) String() string {
	switch a {
	case AddressedNone:
		return "unaddressed"
	case AddressedIndividual:
		return "individual"
	case AddressedBroadcast:
		return "broadcast"
	case AddressedGroup:
		return "group"
	case AddressedForeign:
		return "foreign"
	default:
		return "unknown"
	}
}

// Addressee is implemented by a [Handler] that needs to know how the frame it
// is being handed was addressed. A handler that implements it is given
// DeliverTo and never Deliver.
//
// It is an optional interface rather than an argument on [Handler.Deliver] for
// the reason [GroupReceiver] is one on the resource side: a capability one
// party has is asked for by assertion, not legislated into the interface every
// party implements. What it costs is a handler carrying a dead Deliver, and
// that cost is visible in the type rather than hidden in a flag.
type Addressee interface {
	DeliverTo(to Addressing, src NodeAddr, payload []byte)
}

// delivery is what the acceptance model produces when it accepts: the handler
// to give a frame to, and everything section 6 requires to go with it.
type delivery struct {
	// conv is set instead of h where the frame is for a conversing presenter
	// (`LNK-CAR-035`): it is handed the unit, and what it answers with is
	// accepted one tier up in the same delivery.
	conv *Carrier

	h       Handler
	to      Addressing
	src     NodeAddr
	mark    Mark
	payload []byte
}

// deliver hands one accepted frame to its binding, by whichever of the two
// interfaces that handler implements. The engine lock is not held, because a
// handler may call back into the engine while it is being delivered to.
func (d delivery) deliver() {
	if d.conv != nil {
		d.conv.converse(d.src, d.payload)
		return
	}
	if r, ok := d.h.(Receiver); ok {
		r.Receive(Unit{To: d.to, From: d.src, Mark: d.mark, Payload: d.payload})
		return
	}
	if a, ok := d.h.(Addressee); ok {
		a.DeliverTo(d.to, d.src, d.payload)
		return
	}
	d.h.Deliver(d.src, d.payload)
}

// addressing classifies a destination node address against the carrier that was
// selected for it (`LNK-DEL-011`). The engine lock is held.
//
// Broadcast is asked first because the all-ones address has the I/G bit set and
// would otherwise answer as a group; every other order here is free.
func (c *Carrier) addressing(dst NodeAddr) Addressing {
	switch {
	case isBroadcast(dst):
		return AddressedBroadcast
	case isGroup(dst):
		return AddressedGroup
	}
	if node, ok := c.nodeAddress(); ok && node == dst {
		return AddressedIndividual
	}
	return AddressedForeign
}

// Counters reports why this engine dropped frames. At least one class is
// incremented for every frame that reaches this engine and is not delivered
// (`LNK-DEL-004`), because a drop with no record is indistinguishable from a
// frame that never arrived, and those are different faults to go looking for.
//
// It is a diagnosis and not a trace. Where more than one rejection condition
// would apply, this version does not promise which class wins, and the numbers
// MUST NOT be read as the order in which checks executed -- an implementation
// is free to reorder or short-circuit them whenever doing so cannot change
// which frames are delivered.
//
// Frames a backing resource suppressed below this boundary are not counted
// here. They did not reach this engine, and a receive filter that narrows what
// a driver presents is not an ingress drop (`LNK-DEL-001`).
type Counters struct {
	Malformed    uint64 // framing too short or too short for its own branch
	Tag          uint64 // a reserved VID, a third tag, a hidden tag, an unclaimed domain
	Undetermined uint64 // a length/type field in the undefined band
	NoLink       uint64 // the carrier bears no link of that encapsulation
	LinkDown     uint64 // the link is declared and not usable
	NoBinding    uint64 // no protocol is bound under that selector
	Destination  uint64 // the destination node address is not accepted
	Oversize     uint64 // the payload exceeds the effective ceiling
}

// Counters returns the drop counts as they stand.
func (e *Engine) Counters() Counters {
	e.mu.Lock()
	defer e.mu.Unlock()
	return Counters{
		Malformed:    e.counters[dropMalformed],
		Tag:          e.counters[dropTag],
		Undetermined: e.counters[dropUndetermined],
		NoLink:       e.counters[dropNoLink],
		LinkDown:     e.counters[dropLinkDown],
		NoBinding:    e.counters[dropNoBinding],
		Destination:  e.counters[dropDestination],
		Oversize:     e.counters[dropOversize],
	}
}

// Receive presents one frame that this carrier's backing resource read, and
// runs the logical acceptance model of `LNK-DEL-001` over it: select the
// carrier by its tags, the link by its encapsulation, the binding by its
// selector, then check the ceiling and the destination and deliver.
//
// frame is the caller's for the duration of the call and no longer, and the
// payload handed to a binding aliases it: neither side copies defensively
// (`LNK-DEL-008`). The engine retains nothing after this returns, so the buffer
// may be reused for the next frame immediately.
//
// A dropped frame is not an error. It is an ordinary outcome and it is counted
// (`LNK-DEL-004`). The error returned here is for the one thing that is not
// about a frame at all: only a root has a backing resource, so only a root can
// have been presented anything.
func (c *Carrier) Receive(frame []byte) error {
	return c.ReceiveMarked(frame, 0)
}

// ReceiveMarked is [Carrier.Receive] for a unit its resource presented under a
// mark, which a resource that carries marks does (`LNK-CAR-033`). The mark joins
// the declared ones under `LNK-CAR-031` and decides nothing on the way.
func (c *Carrier) ReceiveMarked(frame []byte, m Mark) error {
	if c.parent != nil || c.via != nil {
		return refuse("LNK-DEL-001",
			"carrier %s has no backing resource of its own; frames on it arrive at its root", c.resourceName())
	}
	e := c.engine

	// Holding the dispatch lock across the whole of this puts frame delivery
	// into the same order as the announcements around it, which is what
	// `LNK-LNK-014` asks for per link and this gives per engine. Draining
	// first is what makes an up notification precede the first frame after it:
	// the transition may have been queued by a goroutine whose own flush found
	// this drain already running and left the work here.
	e.dispatch.Lock()
	e.drain()

	e.mu.Lock()
	d, reason := c.accept(frame, m)
	if reason != dropNone {
		e.counters[reason]++
	}
	e.mu.Unlock()

	if d.h != nil || d.conv != nil {
		d.deliver()
	}
	e.dispatch.Unlock()

	// A handler may call back into the engine while it is being told something,
	// and what that queued is delivered after this frame rather than inside it.
	e.flush()
	return nil
}

// accept is the acceptance model itself. It answers with the handler to deliver
// to, or with the class the drop belongs to, and it decides nothing outside the
// engine lock, which is held.
//
// The numbered order of `LNK-DEL-001` defines dependencies and the observable
// result rather than an execution order, and this follows it literally because
// there is no reason yet not to: nothing here is hot enough to earn the right
// to be cleverer than the document.
func (c *Carrier) accept(frame []byte, presented Mark) (delivery, dropReason) {
	if c.nature == NatureRaw {
		return c.acceptDatagram(frame, presented)
	}

	// The two addresses are read before anything is decided, which is why the
	// source is available to `LNK-DEL-010` without being resolved: it is a
	// field this layer had already parsed on its way to the length/type field.
	if len(frame) < 2*nodeAddrLen {
		return delivery{}, dropMalformed
	}
	var dst, src NodeAddr
	copy(dst[:], frame[0:nodeAddrLen])
	copy(src[:], frame[nodeAddrLen:2*nodeAddrLen])

	// Step 1.
	sel, reason := c.selectCarrier(frame[2*nodeAddrLen:])
	if reason != dropNone {
		return delivery{}, reason
	}

	// How the frame was addressed, asked of the carrier that was selected for
	// it and answered before anything decides whether to accept it
	// (`LNK-DEL-011`). It is the same field step 5 is about, read once.
	to := sel.carrier.addressing(dst)

	// Step 2. The encapsulation needs no second record because it is the
	// selected link (`LNK-FRAME-002`).
	cl, reason := classify(sel.lenType, sel.data)
	if reason != dropNone {
		return delivery{}, reason
	}
	l := sel.carrier.etherLink(cl.encap)
	if l == nil {
		return delivery{}, dropNoLink
	}
	if !l.up() {
		return delivery{}, dropLinkDown
	}

	// Step 3.
	b := c.engine.bindingFor(l, cl.selector)
	if b == nil {
		return delivery{}, dropNoBinding
	}

	// Step 4.
	if len(cl.payload) > l.ceiling() {
		return delivery{}, dropOversize
	}

	// Step 5. The source takes no part in this: a frame whose source is this
	// carrier's own address is neither specially accepted nor specially
	// rejected, and this layer does not infer whether it is a reflection, a
	// loop or another station using the address (`LNK-DEL-002`).
	if !sel.carrier.acceptsDestination(l, dst, b) {
		return delivery{}, dropDestination
	}

	// Step 6, unless this binding backs a presented carrier -- in which case
	// the acceptance model runs again, one tier up, over the unit this frame
	// carried (`LNK-CAR-025`).
	if b.presents != nil && b.presents.conv != nil {
		return delivery{conv: b.presents, src: src, payload: cl.payload}, dropNone
	}
	if b.presents != nil {
		return b.presents.acceptUnit(to, dst, src, cl.payload)
	}
	// The mark is composed last and decides nothing: every step above ran
	// without it (`LNK-CAR-030`).
	return delivery{h: b.handler, to: to, src: src, payload: cl.payload,
		mark: markOf(l, sel.carrier, &src, presented)}, dropNone
}

// acceptDatagram is the raw path (`LNK-DEL-003`). There is no destination node
// address to accept and no group reception, and the selector was fixed by the
// carrier declaration rather than read from anything on the wire. The engine
// lock is held.
func (c *Carrier) acceptDatagram(d []byte, presented Mark) (delivery, dropReason) {
	l := c.rawLink()
	if l == nil {
		return delivery{}, dropNoLink
	}
	if !l.up() {
		return delivery{}, dropLinkDown
	}
	bound := c.engine.bindings[l]
	if len(bound) == 0 {
		return delivery{}, dropNoBinding
	}
	to := bound[0]
	if c.selector == SelectorIP {
		// The datagram says its own version, and the four bits that say it are
		// all that is read (`LNK-FRAME-005`). One that says neither, or says
		// nothing, is for no binding.
		want := Selector{Form: FormRaw}
		if len(d) > 0 {
			switch d[0] >> 4 {
			case 4:
				want.Raw = SelectorIPv4
			case 6:
				want.Raw = SelectorIPv6
			}
		}
		if to = c.engine.bindingFor(l, want); to == nil || want.Raw == 0 {
			return delivery{}, dropNoBinding
		}
	}
	if len(d) > l.ceiling() {
		return delivery{}, dropOversize
	}
	// The datagram is delivered whole: a raw link has no Ethernet
	// encapsulation to strip (`LNK-FRAME-005`), and it carries no source node
	// address because it has no link header to have come from -- which is also
	// why AddressedNone is what `LNK-DEL-011` reports here.
	if to.presents != nil {
		return to.presents.acceptUnit(AddressedNone, NodeAddr{}, NodeAddr{}, d)
	}
	// No station: the one peer is the carrier, and its mark is the carrier's
	// (`LNK-CAR-031`).
	return delivery{h: to.handler, payload: d, mark: markOf(l, c, nil, presented)}, dropNone
}

// etherLink returns the one link on this carrier bearing that encapsulation, or
// nil. A carrier bears at most one link per encapsulation (`LNK-LNK-006`), so
// there is nothing here to choose between. The engine lock is held.
func (c *Carrier) etherLink(e Encapsulation) *Link {
	for _, l := range c.links {
		if l.nature == NatureEther && l.encap == e {
			return l
		}
	}
	return nil
}

// rawLink returns the one link a carrier bearing raw may have. The engine lock
// is held.
func (c *Carrier) rawLink() *Link {
	for _, l := range c.links {
		if l.nature == NatureRaw {
			return l
		}
	}
	return nil
}

// bindingFor finds the binding a frame carrying this selector is for. Where the
// encapsulation has no selector the link bears exactly one binding and the
// question does not arise (`LNK-BIND-005`); otherwise the selector is rebuilt
// from each bound protocol and compared, because a binding stores none and
// `LNK-BIND-006` is what keeps it that way. The engine lock is held.
func (e *Engine) bindingFor(l *Link, want Selector) *binding {
	for _, b := range e.bindings[l] {
		// Over a presented carrier the selector is stored rather than rebuilt,
		// because there is no table to rebuild it from (`LNK-BIND-010`). It is
		// compared by value all the same, which is the equality
		// `LNK-FRAME-010` requires a presenter's selectors to have.
		if l.nature == NatureSDU {
			if b.sel == want {
				return b
			}
			continue
		}
		if want.Form == FormNone {
			return b
		}
		got, err := selectorFor(b.proto, l)
		if err == nil && got == want {
			return b
		}
	}
	return nil
}

// acceptsDestination is `LNK-DEL-002`. The three destinations it names are the
// whole of it for an ordinary link: a foreign unicast address and an
// unsubscribed group are dropped even where a driver was generous enough to
// present them.
//
// A promiscuous link is the one and only exception, and it is scoped to the
// link that declared it (`LNK-LNK-017`). There is nothing to reconcile with its
// neighbours because the frame reached exactly one link before this was asked:
// `LNK-LNK-006` gives a carrier at most one link per encapsulation, and step 2
// of `LNK-DEL-001` selected it three steps ago. The engine lock is held.
func (c *Carrier) acceptsDestination(l *Link, dst NodeAddr, b *binding) bool {
	if l.promisc {
		return true
	}
	if isBroadcast(dst) {
		return true
	}
	if node, ok := c.nodeAddress(); ok && node == dst {
		return true
	}
	return b.subscribed(dst)
}
