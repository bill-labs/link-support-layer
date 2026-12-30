// SPDX-License-Identifier: LGPL-3.0-or-later

package lsl

import "fmt"

// Framing is one encapsulation of an `sdu` link: a presenter's name for one
// shape of service data unit it carries (`LNK-FRAME-010`). It is the key a
// presented carrier's links are unique by, exactly as an [Encapsulation] is on
// a carrier bearing `ether` (`LNK-LNK-006`).
//
// The identity is the pointer and not the name. A presenter hands over the
// same values for the life of its carrier, and two presenters that happen to
// choose one word are two framings -- which is the same rule `LNK-CAR-009`
// states for a tagged child's key under two parents, and for the same reason:
// there is no global table of these anywhere.
type Framing struct {
	// Name is what a diagnostic prints. This layer never parses it.
	Name string

	// HeaderLen is what this encapsulation adds on egress, and it MUST NOT
	// depend on the payload above it -- otherwise the ceiling of
	// `LNK-FRAME-006` would be negotiated rather than derived.
	HeaderLen int
}

func (f *Framing) String() string {
	if f == nil {
		return "no framing"
	}
	return f.Name
}

// Framed is what a presenter's classifier determines about one service data
// unit: which of its encapsulations the unit is in, the selector to match a
// binding with, and the offset at which the protocol payload begins.
//
// It is deliberately the same three answers as the [classified] this layer
// works out for itself one tier down. What differs is who computed them, and
// that is the whole of the difference presentation makes.
type Framed struct {
	Framing  *Framing
	Selector Selector
	Offset   int

	// Peer is the selector the sender sent under, where the presenter's
	// framing carries one. It is the other half of who a unit came from at
	// this tier, and it is not the same field as Selector: a service access
	// point pair is two identities, and a station answering on one of them
	// needs the other. Presenters whose framing has no such field leave it
	// zero.
	Peer Selector
}

// SDUPeer is who a service data unit came from, at the tier of a presented
// carrier: the source node address `LNK-DEL-010` already gives an `ether`
// delivery, and the selector the sender used.
//
// A peer identity that is richer than a node address is a property of the
// nature and not a leak of the tree. An `ether` binding is given a destination
// on send and a source on delivery; a `raw` binding is given neither, because
// an unframed link has two endpoints and no addressing of its own; this is the
// third shape, and what it adds is the sender's own selector, which no `ether`
// frame carries and every service access point pair does.
type SDUPeer struct {
	Node     NodeAddr
	Selector Selector
}

// SDUHandler is what a protocol bound over a presented carrier implements. It
// differs from [Handler] in one argument and for one reason, which [SDUPeer]
// states.
type SDUHandler interface {
	// Deliver carries one service data unit and who it came from. The unit is
	// owned for the duration of the call and no longer (`LNK-DEL-008`).
	Deliver(from SDUPeer, sdu []byte)

	// LinkChanged carries every observation of the link this binding is on.
	LinkChanged(Event)
}

// SDUAddressee is the [Addressee] of a presented carrier: the same question,
// about the frame that bore the unit.
//
// The addressing is one tier further from the wire than the answer it reports,
// and that is the argument for reporting it here rather than stopping below. A
// service over a presented carrier can see even less of the frame than a
// protocol bound to one -- its unit begins after a header this layer wrote and
// a presenter's on top of that -- so if the fact is unrecoverable one tier up
// it is unrecoverable two.
type SDUAddressee interface {
	DeliverTo(to Addressing, from SDUPeer, sdu []byte)
}

// sduHandler adapts an [SDUHandler] to the [Handler] the engine queues
// notifications for. Delivery does not go through it: the acceptance model
// calls the SDUHandler directly, because the peer selector it carries is known
// only there.
type sduHandler struct {
	h    SDUHandler
	peer SDUPeer
}

func (a *sduHandler) Deliver(src NodeAddr, sdu []byte) {
	a.h.Deliver(SDUPeer{Node: src, Selector: a.peer.Selector}, sdu)
}

// DeliverTo carries the addressing on to a handler that asked for it, and drops
// it where none did. The adapter implements [Addressee] unconditionally because
// it cannot know what it wraps until it is asked, and what it wraps decides.
func (a *sduHandler) DeliverTo(to Addressing, src NodeAddr, sdu []byte) {
	if h, ok := a.h.(SDUAddressee); ok {
		h.DeliverTo(to, SDUPeer{Node: src, Selector: a.peer.Selector}, sdu)
		return
	}
	a.Deliver(src, sdu)
}

func (a *sduHandler) LinkChanged(ev Event) { a.h.LinkChanged(ev) }

// Presenter is the framing contract of `LNK-FRAME-010`: everything this layer
// needs in order to hold links and bindings over a service it does not
// understand, and nothing that would let it understand one.
//
// A presenter is a value, not a datapath. Units are classified by calling
// [Presenter.Classify] and headers are built by calling [Presenter.Header];
// between those two calls nothing of the presenting engine is on the path of a
// frame, which is why an LLC service can present a carrier through this layer
// while `LNK-NOT-003` goes on being true of it.
type Presenter interface {
	// HeaderLen is what this presenter's own header costs on every one of its
	// encapsulations. The presented carrier's mtu is the ceiling of the
	// binding below less this (`LNK-CAR-026`); what an individual
	// encapsulation adds beyond it is that framing's own HeaderLen, and it
	// comes off the link's ceiling instead (`LNK-FRAME-006`). Two subtractions
	// because they are two facts: one about the service and one about a shape
	// of unit within it.
	//
	// This layer performs both without knowing what any of the octets are for.
	HeaderLen() int

	// Framings is the set of encapsulations over the presented carrier, closed
	// once declared. This is called once, when the carrier is declared.
	Framings() []*Framing

	// Classify maps one received service data unit to one of those framings.
	// It MUST be deterministic and it MUST read only the unit it is given,
	// which is the whole of what its presenter owns. A unit it will not
	// classify is refused rather than guessed at, and is never retried under
	// another framing (`LNK-FRAME-008`).
	Classify(unit []byte) (Framed, bool)

	// Header returns the octets this framing writes ahead of a payload on
	// egress: the presenter's own header and this framing's together, carrying
	// the binding's own selector and the one it is addressing. The two are
	// equal on the ordinary send and differ where a caller addressed a peer
	// under another selector, which is why they are two arguments and not one.
	//
	// Its length MUST equal HeaderLen plus the framing's, and this layer checks
	// that rather than trusting it -- a header of another length is a ceiling
	// that was wrong, and a ceiling that is wrong is a frame somebody else's
	// wire drops.
	Header(f *Framing, local, peer Selector) []byte

	// Admit says whether this protocol may bind to that framing under that
	// selector. It is `LNK-BIND-010`: what is legal over a presented carrier
	// is the presenter's to state, and this layer enumerates none of it. A
	// presenter that reserves a selector for a framing of its own refuses it
	// here, which is how such a reservation becomes structural rather than
	// documentary.
	Admit(f *Framing, p Protocol, s Selector) error
}

// SDULink is a framed link over a presented carrier. Its encapsulation is a
// [Framing] rather than an [Encapsulation], and that is the only way it differs
// from [EtherLink]: it addresses peers with its carrier's node address, sits in
// a broadcast domain, bears bindings keyed by selector, and is bound to,
// snapshotted and announced by the same clauses.
type SDULink struct{ Link }

// Present declares a carrier backed by a binding on this link, and returns it
// (`LNK-CAR-025`). The binding is made here rather than passed in, and that is
// the enforcement of the clause's one prohibition: a presenter cannot present a
// carrier over a binding somebody else holds, because there is no way to name
// one.
//
// It takes no [Handler]. The presentation is what the binding delivers to, and
// a handler as well would be two consumers of one attachment.
func (l *EtherLink) Present(p Protocol, pr Presenter) (*Carrier, error) {
	return l.Link.present(p, pr)
}

// Present declares a carrier backed by a binding on this raw link.
func (l *RawLink) Present(p Protocol, pr Presenter) (*Carrier, error) {
	return l.Link.present(p, pr)
}

// Present is refused on a link of a presented carrier: the maximum presentation
// depth is one (`LNK-CAR-006`). It exists in order to be refused, because a
// bound that is enforced reads as a decision and a method that is simply absent
// reads as an oversight.
func (l *SDULink) Present(p Protocol, pr Presenter) (*Carrier, error) {
	return l.Link.present(p, pr)
}

func (l *Link) present(p Protocol, pr Presenter) (*Carrier, error) {
	if pr == nil {
		return nil, refuse("LNK-CAR-025", "a presented carrier needs a presenter; there is nothing to classify with")
	}
	// `LNK-CAR-006` bounds presentation depth at one. A presenter over a
	// presenter would derive its ceiling and its node address from something
	// already derived, and nothing in this version says what becomes of the
	// second when the first is withdrawn mid-delivery.
	if l.nature == NatureSDU {
		return nil, refuse("LNK-CAR-006",
			"the maximum presentation depth is one and %s is already a presented carrier's link", l.framing)
	}
	if n := pr.HeaderLen(); n < 0 {
		return nil, refuse("LNK-FRAME-010", "a presenter's header cannot be %d octets", n)
	}
	framings := pr.Framings()
	if len(framings) == 0 {
		return nil, refuse("LNK-FRAME-010", "a presenter declares at least one encapsulation")
	}
	seen := make(map[string]bool, len(framings))
	for _, f := range framings {
		if f == nil {
			return nil, refuse("LNK-FRAME-010", "a presenter declared a nil encapsulation")
		}
		if f.HeaderLen < 0 {
			return nil, refuse("LNK-FRAME-010", "encapsulation %s cannot have a header of %d octets", f, f.HeaderLen)
		}
		if seen[f.Name] {
			return nil, refuse("LNK-LNK-006", "a presenter declared two encapsulations named %s", f.Name)
		}
		seen[f.Name] = true
	}

	b, err := l.bindPresenting(p)
	if err != nil {
		return nil, err
	}
	e := l.carrier.engine
	e.mu.Lock()
	defer e.mu.Unlock()
	c := &Carrier{
		engine:   e,
		nature:   NatureSDU,
		prov:     ProvenancePresented,
		via:      b,
		pres:     pr,
		framings: framings,
	}
	b.presents = c
	return c, nil
}

// Framings returns the encapsulations this presented carrier bears, in the
// order its presenter named them. It is the `sdu` answer to [Encapsulations],
// and it is a method rather than a package function because the set belongs to
// one presenter and not to this layer.
func (c *Carrier) Framings() []*Framing {
	c.engine.mu.Lock()
	defer c.engine.mu.Unlock()
	out := make([]*Framing, len(c.framings))
	copy(out, c.framings)
	return out
}

// DeclareSDULink declares a link carrying one of the presenter's encapsulations
// over this presented carrier. A carrier bears at most one link per
// encapsulation of its nature (`LNK-LNK-006`).
func (c *Carrier) DeclareSDULink(f *Framing) (*SDULink, error) {
	if c.nature != NatureSDU {
		return nil, refuse("LNK-CAR-010", "carrier %s bears %s and cannot bear an sdu link", c.resourceName(), c.nature)
	}
	if f == nil {
		return nil, refuse("LNK-FRAME-010", "there is no such encapsulation on this carrier")
	}
	known := false
	for _, have := range c.framings {
		if have == f {
			known = true
			break
		}
	}
	if !known {
		return nil, refuse("LNK-FRAME-010",
			"%s is not one of the encapsulations this carrier's presenter declared", f)
	}
	l := &SDULink{Link{carrier: c, nature: NatureSDU, framing: f, enabled: true}}
	if err := c.addLink(&l.Link); err != nil {
		return nil, err
	}
	return l, nil
}

// Framing returns the link's encapsulation. It is on [SDULink] alone, as
// [EtherLink.Encapsulation] is on that one alone, because the two natures name
// their framing with different objects and only one of them is this layer's.
func (l *SDULink) Framing() *Framing { return l.framing }

// SDUBinding attaches a protocol to a link of a presented carrier.
type SDUBinding struct{ b *binding }

// Bind attaches a protocol to this link under a selector. The selector is an
// argument here and nowhere else in this layer, and that is `LNK-BIND-010`: on
// an `ether` or `raw` link the selector is derived from the table of
// `LNK-BIND-004`, and over a presented carrier there is no such table, because
// enumerating what may run over somebody else's service is the thing this layer
// stopped doing.
//
// Legality is the presenter's answer ([Presenter.Admit]). Uniqueness within the
// link is this layer's, and it is uniqueness of the selector rather than of the
// protocol: one protocol may hold two selectors on one link, which is what
// having a table of selectors instead of a table of protocols means.
func (l *SDULink) Bind(p Protocol, sel Selector, h SDUHandler) (*SDUBinding, error) {
	if h == nil {
		return nil, refuse("LNK-BIND-002", "a binding needs a handler; there is nothing to deliver to")
	}
	c := l.carrier
	if err := c.pres.Admit(l.framing, p, sel); err != nil {
		return nil, err
	}
	e := c.engine
	e.mu.Lock()
	defer e.mu.Unlock()
	if !l.declared() {
		return nil, refuse("LNK-LNK-013", "this link declaration has been removed")
	}
	for _, existing := range e.bindings[&l.Link] {
		if existing.sel == sel {
			return nil, refuse("LNK-BIND-001",
				"a binding on this link already carries the selector %s", sel)
		}
	}
	b := &binding{proto: p, link: &l.Link, handler: &sduHandler{h: h}, sdu: h, sel: sel}
	if e.bindings == nil {
		e.bindings = make(map[*Link][]*binding)
	}
	e.bindings[&l.Link] = append(e.bindings[&l.Link], b)
	return b.asSDU(), nil
}

func (b *binding) asSDU() *SDUBinding { return &SDUBinding{b: b} }

// Protocol returns what this binding attaches.
func (b *SDUBinding) Protocol() Protocol { return b.b.proto }

// Selector returns the selector this binding was declared with. It is stored,
// where an ether binding's is derived, because there is nothing here to derive
// it from: `LNK-BIND-004`'s table stops at the natures this document frames.
// It is still not configuration under `LNK-BIND-007` -- it is the key of
// `LNK-BIND-001`, and a key has to be somewhere.
func (b *SDUBinding) Selector() Selector { return b.b.sel }

// Snapshot returns the current view of this binding's link (`LNK-LNK-010`).
func (b *SDUBinding) Snapshot() Snapshot { return b.b.snapshot() }

// Remove withdraws the binding.
func (b *SDUBinding) Remove() { b.b.remove() }

// Subscribe adds a group node address to what this binding accepts. It reaches
// the resource at the bottom of the presentation, because that is the only
// thing with a receive set: a presenter holds the subscription for as long as
// any binding over it asks, and never filters by it (`LNK-BIND-008`).
func (b *SDUBinding) Subscribe(group NodeAddr) error {
	return (&EtherBinding{b: b.b}).Subscribe(group)
}

// Unsubscribe removes a group node address.
func (b *SDUBinding) Unsubscribe(group NodeAddr) error {
	return (&EtherBinding{b: b.b}).Unsubscribe(group)
}

// Groups returns the group addresses this binding is currently subscribed to.
func (b *SDUBinding) Groups() []NodeAddr { return (&EtherBinding{b: b.b}).Groups() }

// Send emits one protocol payload through this binding to one destination. The
// header is the presenter's and this layer copies it in front of the payload
// without reading it; what happens under that is the binding below's business,
// recursively, until something reaches a wire.
func (b *SDUBinding) Send(dst NodeAddr, payload []byte) error {
	return b.b.emitTo(&dst, b.b.sel, payload, 0)
}

// SendTo emits to a peer under a selector other than this binding's own. The
// selector this binding was declared with is still what is written as the
// sender's, so nothing here lets a protocol emit as another one -- what varies
// is who is being addressed, which on an `ether` link is the node address and
// nothing else, and at this tier is a node address and a selector.
func (b *SDUBinding) SendTo(dst NodeAddr, peer Selector, payload []byte) error {
	return b.b.emitTo(&dst, peer, payload, 0)
}

// sduLink returns the one link on this carrier bearing that framing, or nil.
// The engine lock is held.
func (c *Carrier) sduLink(f *Framing) *Link {
	for _, l := range c.links {
		if l.nature == NatureSDU && l.framing == f {
			return l
		}
	}
	return nil
}

// acceptUnit is steps 2 through 6 of `LNK-DEL-001` run one tier up, over a
// service data unit that the binding below has already accepted. Step 1 is not
// repeated: a presented carrier has no tags and no children, and the carrier
// was selected by the binding the unit arrived on.
//
// The engine lock is held, and it is the same acquisition the tier below made:
// this runs inside that [Carrier.accept] rather than after it, so a unit is
// classified, matched and bounded without the tree changing underneath it.
func (c *Carrier) acceptUnit(to Addressing, dst, src NodeAddr, unit []byte) (delivery, dropReason) {
	f, ok := c.pres.Classify(unit)
	if !ok {
		return delivery{}, dropUndetermined
	}
	if f.Framing == nil || f.Offset < 0 || f.Offset > len(unit) {
		return delivery{}, dropMalformed
	}
	l := c.sduLink(f.Framing)
	if l == nil {
		return delivery{}, dropNoLink
	}
	if !l.up() {
		return delivery{}, dropLinkDown
	}
	b := c.engine.bindingFor(l, f.Selector)
	if b == nil {
		return delivery{}, dropNoBinding
	}
	payload := unit[f.Offset:]
	if len(payload) > l.ceiling() {
		return delivery{}, dropOversize
	}
	// Destination acceptance is asked again and asked of this binding, because
	// a group one binding subscribed to is not a group its neighbour did. The
	// tier below accepted the frame for the union of everything above it
	// (`LNK-BIND-008`); this is where the union is taken apart again.
	if !c.acceptsDestination(l, dst, b) {
		return delivery{}, dropDestination
	}
	if b.presents != nil {
		// Unreachable while `LNK-CAR-006` bounds presentation depth at one,
		// and written anyway: the recursion is what the clause bounds, and a
		// bound that is enforced in one place reads as a bound rather than as
		// an accident of what nobody implemented.
		return b.presents.acceptUnit(to, dst, src, payload)
	}
	// The peer selector is known here and nowhere else, so the handler the
	// acceptance model returns carries it. The addressing is not recomputed:
	// `LNK-DEL-011` gives this tier the answer about the frame that bore the
	// unit, and a second classification of the same address is a second place
	// for the two to disagree.
	return delivery{
		h:       &sduHandler{h: b.sdu, peer: SDUPeer{Selector: f.Peer}},
		to:      to,
		src:     src,
		payload: payload,
	}, dropNone
}

// buildUnit is the egress half: the presenter's header, then the payload. The
// engine lock is held.
func (c *Carrier) buildUnit(l *Link, local, peer Selector, payload []byte) ([]byte, error) {
	h := c.pres.Header(l.framing, local, peer)
	if want := c.pres.HeaderLen() + l.framing.HeaderLen; len(h) != want {
		return nil, fmt.Errorf("%w: the presenter's %s header is %d octets and it declared %d",
			ErrFraming, l.framing, len(h), want)
	}
	unit := make([]byte, 0, len(h)+len(payload))
	unit = append(unit, h...)
	unit = append(unit, payload...)
	return unit, nil
}

// queueGone announces the disappearance of every link over this presented
// carrier and forgets their bindings. It is called when the binding underneath
// goes, which is the one event that ends a presentation irreversibly: a down
// link comes back and a withdrawn one does not (`LNK-LNK-013`). The engine lock
// is held.
func (c *Carrier) queueGone() {
	for _, l := range c.links {
		for _, b := range c.engine.bindings[l] {
			if b.presents != nil {
				b.presents.queueGone()
			}
		}
		c.engine.queue(l, Event{Kind: EventGone, Snapshot: Snapshot{Link: l.Identity(), Nature: l.nature}})
		delete(c.engine.bindings, l)
	}
	c.links = nil
}

// Bound reports whether anything is bound to this framing under that selector.
// It is a presenter's question and it is on a presented carrier alone: clause
// `LNK-BIND-010` makes a presenter answerable for what may bind over it, and a
// presenter that must answer for a set it cannot see is being asked to guess.
//
// It is deliberately narrower than a listing. A service that must know whether
// a selector is claimed -- in order to answer a test command addressed to one,
// say -- asks about the selector it has in front of it, and gets no way to
// enumerate its tenants. The carrier handle is the whole of the access control:
// a protocol bound over the carrier holds a binding and never the carrier.
func (c *Carrier) Bound(f *Framing, sel Selector) bool {
	c.engine.mu.Lock()
	defer c.engine.mu.Unlock()
	l := c.sduLink(f)
	if l == nil {
		return false
	}
	return c.engine.bindingFor(l, sel) != nil
}

// Occupied reports whether anything at all is bound to this framing. It is
// [Carrier.Bound] for a presenter that has to answer for an encapsulation
// rather than for a selector, and it is on a presented carrier for the same
// reason and with the same access control.
//
// An LLC service is why it exists. A station carrying SNAP serves service
// access point 0xAA and answers a test command addressed to it, although no
// user claims that identity and none may; what serves it is the encapsulation,
// so the question that has to be answerable is about the link and not about a
// key on it.
func (c *Carrier) Occupied(f *Framing) bool {
	c.engine.mu.Lock()
	defer c.engine.mu.Unlock()
	l := c.sduLink(f)
	if l == nil {
		return false
	}
	return len(c.engine.bindings[l]) > 0
}
