// SPDX-License-Identifier: LGPL-3.0-or-later

package lsl

import "fmt"

// Nature is a link's framing character. The legal natures are these and no
// others (`LNK-LNK-004`), and the difference between them is structural rather
// than a matter of degree (`LNK-LNK-005`): a framed link carries an
// encapsulation, addresses peers with its carrier's node address and sits in a
// broadcast domain, while an unframed one has two endpoints, no group
// addressing and no address of its own at this layer. That is why [EtherLink]
// and [RawLink] are two types rather than one with a nature field.
type Nature uint8

const (
	NatureEther Nature = iota + 1
	NatureRaw
	// NatureSDU is a link over a carrier some protocol presents: service data
	// units with no framing of this layer's own. It is framed like `ether`
	// and differs in who names the framing, which is `LNK-FRAME-010`'s
	// subject and not this type's.
	NatureSDU
)

func (n Nature) String() string {
	switch n {
	case NatureEther:
		return "ether"
	case NatureRaw:
		return "raw"
	case NatureSDU:
		return "sdu"
	default:
		return fmt.Sprintf("Nature(%d)", uint8(n))
	}
}

// Encapsulation is one of the three frame formats an `ether` link carries. The
// names are the literal FRAME= names of NetWare-style configuration and
// `LNK-FRAME-001` fixes them exactly, so [Encapsulation.String] is part of the
// contract rather than a debugging convenience.
//
// There were four until version 0.13 and the fourth was `Ethernet_SNAP`. It is
// not withdrawn: on the wire it is an LLC unnumbered-information protocol data
// unit on service access point 0xAA, so it arrives on an Ethernet8022 link and
// is demultiplexed by the SNAP sublayer of llc-layer. Nothing here knows that,
// which is the point of the move.
type Encapsulation uint8

const (
	EthernetII   Encapsulation = iota + 1 // 16-bit EtherType
	Ethernet8023                          // Novell raw IPX, discriminated by FF FF
	Ethernet8022                          // a complete LLC protocol data unit
)

// Encapsulations returns the three, in the order `LNK-FRAME-001` names them.
func Encapsulations() []Encapsulation {
	return []Encapsulation{EthernetII, Ethernet8023, Ethernet8022}
}

func (e Encapsulation) String() string {
	switch e {
	case EthernetII:
		return "Ethernet_II"
	case Ethernet8023:
		return "Ethernet_802.3"
	case Ethernet8022:
		return "Ethernet_802.2"
	default:
		return fmt.Sprintf("Encapsulation(%d)", uint8(e))
	}
}

// Link is what a protocol binds to (`LNK-LNK-001`). It runs over exactly one
// carrier, it has a nature, and it is where protocol-visible identity lives at
// this layer.
//
// A link is declared and this engine owns it (`LNK-LNK-002`). It does not cease
// to exist because its carrier's backing resource went absent or was replaced,
// and its identity is stable for as long as any protocol may hold state keyed
// by it (`LNK-LNK-009`) -- which is why nothing here removes a link when a
// descriptor closes.
type Link struct {
	carrier *Carrier
	nature  Nature
	encap   Encapsulation
	// framing is the `sdu` counterpart of encap, and it is a pointer supplied
	// by a presenter rather than a value this layer names (`LNK-FRAME-010`).
	framing *Framing
	enabled bool

	// promisc is the declaration of `LNK-LNK-017`, and it is a link's rather
	// than a carrier's. It widens what this one link accepts and nothing else:
	// its neighbours over the same carrier and the same resource are
	// unaffected, because a frame reaches exactly one link before acceptance is
	// asked at all.
	promisc bool
}

// EtherLink is a framed link: one of the four encapsulations, over a carrier
// that bears `ether`.
type EtherLink struct{ Link }

// RawLink is an unframed link: bare network-layer datagrams, two endpoints, no
// Ethernet encapsulation and no address of its own at this layer.
type RawLink struct{ Link }

// DeclareEtherLink declares a link carrying one encapsulation over this
// carrier. A carrier bears at most one link per encapsulation (`LNK-LNK-006`).
func (c *Carrier) DeclareEtherLink(e Encapsulation) (*EtherLink, error) {
	if c.nature != NatureEther {
		return nil, refuse("LNK-CAR-010", "carrier %s bears %s and cannot bear an ether link", c.resourceName(), c.nature)
	}
	switch e {
	case EthernetII, Ethernet8023, Ethernet8022:
	default:
		return nil, refuse("LNK-FRAME-001", "there are three encapsulations and %s is not one of them", e)
	}
	l := &EtherLink{Link{carrier: c, nature: NatureEther, encap: e, enabled: true}}
	if err := c.addLink(&l.Link); err != nil {
		return nil, err
	}
	return l, nil
}

// DeclareRawLink declares the one link a carrier bearing `raw` may have
// (`LNK-LNK-006`).
func (c *Carrier) DeclareRawLink() (*RawLink, error) {
	if c.nature != NatureRaw {
		return nil, refuse("LNK-CAR-010", "carrier %s bears %s and cannot bear a raw link", c.resourceName(), c.nature)
	}
	l := &RawLink{Link{carrier: c, nature: NatureRaw, enabled: true}}
	if err := c.addLink(&l.Link); err != nil {
		return nil, err
	}
	return l, nil
}

// addLink enforces the key `LNK-LNK-006` names: unique within the carrier, and
// named by the link's nature.
func (c *Carrier) addLink(l *Link) error {
	c.engine.mu.Lock()
	defer c.engine.mu.Unlock()
	if !c.declared() {
		return c.withdrawn()
	}
	for _, existing := range c.links {
		if existing.nature != l.nature {
			continue
		}
		if l.nature == NatureRaw {
			return refuse("LNK-LNK-006", "%s bears raw and already has its one link", c.resourceName())
		}
		// The key within the carrier is named by the nature: an encapsulation
		// this document names, or a framing its presenter did.
		if l.nature == NatureSDU {
			if existing.framing == l.framing {
				return refuse("LNK-LNK-006", "%s already bears a %s link", c.resourceName(), l.framing)
			}
			continue
		}
		if existing.encap == l.encap {
			return refuse("LNK-LNK-006", "%s already bears a %s link", c.resourceName(), l.encap)
		}
	}
	if err := c.capabilityRefusal(); err != nil {
		return err
	}
	c.links = append(c.links, l)
	return nil
}

// SetPromiscuous declares whether this link accepts frames addressed to nobody
// here (`LNK-LNK-017`). It is on [EtherLink] alone: a `raw` link has no
// destination node address for the question to be about.
//
// The error is the backing resource's refusal to widen its receive set, and it
// is returned here so that a caller learns at once rather than discovering a
// link that will not come up. A refusal leaves this link down and every other
// link over the resource exactly as it was.
//
// Turning it off cannot fail. If the resource then declines to narrow, it stays
// wider than it needs to be, which changes nothing this engine accepts.
func (l *EtherLink) SetPromiscuous(want bool) error {
	e := l.carrier.engine
	e.mu.Lock()
	if !l.declared() {
		e.mu.Unlock()
		return refuse("LNK-LNK-002", "this link declaration has been removed")
	}
	was := l.Link.affected()
	l.promisc = want
	l.carrier.syncPromiscuous()
	err := l.carrier.root().promiscErr
	e.queueChanges(was)
	e.mu.Unlock()
	e.flush()
	if want {
		return err
	}
	return nil
}

// Promiscuous reports the declaration. Whether the resource honoured it is
// visible as the link being up, and why not as
// [Carrier.PromiscuousRefusal].
func (l *EtherLink) Promiscuous() bool {
	l.carrier.engine.mu.Lock()
	defer l.carrier.engine.mu.Unlock()
	return l.promisc
}

// Carrier returns the carrier this link runs over. A link always runs over one,
// including where exactly one link is possible: the second object is what
// survives the descriptor closing (`LNK-LNK-006`).
func (l *Link) Carrier() *Carrier { return l.carrier }

// Nature returns the link's nature.
func (l *Link) Nature() Nature { return l.nature }

// Encapsulation returns the link's frame format. It is on [EtherLink] alone
// because an unframed link has none.
func (l *EtherLink) Encapsulation() Encapsulation { return l.encap }

// Selector returns the one raw selector the carrier declaration named, which is
// where a `raw` link's selector comes from rather than from any field on the
// wire (`LNK-FRAME-005`).
func (l *RawLink) Selector() RawSelector { return l.carrier.selector }

// Enable and Disable set the declared half of up-ness. Whether the link is
// actually up is derived and never stored (`LNK-LNK-003`).
func (l *Link) Enable()  { l.setEnabled(true) }
func (l *Link) Disable() { l.setEnabled(false) }

func (l *Link) setEnabled(v bool) {
	e := l.carrier.engine
	e.mu.Lock()
	was := l.affected()
	l.enabled = v
	// A disabled link delivers nothing, so it stops asking the resource for
	// frames it would only drop; enabling it asks again (`LNK-CAR-024`).
	l.carrier.syncPromiscuous()
	e.queueChanges(was)
	e.mu.Unlock()
	e.flush()
}

// declared reports whether the link declaration still stands. Removal is the
// only thing that ends it, and it is not the same event as the resource under
// it going away (`LNK-LNK-002`). The engine lock is held.
func (l *Link) declared() bool {
	for _, existing := range l.carrier.links {
		if existing == l {
			return true
		}
	}
	return false
}

// Remove withdraws the link declaration. Every protocol bound to it is told,
// with EventGone rather than EventDown, because disappearance terminates the
// identity and an ordinary down transition does not (`LNK-LNK-013`).
//
// The identity is spent afterwards. A link of the same encapsulation declared
// on the same carrier later is a different link with a different handle, so no
// protocol still holding the old one can be given state belonging to the new
// (`LNK-LNK-009`).
//
// It returns only once that announcement has returned for every protocol bound
// to the link, which is `LNK-LNK-015`: the announcement is the release, and a
// removal that returned before it delivered would hand its caller a release
// that has not happened. That is why this uses [Engine.deliver] and not
// [Engine.flush] -- the ordinary path may leave its events to a drain already
// running, and this one may not.
//
// It follows that a protocol MUST NOT call this from inside a notification. It
// would be waiting for the drain it is being called from, and removing a
// declaration is in any case the act of whatever holds every part of the engine
// at once rather than a bound protocol's.
func (l *Link) Remove() {
	e := l.carrier.engine
	e.mu.Lock()
	if !l.declared() {
		e.mu.Unlock()
		return
	}
	kept := l.carrier.links[:0]
	for _, existing := range l.carrier.links {
		if existing != l {
			kept = append(kept, existing)
		}
	}
	l.carrier.links = kept
	// It was the last thing wanting a wider receive set, or it was not.
	l.carrier.syncPromiscuous()
	e.queue(l, Event{Kind: EventGone, Snapshot: Snapshot{Link: l.Identity(), Nature: l.nature}})
	// Anything presented from a binding on this link goes with it, and goes in
	// the same announcement pass: a protocol left holding a link over a carrier
	// whose foundation has been withdrawn would be answering for a service that
	// reaches nothing (`LNK-CAR-025`).
	for _, b := range e.bindings[l] {
		if b.presents != nil {
			b.presents.queueGone()
		}
	}
	delete(e.bindings, l)
	delete(e.marks, l)
	root := l.carrier.root()
	e.mu.Unlock()
	e.deliver()
	// The subscriptions those bindings held went with them.
	_ = e.refreshGroups(root)
}

// Enabled reports the declaration, not the derived state.
func (l *Link) Enabled() bool {
	l.carrier.engine.mu.Lock()
	defer l.carrier.engine.mu.Unlock()
	return l.enabled
}

// Up derives whether the link is usable. It is never a stored field
// (`LNK-LNK-003`): a link is up exactly when it is enabled, its carrier is
// present, the properties its nature requires are valid, and the backing
// resource is known to support the wire size its maximum legal payload needs.
//
// An ether link therefore cannot be up without a valid node address, and a
// tagged link cannot be up while the resource is incapable of carrying its
// declared MTU at that wire tag depth -- nor while that capability is merely
// unknown, which `LNK-CAR-017` treats as not yet supported rather than as
// probably fine.
func (l *Link) Up() bool {
	l.carrier.engine.mu.Lock()
	defer l.carrier.engine.mu.Unlock()
	return l.up()
}

func (l *Link) up() bool {
	c := l.carrier
	if !l.declared() || !l.enabled || !c.present() {
		return false
	}
	if c.mtu_() <= 0 {
		return false
	}
	if l.nature == NatureRaw {
		return true
	}
	// A presented carrier's link is up when the binding under it can carry a
	// unit. Everything a wire would be asked -- promiscuity, capability, the
	// tag path -- was asked at the bottom of the presentation and is already
	// answered in that binding's own up-ness (`LNK-CAR-026`).
	if l.nature == NatureSDU {
		_, ok := c.nodeAddress()
		return ok
	}
	// A link that asked for promiscuity and did not get it stays down, which is
	// `LNK-CAR-017`'s rule about capability applied to `LNK-CAR-024`'s answer:
	// what is not known to be supported is not assumed. Its neighbours are not
	// consulted and are not affected.
	if l.promisc && !c.root().promiscOn {
		return false
	}
	if _, ok := c.nodeAddress(); !ok {
		return false
	}
	max, known := c.wireCapability()
	return known && max >= c.requiredWireFrame()
}

// Ceiling is the effective protocol payload ceiling, derived and never
// configured as a second value (`LNK-FRAME-006`). It is the carrier's MTU on
// every binding form there is, which is a table of one row since version 0.13
// and is left as a function anyway: a ceiling that is the MTU today is not the
// same statement as a ceiling that is defined to be the MTU.
//
// On an `Ethernet_802.2` link the ceiling bounds the whole protocol data unit,
// header included, because that is what the binding hands over. What remains
// for a user of the LLC service is smaller by that service's own header, whose
// length this layer does not know. Since version 0.14 the subtraction is made
// here after all, and still without knowing: a presenter states its header and
// each of its encapsulations states its own, and the two come off the carrier's
// mtu and this ceiling respectively. Two numbers this layer was told and no
// number it worked out.
func (l *Link) Ceiling() int {
	l.carrier.engine.mu.Lock()
	defer l.carrier.engine.mu.Unlock()
	return l.ceiling()
}

func (l *Link) ceiling() int {
	if l.nature == NatureSDU {
		// The carrier's budget less what this encapsulation adds beyond the
		// presenter's common header (`LNK-FRAME-006`, `LNK-CAR-026`). Two
		// links over one presented carrier therefore have two ceilings, which
		// is the same statement the table above makes about a wire and is why
		// there is a table at all.
		n := l.carrier.mtu_() - l.framing.HeaderLen
		if n < 0 {
			return 0
		}
		return n
	}
	return l.carrier.mtu_()
}
