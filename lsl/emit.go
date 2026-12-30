// SPDX-License-Identifier: LGPL-3.0-or-later

package lsl

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// The three emission failures of `LNK-DEL-006`, plus the one this layer had to
// answer for itself. They are values rather than a single error because the
// clause names three different preconditions and a caller has three different
// things to do about them: wait for the link, send less, or fix what it built.
var (
	// ErrLinkDown is precondition 1. The frame is not queued for a later up
	// transition and this layer never acquires the buffer it would need to.
	ErrLinkDown = errors.New("the binding's link is down")

	// ErrOversize is precondition 2, measured against the binding's current
	// effective ceiling (`LNK-FRAME-006`) and not against the wire.
	ErrOversize = errors.New("the payload exceeds the binding's effective ceiling")

	// ErrFraming is preconditions 3 and 4 together: a payload that does not
	// meet the encapsulation contract of the link it was handed to. One value
	// covers both because a caller's answer to either is the same -- it built
	// the wrong thing for the link it holds -- and because the two are the
	// same fault seen on two encapsulations: a frame that would not classify
	// on arrival as the frame it was sent as.
	ErrFraming = errors.New("the payload violates the encapsulation's framing precondition")

	// ErrNotBound is not in the specification, which does not ask what a
	// removed binding emits. The alternative to answering was emitting, and a
	// binding that is gone attaches nothing to anything (`LNK-BIND-001`).
	ErrNotBound = errors.New("the binding has been removed")
)

// minClientData is the MAC-client-data length egress pads to (`LNK-FRAME-009`).
// It is the figure that makes an untagged frame reach the 64-octet Ethernet
// minimum once header and frame check sequence are counted, and it needs no
// adjustment for a tagged frame, whose tags lengthen the header rather than the
// client data.
const minClientData = 46

// priorityTagTPID is the tag protocol identifier of the VID-0 tag that
// `LNK-TAG-008` requires from a non-`vlan` carrier with an `egress_priority`.
// A non-`vlan` carrier declares no TPID -- the field is per-level and belongs
// to a tagged child (`LNK-TAG-003`) -- so the one case with nothing to derive
// from takes the C-VLAN value, which is what a priority tag carries in
// practice. The other three admitted values are service-tag identifiers and
// none of them is a better guess.
const priorityTagTPID = 0x8100

// egressTag is one tag header this layer inserts: the protocol identifier, and
// the tag control information that follows it.
type egressTag struct {
	tpid uint16
	tci  uint16
}

// Send emits one protocol payload through this binding to one destination.
//
// The binding chooses the protocol selector, the link chooses the
// encapsulation, and the carrier path chooses the tags (`LNK-DEL-005`): none of
// the three is an argument, and the destination is the only thing this layer
// takes from the caller and the only thing it must not invent. It is written on
// the wire exactly as given and nothing resolves it (`LNK-DEL-007`).
//
// payload is the caller's for the duration of the call and no longer
// (`LNK-DEL-008`). This layer does not retain it, does not mutate it, and does
// not queue it: an emission that fails a precondition fails here, synchronously,
// having transmitted nothing.
func (b *EtherBinding) Send(dst NodeAddr, payload []byte) error {
	return b.b.emit(&dst, payload, 0)
}

// SendMarked is [EtherBinding.Send] with a mark (`LNK-DEL-013`). The mark chooses
// nothing and enters no frame; it reaches the backing resource where the
// resource carries marks, and goes nowhere otherwise.
func (b *EtherBinding) SendMarked(dst NodeAddr, payload []byte, m Mark) error {
	return b.b.emit(&dst, payload, m)
}

// Send emits one datagram through this binding. There is no destination node
// address to supply: an unframed link has two endpoints and no addressing of
// its own at this layer (`LNK-LNK-005`), which is why this is a second method
// rather than the same one with an address that would mean nothing.
func (b *RawBinding) Send(payload []byte) error {
	return b.b.emit(nil, payload, 0)
}

// SendMarked is [RawBinding.Send] with a mark (`LNK-DEL-013`). A protocol that
// forwards a datagram it was delivered hands the delivery's mark on here, which
// is how the fact a mark carries survives a hop.
func (b *RawBinding) SendMarked(payload []byte, m Mark) error {
	return b.b.emit(nil, payload, m)
}

// emit is the emission path of section 6. It builds under the engine lock and
// transmits without it: a driver's send may block for as long as its device
// wants to, and holding the engine lock across it would stop ingress,
// announcements and every other carrier this engine has.
func (b *binding) emit(dst *NodeAddr, payload []byte, m Mark) error {
	return b.emitTo(dst, b.sel, payload, m)
}

func (b *binding) emitTo(dst *NodeAddr, peer Selector, payload []byte, m Mark) error {
	l := b.link
	e := l.carrier.engine

	e.mu.Lock()
	if !e.bound(b) {
		e.mu.Unlock()
		return fmt.Errorf("%w; a removed binding emits nothing", ErrNotBound)
	}

	// Precondition 1. Checked first because a link that is not up has no
	// ceiling worth measuring against and no resource under it to transmit on.
	if !l.up() {
		e.mu.Unlock()
		return fmt.Errorf("%w; it is not queued for a later up transition", ErrLinkDown)
	}

	// Precondition 2, against the derived ceiling and never against the wire:
	// what a protocol may hand over is bounded by `LNK-FRAME-006`, and what
	// reaches the wire is longer by this layer's framing and shorter by
	// nothing.
	if ceiling := l.ceiling(); len(payload) > ceiling {
		e.mu.Unlock()
		return fmt.Errorf("%w: %d octets against a ceiling of %d", ErrOversize, len(payload), ceiling)
	}

	// A link over a presented carrier emits through the binding underneath it
	// and never through a resource: the unit is built here, the engine lock is
	// released, and the tier below runs its own preconditions on what it is
	// handed (`LNK-CAR-025`). That recursion is why this returns early rather
	// than joining the path below, which locks a root's sender.
	if l.nature == NatureSDU {
		unit, err := l.carrier.buildUnit(l, b.sel, peer, payload)
		via := l.carrier.via
		e.mu.Unlock()
		if err != nil {
			return err
		}
		return via.emit(dst, unit, m)
	}

	// A raw link over a conversing presenter emits through the presenter,
	// which makes of the datagram what its session makes of one and emits that
	// on its own binding (`LNK-CAR-035`). The datagram is handed over, as it
	// would be to a resource.
	if conv := l.carrier.conv; conv != nil {
		e.mu.Unlock()
		return conv.Emit(payload)
	}

	root := l.carrier.root()
	res := root.res

	var wire []byte
	if l.nature == NatureRaw {
		// A raw link has no Ethernet frame, no minimum and nothing to build:
		// the datagram is handed to the backing resource at its own length
		// (`LNK-FRAME-009`), and it is handed over rather than copied, because
		// ownership transfers for the duration of the call in this direction
		// too (`LNK-DEL-008`).
		wire = payload
	} else {
		// Preconditions 3 and 4.
		if err := framingPrecondition(l.encap, payload); err != nil {
			e.mu.Unlock()
			return err
		}
		sel, err := selectorFor(b.proto, l)
		if err != nil {
			// Unreachable through a binding this engine accepted, and returned
			// rather than asserted because the alternative to returning it is
			// emitting a frame whose selector nothing could name.
			e.mu.Unlock()
			return err
		}
		src, ok := l.carrier.nodeAddress()
		if !ok {
			e.mu.Unlock()
			return fmt.Errorf("%w: the carrier has no node address", ErrLinkDown)
		}
		wire = l.carrier.buildFrame(*dst, src, l.encap, sel, payload)
	}
	e.mu.Unlock()

	// One resource, one sender at a time. A driver is required to be safe
	// against a send concurrent with a receive and is spared being safe against
	// two sends, because which sends share a resource is a fact about the
	// carrier tree that only this layer holds (`LNK-CAR-019`).
	root.send.Lock()
	defer root.send.Unlock()
	if res == nil {
		return fmt.Errorf("%w; its backing resource went away", ErrLinkDown)
	}
	var n int
	var err error
	if mr, ok := res.(MarkedResource); ok {
		n, err = mr.SendMarked(wire, m)
	} else {
		// A resource that carries no marks is handed the unit alone, and the
		// mark stays in the process it belonged to (`LNK-CAR-033`).
		n, err = res.Send(wire)
	}
	if err != nil {
		return fmt.Errorf("sending %d octets on %s: %w", len(wire), root.resourceName(), err)
	}
	if n != len(wire) {
		return fmt.Errorf("sending on %s: the resource took %d octets of %d",
			root.resourceName(), n, len(wire))
	}
	return nil
}

// bound reports whether this binding is still in the engine's table. The engine
// lock is held.
func (e *Engine) bound(b *binding) bool {
	for _, existing := range e.bindings[b.link] {
		if existing == b {
			return true
		}
	}
	return false
}

// framingPrecondition is preconditions 3 and 4 of `LNK-DEL-006`, and the whole
// of what egress reads inside a payload. Both tests are named by
// `LNK-FRAME-004` and neither may be used to choose framing: the link was
// chosen before this ran, and a payload that fails is refused rather than
// emitted on some other link that would have accepted it.
func framingPrecondition(encap Encapsulation, payload []byte) error {
	switch encap {
	case Ethernet8023:
		// The `FF FF` is the IPX packet's own and this layer neither adds nor
		// strips it (`LNK-FRAME-005`). A payload without it would be emitted
		// as a length frame that a conforming receiver classifies as
		// `Ethernet_802.2` and hands to an LLC service as a protocol data unit.
		if len(payload) < 2 || payload[0] != 0xFF || payload[1] != 0xFF {
			return fmt.Errorf("%w: an Ethernet_802.3 payload must begin FF FF", ErrFraming)
		}
	case Ethernet8022:
		if len(payload) < llcPDUMin {
			return fmt.Errorf("%w: an Ethernet_802.2 protocol data unit is at least %d octets",
				ErrFraming, llcPDUMin)
		}
		// There was a second test here until version 0.13, refusing a protocol
		// data unit that began AA AA 03 because a receiver would have
		// classified it as a fourth encapsulation and delivered it to a
		// different link. Nothing classifies those octets any more, so SAP
		// 0xAA is the LLC layer's to spend, and it spends it on SNAP.
	}
	return nil
}

// buildFrame assembles the octets of one emission: two addresses, the tags the
// carrier path derives, the length/type field, the payload, and the padding.
//
// There is no encapsulation header between the length/type field and the
// payload, on any of the three, and since version 0.13 there is no
// encapsulation that has one. `Ethernet_802.3` delivers and emits the packet's
// own `FF FF`, `Ethernet_802.2` delivers and emits the protocol data unit
// whole, and `Ethernet_II` has its selector in the length/type field itself.
//
// Nothing here is chosen from the payload. The layer constructs only the
// framing fields the selected link specifies and the tags section 4 specifies
// (`LNK-DEL-007`), and the payload is copied in whole and unaltered
// (`LNK-DEL-009`). The engine lock is held.
func (c *Carrier) buildFrame(dst, src NodeAddr, encap Encapsulation, sel Selector, payload []byte) []byte {
	tags := c.egressTags()

	padded := len(payload)
	if padded < minClientData {
		padded = minClientData
	}

	out := make([]byte, 2*nodeAddrLen+tagLen*len(tags)+2+padded)
	copy(out[0:], dst[:])
	copy(out[nodeAddrLen:], src[:])

	// A tag is an insertion into the Ethernet header between the source
	// address and the length/type field, outermost first, and the addresses
	// are not repeated (`LNK-TAG-001`).
	off := 2 * nodeAddrLen
	for _, t := range tags {
		binary.BigEndian.PutUint16(out[off:], t.tpid)
		binary.BigEndian.PutUint16(out[off+2:], t.tci)
		off += tagLen
	}

	binary.BigEndian.PutUint16(out[off:], lengthType(encap, sel, len(payload)))
	off += 2

	copy(out[off:], payload)

	// The tail beyond the payload is already zero, which is the padding: make
	// zero-fills, and padding changes nothing that describes the frame -- the
	// length field above still states the real MAC-client-data length.
	return out
}

// lengthType is the table of `LNK-FRAME-007`, and the lengths in it are
// MAC-client-data lengths before padding. Carrier tags contribute to none of
// them, because a tag lengthens the header rather than the client data.
func lengthType(encap Encapsulation, sel Selector, n int) uint16 {
	switch encap {
	case EthernetII:
		return sel.EtherType
	case Ethernet8023:
		return uint16(n)
	case Ethernet8022:
		return uint16(n)
	}
	return 0
}

// egressTags derives the tags an emission on this carrier carries, outermost
// first (`LNK-TAG-008`). Nothing about them comes from the protocol, which has
// no way to supply one and no argument in which to try. The engine lock is
// held.
func (c *Carrier) egressTags() []egressTag {
	if c.parent == nil {
		// A root emits no membership tag. It emits exactly one
		// VID-0 priority tag if it has an egress priority, and none if it has
		// not.
		if p, ok := c.EgressPriority(); ok {
			return []egressTag{{tpid: priorityTagTPID, tci: tci(p, 0)}}
		}
		return nil
	}

	// One membership tag for this carrier and one for each `vlan` ancestor,
	// each with that carrier's own declared TPID and VID and that carrier's own
	// egress priority. An `egress_priority` on a non-`vlan` ancestor modifies
	// none of them and adds no VID-0 tag of its own: the walk below simply
	// never looks at one.
	var inner []egressTag
	for x := c; x != nil; x = x.parent {
		if x.parent == nil {
			continue
		}
		p, _ := x.EgressPriority()
		inner = append(inner, egressTag{tpid: x.tpid, tci: tci(p, x.vid)})
	}

	// The walk went inner to outer and the wire wants outer to inner:
	// ancestry is preserved on the wire, so the tag of the carrier nearest the
	// root is the first one a receiver's algorithm consumes.
	out := make([]egressTag, 0, len(inner))
	for i := len(inner) - 1; i >= 0; i-- {
		out = append(out, inner[i])
	}
	return out
}

// tci packs one tag's control information. Drop eligibility is zero until a
// specification says otherwise, and priority is emission configuration that
// takes no part in any key (`LNK-TAG-006`).
func tci(priority uint8, vid uint16) uint16 {
	return uint16(priority&0x07)<<13 | vid&vidMask
}
