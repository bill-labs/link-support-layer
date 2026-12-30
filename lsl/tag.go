// SPDX-License-Identifier: LGPL-3.0-or-later

package lsl

import "encoding/binary"

// The VID values the ingress algorithm treats specially, and the mask that
// finds a VID in the tag control information. The other twelve bits of that
// field are priority and drop eligibility, and `LNK-TAG-006` keeps both out of
// a carrier's key, so nothing here reads them.
const (
	vidMask     = 0x0FFF
	vidPriority = 0    // step 4 of `LNK-TAG-004`
	vidReserved = 4095 // step 3 of `LNK-TAG-004`
)

// tagged is what tag preprocessing determines about one received frame: the
// carrier the frame belongs to, and the length/type field and MAC-client data
// that consuming its tags left exposed.
type tagged struct {
	carrier *Carrier
	lenType uint16
	data    []byte
}

// selectCarrier is the ingress tag algorithm of `LNK-TAG-004`, and it is the
// whole of this version's VLAN membership rule. There is no access, trunk or
// hybrid mode to consult: those are derived descriptions of a tree that is
// itself the rule (`LNK-CAR-008`), so an access-only carrier drops a membership
// tag by having no child to match rather than by being in a mode that says to.
//
// Selection begins at the root carrier the frame arrived on. tail is the frame
// from its first length/type field onward. A tag is an insertion into the
// Ethernet header and not a nested frame (`LNK-TAG-001`), so the two addresses
// have already been passed and are never looked at again: nothing here advances
// over a second address header, which is what `LNK-TAG-002` forbids.
//
// The engine lock is held.
func (root *Carrier) selectCarrier(tail []byte) (tagged, dropReason) {
	cur := root
	consumed := 0
	for {
		// Step 1. A field that is not an admitted TPID is the real length/type
		// field, and selection stops here.
		if len(tail) < 2 {
			return tagged{}, dropMalformed
		}
		field := binary.BigEndian.Uint16(tail[:2])
		if !admittedTPIDs[field] {
			return tagged{carrier: cur, lenType: field, data: tail[2:]}, dropNone
		}

		// Step 2. The budget counts admitted tag headers present in the frame,
		// VID 0 included, so a priority tag spends the same level a membership
		// tag would (`LNK-CAR-006`).
		consumed++
		if consumed > maxWireTagDepth {
			return tagged{}, dropTag
		}

		// Step 3.
		if len(tail) < tagLen {
			return tagged{}, dropMalformed
		}
		vid := binary.BigEndian.Uint16(tail[2:tagLen]) & vidMask
		if vid == vidReserved {
			return tagged{}, dropTag
		}
		tail = tail[tagLen:]

		// Step 4, with the exception `LNK-TAG-005` states. A priority tag
		// belongs to the carrier it was encountered on and never selects a
		// child; the PCP it carried is read by nothing, because this version
		// exposes no receive-priority metadata to a binding.
		if vid == vidPriority {
			if len(tail) < 2 {
				return tagged{}, dropMalformed
			}
			next := binary.BigEndian.Uint16(tail[:2])
			// A priority tag MUST NOT be used to hide another tag. Without
			// this the field below would reach the classifier, which would
			// read an admitted TPID as an ordinary EtherType and deliver a
			// tagged frame to a binding as though it were untagged.
			if admittedTPIDs[next] {
				return tagged{}, dropTag
			}
			return tagged{carrier: cur, lenType: next, data: tail[2:]}, dropNone
		}

		// Step 5. The key is the pair and it is matched whole: a tag protocol
		// identifier is a per-level field rather than a global constant
		// (`LNK-TAG-003`), so a child declared under one TPID does not answer
		// for a frame tagged with another.
		child := cur.taggedChild(field, vid)
		if child == nil {
			return tagged{}, dropTag
		}

		// Step 6.
		cur = child
	}
}

// taggedChild returns the direct child keyed by exactly this pair, or nil. The
// key is unique among one parent's children (`LNK-CAR-006`), and the same pair
// under a different parent is a different carrier (`LNK-CAR-009`), so this
// searches one level and never the tree. The engine lock is held.
func (c *Carrier) taggedChild(tpid, vid uint16) *Carrier {
	for _, ch := range c.children {
		if ch.tpid == tpid && ch.vid == vid {
			return ch
		}
	}
	return nil
}
