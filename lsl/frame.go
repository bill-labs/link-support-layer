// SPDX-License-Identifier: LGPL-3.0-or-later

package lsl

import (
	"fmt"
)

// The three constants that partition the Ethernet length/type field
// (`LNK-FRAME-003`). The band between them is undefined and belongs to neither
// reading, which is why it is a drop and not a third interpretation.
const (
	maxLengthField = 1500
	minTypeField   = 1536 // 0x0600

	// llcPDUMin is the shortest legal LLC protocol data unit, and therefore
	// also the least a length frame must carry to reach step 5 of the
	// algorithm: DSAP, SSAP and one octet of control.
	llcPDUMin = 3
)

// dropReason is why ingress discarded a frame. Ingress has no errors, only
// counters: a malformed frame, an undetermined encapsulation, an absent link or
// binding and an unacceptable destination are ordinary outcomes and not engine
// faults (`LNK-DEL-004`), so nothing on this path returns a [DeclarationError],
// which is the model refusing a declaration and a different kind of event.
//
// These are the two reasons classification alone can produce. The rest of the
// classes `LNK-DEL-004` names belong to steps this does not perform.
type dropReason uint8

const (
	dropNone dropReason = iota
	// dropMalformed: the frame was too short to test the discriminator
	// required by the branch it entered, or too short for the encapsulation
	// header that branch then requires, or it declared a length it does not
	// carry.
	dropMalformed
	// dropUndetermined: the length/type field fell in the undefined band.
	dropUndetermined
	// dropTag: a tag was invalid or named a domain this tree does not carry --
	// a reserved VID, a third tag header, a tag hidden behind a priority tag,
	// or a membership tag no declared child claims.
	dropTag
	// dropNoLink: the selected carrier bears no link of the encapsulation the
	// frame arrived in. The frame is not offered to a link of another one
	// (`LNK-FRAME-008`).
	dropNoLink
	// dropLinkDown: the link exists and is not usable. It is a class of its
	// own because an absent declaration and a down one are different facts and
	// `LNK-LNK-013` turns on a protocol being able to tell them apart.
	dropLinkDown
	// dropNoBinding: no protocol is bound to that link under the selector the
	// frame carried.
	dropNoBinding
	// dropDestination: the destination node address is neither this carrier's,
	// nor broadcast, nor a group the binding subscribed to (`LNK-DEL-002`).
	dropDestination
	// dropOversize: the protocol payload exceeds the binding's effective
	// payload ceiling.
	dropOversize

	// dropReasonCount bounds the counter array. It is last on purpose.
	dropReasonCount
)

func (r dropReason) String() string {
	switch r {
	case dropNone:
		return "no drop"
	case dropMalformed:
		return "malformed framing"
	case dropUndetermined:
		return "undetermined encapsulation"
	case dropTag:
		return "invalid or unknown tag"
	case dropNoLink:
		return "no link of that encapsulation"
	case dropLinkDown:
		return "link down"
	case dropNoBinding:
		return "no binding for that selector"
	case dropDestination:
		return "unacceptable destination"
	case dropOversize:
		return "payload over the ceiling"
	default:
		return fmt.Sprintf("dropReason(%d)", uint8(r))
	}
}

// classified is what the frame classifier determines about one received frame:
// the encapsulation it selects, and with it the one link on the selected
// carrier that bears it (`LNK-FRAME-002`); the normalized selector to match a
// binding with, where that encapsulation has one; and the protocol payload
// exactly as the table of `LNK-FRAME-005` bounds it.
//
// payload aliases the caller's buffer. It is owned for the duration of the
// delivery call and no longer (`LNK-DEL-008`), so nothing here copies.
type classified struct {
	encap    Encapsulation
	selector Selector
	payload  []byte
}

// classify is the algorithm of `LNK-FRAME-003` and no other. lenType is the
// length/type field left exposed once tag preprocessing has consumed every tag
// and selected the carrier (`LNK-TAG-004`), and data is the received
// MAC-client data that follows it, padding included.
//
// Exactly one of the tests below looks at octets this layer does not otherwise
// own -- the `FF FF` raw-IPX discriminator -- and `LNK-FRAME-004` makes it the
// only one. There was a second until version 0.13, testing `AA AA 03` to select
// a fourth encapsulation, and it is gone with the encapsulation it selected.
// There is deliberately no test on DSAP either: version 0.5 withdrew the
// contract that read it, an `Ethernet_802.2` link carries the protocol data
// unit whole, and a test here would be deciding on the LLC service's behalf
// which protocol data units exist.
//
// A frame this refuses is never retried under another encapsulation
// (`LNK-FRAME-008`).
func classify(lenType uint16, data []byte) (classified, dropReason) {
	// Step 2. Named before step 3 only because stating the hole first makes
	// the two readings either side of it obviously exclusive.
	if lenType > maxLengthField && lenType < minTypeField {
		return classified{}, dropUndetermined
	}

	// Step 3. A type frame states no length, so this layer cannot tell padding
	// from payload and must not guess: everything after the type field is
	// delivered, and a protocol that carries its own length is what tells them
	// apart (`LNK-FRAME-009`).
	if lenType >= minTypeField {
		return classified{
			encap:    EthernetII,
			selector: Selector{Form: FormEtherType, EtherType: lenType},
			payload:  data,
		}, dropNone
	}

	// Step 1. The frame must carry at least the length it declares. Octets
	// beyond it are padding and are not part of the encapsulated data, which
	// is why a length frame never delivers its own padding and a type frame
	// cannot help but deliver it.
	if len(data) < int(lenType) {
		return classified{}, dropMalformed
	}
	client := data[:lenType]

	// Step 4. The `FF FF` that opens a raw 802.3 packet is the IPX packet's
	// own and `LNK-FRAME-005` forbids stripping it.
	if len(client) < 2 {
		return classified{}, dropMalformed
	}
	if client[0] == 0xFF && client[1] == 0xFF {
		return classified{
			encap:    Ethernet8023,
			selector: Selector{Form: FormRawIPX},
			payload:  client,
		}, dropNone
	}

	// Step 5, the fallthrough, which reads nothing. Three octets are required
	// and the requirement is `LNK-FRAME-005`'s: they are the shortest protocol
	// data unit that can carry a DSAP, an SSAP and a control field, so a
	// shorter frame is not a short protocol data unit but a frame that cannot
	// be one. Until version 0.13 the number arrived for free from the `AA AA
	// 03` test that used to stand here.
	if len(client) < llcPDUMin {
		return classified{}, dropMalformed
	}

	// The payload begins at DSAP and this layer has not read it. The
	// encapsulation has no selector, so the link's sole binding is the one
	// this frame is for (`LNK-BIND-005`).
	return classified{
		encap:    Ethernet8022,
		selector: Selector{Form: FormNone},
		payload:  client,
	}, dropNone
}
