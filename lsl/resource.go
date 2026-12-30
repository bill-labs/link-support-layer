// SPDX-License-Identifier: LGPL-3.0-or-later

package lsl

import "errors"

// The two things a resource's errors must be able to say, and the whole of
// what this layer provides for the purpose (`LNK-CAR-020`, `LNK-CAR-021`).
//
// Everything a resource reports that is neither of these is the **loss** of
// that resource, which is the default because the other default spins: a
// reader that retried whatever it did not recognise would turn a permanently
// broken descriptor into a busy loop, and a busy loop ends nothing, reports
// nothing and looks like work.
//
// They are values to be wrapped rather than an interface to be implemented,
// because a driver already has an error to return and wrapping it keeps what
// the operating system said. `errors.Is` is then how a reader asks, and it
// never learns which driver it has.
var (
	// ErrRetryable marks the one classification only a driver can make: it is
	// the component that knows what it is waiting on. A reader that gets one
	// reads again immediately.
	ErrRetryable = errors.New("a resource failure the driver names retryable")

	// ErrClosed is what a receive returns when the resource was closed under
	// it, and what every receive after that returns without blocking. It is
	// not a failure of the resource and it is not a loss: the resource did not
	// go away, it was closed, by the party that decided it was over.
	ErrClosed = errors.New("the backing resource is closed")
)

// Resource is a carrier's backing resource: the thing that actually moves
// octets. Its lifetime is owned elsewhere (`LNK-CAR-003`), so this engine is
// handed one and told when it goes away rather than going to look for it, which
// is the same rule `LNK-NOT-005` states from the other side.
//
// The interface is this small because the specification gives a resource
// nothing else to do. It does not filter: destination acceptance is this
// engine's under `LNK-DEL-002`, and a resource's own receive set may only ever
// be broader (`LNK-BIND-008`). It does not pad, because `LNK-FRAME-009` pads
// unconditionally. It does not classify.
//
// What it does do, and what went unsaid until version 0.15, is carry the frame
// check sequence on its own side of this boundary (`LNK-CAR-027`). A buffer
// handed to Send has none and a buffer returned by Recv has none: checking,
// stripping and appending belong to the medium and are done beneath here, which
// is what a TAP device, an `AF_PACKET` socket and a VDE switch all do already.
// The requirement is stated because it was being met by accident, and because
// the two encapsulations fail differently when it is not -- four stray octets
// are trimmed as padding under `Ethernet_802.2` and delivered as payload under
// `Ethernet_II`.
type Resource interface {
	Recv(buf []byte) (int, error)
	Send(buf []byte) (int, error)
	Close() error
}

// EtherResource is what a carrier bearing `ether` must be attached to.
type EtherResource interface {
	Resource

	// NodeAddress reports the address the resource can operate with, and
	// whether it has one to report. A declared address is authoritative and
	// this one is never substituted for it (`LNK-CAR-014`); where no address
	// was declared, this is the carrier's effective node address and an ether
	// link cannot be up without it.
	NodeAddress() (NodeAddr, bool)

	// SetPromiscuous asks the resource to widen or narrow the receive set it
	// asks the host or adapter for (`LNK-CAR-024`). A resource that cannot
	// supply a broader one MUST return an error rather than succeed quietly:
	// the link that asked for it then stays down under `LNK-CAR-017`, and its
	// neighbours over the same resource are unaffected, because none of them
	// asked.
	//
	// It is called on the transitions only -- when the first link in a root's
	// subtree wants promiscuity and when the last one stops wanting it -- and
	// never on the path of a frame.
	//
	// Refusing to narrow is harmless and this layer discards the error: the
	// resource then stays wider than it needs to be, and what this engine
	// accepts is `LNK-DEL-002`'s and never the resource's. Widening is the
	// direction in which a failure means something.
	SetPromiscuous(want bool) error

	// MaxWireFrame reports the largest frame the resource can carry, excluding
	// the frame check sequence, and whether that is knowable at all. Capability
	// that is not yet knowable keeps a link down rather than being assumed:
	// `LNK-CAR-017` says a link whose required wire size is not yet known to be
	// supported remains down, and it says so in the same breath as forbidding
	// the MTU to be reduced to fit.
	MaxWireFrame() (int, bool)
}
