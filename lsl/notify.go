// SPDX-License-Identifier: LGPL-3.0-or-later

package lsl

import "fmt"

// Snapshot is what a binding may learn about its link (`LNK-LNK-010`): the link
// identity, whether it is up, the effective payload ceiling, and on an `ether`
// link the local node address. It is a value, so what a protocol reads cannot
// change under it between two fields.
//
// One type covers both natures rather than two, because `LNK-BIND-003` reports
// the links one protocol is bound to and a protocol may be bound to links of
// both natures at once -- `ipv4` on an `Ethernet_II` link and on a `raw` one is
// the ordinary case, not a corner. Node is meaningful only where HasNode is
// set, which is never on a `raw` link, because such a link has no address of
// its own at this layer.
type Snapshot struct {
	Link    Identity
	Nature  Nature
	Up      bool
	Ceiling int
	Node    NodeAddr
	HasNode bool
}

// Identity is a link's name and nothing else (`LNK-LNK-016`). It may be
// compared, held, and used as the key a protocol keeps its addressing plan,
// leases and network numbers under (`LNK-LNK-008`); it carries no method that
// operates on the link and no way to reach the carrier the link runs over.
//
// It is a struct around an unexported pointer rather than the pointer itself,
// and that is the whole mechanism. A protocol holds one of these for every link
// it is bound to, so anything this type could do, every protocol could do --
// including removing the link declaration from inside the announcement that
// removal causes, which is a call waiting for the delivery it is standing in.
//
// The zero Identity names no link. It is what a snapshot of nothing carries and
// compares equal to no real link's.
type Identity struct{ l *Link }

// Identity returns the link's name. It is stable for as long as any protocol
// may hold state keyed by it (`LNK-LNK-009`), which is a different promise from
// the one above: a pointer to the link satisfies that clause and breaks
// `LNK-LNK-016`.
func (l *Link) Identity() Identity { return Identity{l: l} }

// String renders the identity for a diagnostic. It is deliberately not a name
// anybody chose: a link has none at this layer, and inventing one here would be
// a property a protocol could start keying on.
func (i Identity) String() string {
	if i.l == nil {
		return "no link"
	}
	return fmt.Sprintf("link@%p", i.l)
}

// EventKind names what happened to a link.
type EventKind uint8

const (
	// EventUp and EventDown are transitions of a bound link (`LNK-LNK-011`).
	// Going down is a state change and not a disappearance.
	EventUp EventKind = iota + 1
	EventDown

	// EventChanged is a change to a protocol-visible property while the link
	// identity survives (`LNK-LNK-012`).
	EventChanged

	// EventGone is the removal of the link declaration (`LNK-LNK-013`). It
	// terminates the identity, and it is never used for an ordinary down
	// transition -- a protocol that cannot tell the two apart discards state
	// it should have kept.
	EventGone
)

func (k EventKind) String() string {
	switch k {
	case EventUp:
		return "up"
	case EventDown:
		return "down"
	case EventChanged:
		return "changed"
	case EventGone:
		return "gone"
	default:
		return "unknown"
	}
}

// Event is one observation delivered to a bound protocol. It carries the
// snapshot as it stands after the change, so a protocol can obtain the new
// state from the announcement itself rather than racing to read it
// (`LNK-LNK-012`).
type Event struct {
	Kind     EventKind
	Snapshot Snapshot
}

// Handler is what a protocol implements to receive from a binding.
type Handler interface {
	// Deliver carries one frame's protocol payload and, on an ether link, the
	// source node address it arrived from (`LNK-DEL-010`). The payload is owned
	// for the duration of the call and no longer (`LNK-DEL-008`): a handler
	// that needs it afterwards copies it.
	Deliver(src NodeAddr, payload []byte)

	// LinkChanged carries every observation of the link this binding is on.
	LinkChanged(Event)
}

// notification is one event addressed to one handler, waiting to be delivered.
type notification struct {
	h  Handler
	ev Event
}

// snapshot builds the current view of a link. The engine lock is held.
func (l *Link) snapshot() Snapshot {
	s := Snapshot{
		Link:    l.Identity(),
		Nature:  l.nature,
		Up:      l.up(),
		Ceiling: l.ceiling(),
	}
	// Both framed natures carry the local node address, because both address
	// peers with their carrier's (`LNK-LNK-010`). An `sdu` carrier's is the
	// one below it (`LNK-CAR-014`), which is what makes a protocol over a
	// presentation able to compose a source address at all.
	if l.nature == NatureEther || l.nature == NatureSDU {
		s.Node, s.HasNode = l.carrier.nodeAddress()
	}
	return s
}

// snapshots collects the current view of every link at or below this carrier.
// The engine lock is held.
func (c *Carrier) snapshots(into map[*Link]Snapshot) {
	for _, l := range c.links {
		into[l] = l.snapshot()
		// Everything presented from this link is above it and changes with it
		// (`LNK-CAR-026`). A collection that stopped at the carrier tree would
		// announce a wire going down to the protocol on the wire and to nobody
		// standing on the service over it.
		for _, b := range c.engine.bindings[l] {
			if b.presents != nil {
				b.presents.snapshots(into)
			}
		}
	}
	for _, ch := range c.children {
		ch.snapshots(into)
	}
}

// affected is the snapshot set a mutation of one link disturbs: the link, and
// every link over anything it presents. The engine lock is held.
func (l *Link) affected() map[*Link]Snapshot {
	into := map[*Link]Snapshot{l: l.snapshot()}
	for _, b := range l.carrier.engine.bindings[l] {
		if b.presents != nil {
			b.presents.snapshots(into)
		}
	}
	return into
}

// queueChanges compares what the links looked like before a mutation with what
// they look like now and appends the announcements the difference requires. A
// transition is announced as such; anything else that a protocol can see is a
// property change. The engine lock is held.
func (e *Engine) queueChanges(before map[*Link]Snapshot) {
	for l, was := range before {
		now := l.snapshot()
		switch {
		case was.Up && !now.Up:
			e.queue(l, Event{Kind: EventDown, Snapshot: now})
		case !was.Up && now.Up:
			e.queue(l, Event{Kind: EventUp, Snapshot: now})
		case was != now:
			e.queue(l, Event{Kind: EventChanged, Snapshot: now})
		}
	}
}

// queue addresses one event to every protocol bound to the link, in the order
// the bindings were declared. The engine lock is held.
func (e *Engine) queue(l *Link, ev Event) {
	for _, b := range e.bindings[l] {
		// A presenting binding has no handler and is told nothing
		// (`LNK-CAR-025`). What it backs is not a protocol waiting to hear
		// about this link; it is a carrier whose own links are in the same
		// change set, and whose bindings are announced to in their own right.
		if b.handler == nil {
			continue
		}
		e.pending = append(e.pending, notification{h: b.handler, ev: ev})
	}
}

// flush delivers what is queued, in the order it was queued, which is what
// makes notifications ordered per link (`LNK-LNK-014`) -- one queue in order is
// a stronger guarantee than the clause asks for and a simpler one to hold.
//
// It runs with no lock held, so a handler may call back into the engine. If a
// handler's own call queues more events, that call finds this drain already in
// progress and leaves them here, where they are delivered after everything
// already queued rather than nested inside it.
func (e *Engine) flush() {
	if !e.dispatch.TryLock() {
		return
	}
	defer e.dispatch.Unlock()
	e.drain()
}

// deliver is flush for the caller that may not return until what it queued has
// been delivered. Where flush leaves its work to a drain already running,
// this waits for that drain and then runs its own: acquiring the dispatch lock
// means no drain is in progress, and a drain empties the queue in order before
// letting go, so a queue that has been drained past our events has delivered
// them.
//
// It is `LNK-LNK-015` seen from this side -- removing a link declaration does
// not return before the disappearance announcement has returned for every
// protocol bound to it -- and removal is the only caller. A caller already
// inside an announcement must never reach here, because it would be waiting
// for the drain it is standing in; that is not a hazard this layer can detect,
// and it is why removing a declaration is the act of whatever holds every part
// of the engine at once and never a bound protocol's.
func (e *Engine) deliver() {
	e.dispatch.Lock()
	defer e.dispatch.Unlock()
	e.drain()
}

// drain is flush with the dispatch lock already held, which is how ingress
// delivers a frame in the same order as the announcements around it: it takes
// the lock, empties the queue, delivers, and only then lets go. See
// [Carrier.Receive].
func (e *Engine) drain() {
	for {
		e.mu.Lock()
		if len(e.pending) == 0 {
			e.mu.Unlock()
			return
		}
		n := e.pending[0]
		e.pending = e.pending[1:]
		e.mu.Unlock()
		n.h.LinkChanged(n.ev)
	}
}
