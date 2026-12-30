// SPDX-License-Identifier: LGPL-3.0-or-later

package lsl

import "fmt"

// Mark is a number a unit carries inside this process (`LNK-CAR-030`). This
// layer stamps one from declarations and carries it, and decides nothing on
// it: no acceptance, selection, drop or framing here depends on a mark. What
// its bits mean is the declarer's and the reader's.
type Mark uint32

// Unit is everything a binding is told about one unit it is handed: how it was
// addressed (`LNK-DEL-011`), where it came from (`LNK-DEL-010`), its mark
// (`LNK-DEL-012`) and its payload. The payload is owned for the duration of the
// call and no longer (`LNK-DEL-008`), and so is the rest of it.
//
// It is one value rather than a third optional method with a longer list of
// arguments. [Addressee] was the second such method and a mark would have been
// the third, each one a handler implementing every method before it with the
// earlier ones dead; a struct grows without that, and section 9 of the
// specification names this as the shape a future receive metadata would take.
type Unit struct {
	To      Addressing
	From    NodeAddr
	Mark    Mark
	Payload []byte
}

// Receiver is implemented by a [Handler] that wants the whole of a delivery. A
// handler that implements it is given Receive and never DeliverTo or Deliver.
type Receiver interface {
	Receive(u Unit)
}

// MarkedResource is a backing resource that carries marks (`LNK-CAR-033`): it
// presents with each unit the mark that unit arrived under, and accepts one with
// each unit it is handed. This layer learns it by asking, and a resource that
// does not implement it carries none -- a mark handed to an emission over it
// goes nowhere, which is not a failure.
//
// Such a resource is a pipe whose far end is another engine, in this process or
// in another. Nothing here puts a mark into a frame.
type MarkedResource interface {
	Resource
	RecvMarked(buf []byte) (int, Mark, error)
	SendMarked(buf []byte, m Mark) (int, error)
}

// stated is one declaration of a mark: a value under a mask (`LNK-CAR-031`).
// The mask is the bits the declaration states, and the value is zero outside
// it. The zero value states nothing.
type stated struct {
	value, mask Mark
}

// under replaces the bits s states in m with their stated values. It is the
// whole of the composition: a declaration that states a bit states its value,
// zero included.
func (s stated) under(m Mark) Mark { return m&^s.mask | s.value }

// state reads a declaration, refusing a value with a bit set that its own mask
// does not cover. Such a value is two statements at once -- these are my bits,
// and here is one that is not -- and whichever was meant, the other is wrong.
func state(value, mask Mark) (stated, error) {
	if value&^mask != 0 {
		return stated{}, refuse("LNK-CAR-031",
			"a mark of %#x was declared under the mask %#x, which does not cover %#x of it", value, mask, value&^mask)
	}
	return stated{value: value, mask: mask}, nil
}

// collides is the refusal `LNK-CAR-031` makes of two declarations that can meet
// on one unit and state the same bit. This layer does not know what any bit is
// for; two parties stating one is a contradiction whatever it is for.
func collides(what string, mine Mark, whose string, theirs Mark) error {
	if both := mine & theirs; both != 0 {
		return refuse("LNK-CAR-031",
			"%s would state the bits %#x, which %s already states; two declarations that meet on one unit do not state one bit", what, both, whose)
	}
	return nil
}

// meetsLinks checks a mask declared of this carrier -- its own mark, a
// station's, or what it accepts from its resource -- against every link over
// it. The caller holds the engine's mutex.
func (c *Carrier) meetsLinks(what string, mask Mark) error {
	for _, l := range c.links {
		if err := collides(what, mask, "a link over it", c.engine.marks[l].mask); err != nil {
			return err
		}
	}
	return nil
}

// SetMark declares the mark of every unit arriving on this carrier, as a value
// under a mask (`LNK-CAR-031`). It applies to units accepted after it returns,
// changes no identity and announces nothing (`LNK-CAR-032`). A presented
// carrier has no mark of its own: every property it has is derived
// (`LNK-CAR-026`).
//
// It may state the same bits as a station of this carrier, because a unit is
// given one of the two and never both.
func (c *Carrier) SetMark(value, mask Mark) error {
	e := c.engine
	e.mu.Lock()
	defer e.mu.Unlock()
	if !c.declared() {
		return c.withdrawn()
	}
	if c.nature == NatureSDU {
		return refuse("LNK-CAR-031", "a presented carrier has no mark of its own; its properties are derived (`LNK-CAR-026`)")
	}
	s, err := state(value, mask)
	if err != nil {
		return err
	}
	what := "the mark of carrier " + c.resourceName()
	if err := collides(what, mask, "what it accepts from its resource", c.accepts); err != nil {
		return err
	}
	if err := c.meetsLinks(what, mask); err != nil {
		return err
	}
	c.mark = s
	return nil
}

// Mark is the carrier's declared mark and the mask it was declared under.
func (c *Carrier) Mark() (value, mask Mark) {
	c.engine.mu.Lock()
	defer c.engine.mu.Unlock()
	return c.mark.value, c.mark.mask
}

// AcceptPresented declares which bits of a mark this carrier's resource
// presents are taken into the mark of a delivery (`LNK-CAR-033`). It is zero
// until declared: the far end of a resource that carries marks is another
// party, and a mark from it says whatever that party wrote. The mask names the
// fields that party is the authority on.
func (c *Carrier) AcceptPresented(mask Mark) error {
	e := c.engine
	e.mu.Lock()
	defer e.mu.Unlock()
	if !c.declared() {
		return c.withdrawn()
	}
	if c.nature == NatureSDU {
		return refuse("LNK-CAR-033", "a presented carrier has no resource to accept a mark from; its properties are derived (`LNK-CAR-026`)")
	}
	what := "what carrier " + c.resourceName() + " accepts from its resource"
	if err := collides(what, mask, "its own mark", c.mark.mask); err != nil {
		return err
	}
	for _, s := range c.stations {
		if err := collides(what, mask, "a station of it", s.mask); err != nil {
			return err
		}
	}
	if err := c.meetsLinks(what, mask); err != nil {
		return err
	}
	c.accepts = mask
	return nil
}

// Presented is the mask [Carrier.AcceptPresented] declared.
func (c *Carrier) Presented() Mark {
	c.engine.mu.Lock()
	defer c.engine.mu.Unlock()
	return c.accepts
}

// SetStationMark declares the mark of every unit this carrier receives from one
// node address, which then stands in place of the carrier's own for that
// station (`LNK-CAR-031`). Only a carrier bearing `ether` has stations.
func (c *Carrier) SetStationMark(station NodeAddr, value, mask Mark) error {
	e := c.engine
	e.mu.Lock()
	defer e.mu.Unlock()
	if !c.declared() {
		return c.withdrawn()
	}
	if c.nature != NatureEther {
		return refuse("LNK-CAR-031", "carrier %s bears %s, and only a carrier bearing ether has stations: a unit on it has no source node address", c.resourceName(), c.nature)
	}
	s, err := state(value, mask)
	if err != nil {
		return err
	}
	what := fmt.Sprintf("the mark of station %s", station)
	if err := collides(what, mask, "what its carrier accepts from its resource", c.accepts); err != nil {
		return err
	}
	if err := c.meetsLinks(what, mask); err != nil {
		return err
	}
	if c.stations == nil {
		c.stations = make(map[NodeAddr]stated)
	}
	c.stations[station] = s
	return nil
}

// ForgetStation withdraws a station's mark. Forgetting one that was never
// declared is nothing.
func (c *Carrier) ForgetStation(station NodeAddr) {
	c.engine.mu.Lock()
	defer c.engine.mu.Unlock()
	delete(c.stations, station)
}

// StationMark is the mark declared of a station and its mask, and whether one
// was.
func (c *Carrier) StationMark(station NodeAddr) (value, mask Mark, ok bool) {
	c.engine.mu.Lock()
	defer c.engine.mu.Unlock()
	s, ok := c.stations[station]
	return s.value, s.mask, ok
}

// SetMark declares the mark of every unit delivered on this link, as a value
// under a mask (`LNK-CAR-031`). It is held beside the link and not by it
// (`LNK-LNK-007`), and goes when the link does.
//
// It is refused where it would state a bit that the link's carrier, a station
// of that carrier or what that carrier accepts from its resource states: each
// of those meets this declaration on a unit.
func (l *Link) SetMark(value, mask Mark) error {
	c := l.carrier
	e := c.engine
	e.mu.Lock()
	defer e.mu.Unlock()
	s, err := state(value, mask)
	if err != nil {
		return err
	}
	const what = "the mark of a link"
	if err := collides(what, mask, "its carrier", c.mark.mask); err != nil {
		return err
	}
	if err := collides(what, mask, "what its carrier accepts from its resource", c.accepts); err != nil {
		return err
	}
	for _, st := range c.stations {
		if err := collides(what, mask, "a station of its carrier", st.mask); err != nil {
			return err
		}
	}
	if e.marks == nil {
		e.marks = make(map[*Link]stated)
	}
	e.marks[l] = s
	return nil
}

// Mark is the link's declared mark and the mask it was declared under.
func (l *Link) Mark() (value, mask Mark) {
	e := l.carrier.engine
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.marks[l]
	return s.value, s.mask
}

// markOf composes the mark of one delivery (`LNK-CAR-031`), by replacement:
// what the resource presented, within what the carrier accepts from it; then
// the station's bits where the source is a declared station and the carrier's
// otherwise; then the link's. The declarations were refused where two of them
// would have stated one bit, so the order decides nothing and is here because
// a composition has to have one.
//
// It was a bitwise OR until 0.24, which composed two numbers in one field into
// a third.
func markOf(l *Link, c *Carrier, src *NodeAddr, presented Mark) Mark {
	m := presented & c.accepts
	who := c.mark
	if src != nil {
		if s, ok := c.stations[*src]; ok {
			who = s
		}
	}
	return l.carrier.engine.marks[l].under(who.under(m))
}
