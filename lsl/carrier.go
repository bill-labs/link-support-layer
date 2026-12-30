// SPDX-License-Identifier: LGPL-3.0-or-later

// Package lsl is the Link Support Layer: it implements
// spec/link-support-layer.md -- the tree of carriers a deployment declares, the
// links that run over them, and the bindings that attach a protocol to a link.
//
// The name is ODI's and it is meant literally. An MLID owns the board and the
// node address; the Link Support Layer holds the binding table and
// demultiplexes; protocol stacks bind to a board and a frame type together.
// Two things ODI put in its LSL are deliberately not here: the event-control-
// block memory model, which `LNK-DEL-008` forbids by ending buffer ownership at
// the call return, and prescan hooks, by which a stack could see traffic that
// was not its own, which is what `LNK-NOT-004` exists to prevent. The MLID is a
// separate module below this one, and `LNK-CAR-018` is why nothing exported here
// names a device: a driver supplies a resource of a nature `LNK-CAR-010` names,
// and which device it came from is the driver's business and not this layer's.
//
// A carrier moves octets and has no opinion about them. A link has a format,
// and is the only thing a protocol binds to. The line between the two is about
// lifetime and ownership rather than framing: a carrier is a resource the host
// or an embedding application owns and may withdraw, a link is a declaration
// this engine owns and protocols key state on. Nearly every "where does this
// field belong" question is decided by that line, which is why framing is the
// link's, the node address is the carrier's, and a link runs over a carrier
// even where exactly one link is possible.
//
// Nothing here resolves a neighbour, decides a route, holds a network-layer
// address or interprets a protocol payload. The boundary is described in
// doc/api, and every requirement carries a clause identifier that is also the
// prefix of the test that proves it.
package lsl

import (
	"fmt"
	"slices"
	"sync"
)

// NodeAddr is a link-layer node address: an Ethernet MAC. A `raw` carrier has
// none (`LNK-CAR-014`).
type NodeAddr [6]byte

func (a NodeAddr) String() string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", a[0], a[1], a[2], a[3], a[4], a[5])
}

// Role is the structural job a carrier does, and `LNK-CAR-005` says there are
// two of them and no third: a root creates a pipe, a child separates a
// broadcast domain out of its parent's. It is derived from the tree rather than
// declared, because a carrier with a parent is a child and there is nothing
// else it could be.
type Role uint8

const (
	// RoleRoot: backed by a resource presented to this engine whole.
	RoleRoot Role = iota + 1
	// RoleChild: one 802.1Q-style tag level over a parent that bears `ether`.
	RoleChild
	// RolePresented: backed by a binding on a link of another carrier
	// (`LNK-CAR-025`). It does the same structural job a root does -- it makes
	// a pipe -- and differs in that its presence follows the binding beneath
	// it rather than a resource of its own.
	RolePresented
)

func (r Role) String() string {
	switch r {
	case RoleRoot:
		return "root"
	case RoleChild:
		return "child"
	case RolePresented:
		return "presented"
	default:
		return fmt.Sprintf("Role(%d)", uint8(r))
	}
}

// Provenance names who owns the lifetime of a backing resource, and therefore
// who is answerable for its removal (`LNK-CAR-004`).
//
// It is **declared** on a root, not inferred. Until version 0.12 it was read
// off a carrier's kind, which computed a question about who owns a lifetime
// from whether a device was hardware: a persistent TAP device the host created
// and keeps is the host's exactly as a NIC is, and only a deployment knows
// which of those it has.
type Provenance uint8

const (
	// ProvenancePhysical: the host owns it. A NIC.
	ProvenancePhysical Provenance = iota + 1
	// ProvenanceVirtual: the host or an embedding application owns it.
	ProvenanceVirtual
	// ProvenanceDerived: its parent carrier owns it. A tag level, and the one
	// provenance a root may not declare.
	ProvenanceDerived
	// ProvenancePresented: the protocol engine that presents it owns it. It
	// was reserved and refused until version 0.14, which is where section 9
	// stopped deferring presentation and `LNK-CAR-025` said what it costs.
	ProvenancePresented
)

func (p Provenance) String() string {
	switch p {
	case ProvenancePhysical:
		return "physical"
	case ProvenanceVirtual:
		return "virtual"
	case ProvenanceDerived:
		return "derived"
	case ProvenancePresented:
		return "presented"
	default:
		return fmt.Sprintf("Provenance(%d)", uint8(p))
	}
}

// RawSelector is the one network-layer selector a `raw` declaration names for
// every datagram on that resource (`LNK-CAR-010`).
//
// SelectorIP is the resource that carries both versions with nothing in front
// of either: each datagram's own first four bits say which it is
// (`LNK-FRAME-005`), and a link over such a carrier bears a binding for each.
type RawSelector uint8

const (
	SelectorIPv4 RawSelector = iota + 1
	SelectorIPv6
	SelectorIP
)

func (s RawSelector) String() string {
	switch s {
	case SelectorIPv4:
		return "ipv4"
	case SelectorIPv6:
		return "ipv6"
	case SelectorIP:
		return "ip"
	default:
		return fmt.Sprintf("RawSelector(%d)", uint8(s))
	}
}

// EtherAttrs are the attributes every carrier bearing `ether` has
// (`LNK-CAR-012`, `LNK-CAR-013`, `LNK-CAR-014`). They are declared on a root; a
// tagged child derives all of them and stores none.
type EtherAttrs struct {
	// MTU is a service-data-unit budget and not a wire-frame budget: the
	// maximum number of octets after the Ethernet length/type field that this
	// carrier's links may use. It is authoritative, and is never reduced to fit
	// a less-capable resource.
	MTU int

	// Node, when non-nil, is the declared node address. A declared address wins
	// over whatever the resource reports and is never silently replaced by it.
	Node *NodeAddr

	// EgressPriority, when non-nil, is 0 through 7. It is emission
	// configuration only and takes no part in carrier identity or in a
	// tagged-child key.
	EgressPriority *uint8
}

// EtherDecl declares a root bearing `ether`. There is one such declaration and
// not four, because `LNK-CAR-010` names one nature and not four kinds: a TAP
// device, a host NIC, a VDE socket and a decapsulated VXLAN endpoint all
// present Ethernet frames, and which of them arrived is the driver's business.
type EtherDecl struct {
	EtherAttrs

	// Name identifies the backing resource, and it is the whole of the
	// carrier's identity (`LNK-CAR-003`, `LNK-CAR-015`). It is opaque here: a
	// device name, a socket path, a VNI written out, a label for a descriptor
	// are all the same thing, and this layer never parses one to work out what
	// supplied the resource.
	Name string

	// Provenance says who owns the resource's lifetime and is therefore
	// answerable for its removal (`LNK-CAR-004`). A root declares `physical` or
	// `virtual`; `derived` belongs to a tag level and is refused here.
	Provenance Provenance
}

// RawDecl declares a root bearing `raw`: bare network-layer datagrams, all of
// them under the one selector it names.
type RawDecl struct {
	// Name identifies the backing resource, as on [EtherDecl]. An integer file
	// descriptor is not an identity -- it is exactly what closing and reopening
	// changes -- and the declaration is the thing that survives that.
	Name string

	// Provenance is as on [EtherDecl].
	Provenance Provenance

	// MTU is the maximum datagram size supplied to or accepted from the
	// backing resource (`LNK-CAR-013`).
	MTU int

	// Selector is the one raw selector this resource's datagrams have, or
	// [SelectorIP] where each says its own version.
	Selector RawSelector
}

type VLANDecl struct {
	// TPID and VID are the child's key within its parent (`LNK-CAR-006`).
	TPID uint16
	VID  uint16
	// EgressPriority is this tag level's PCP on emission, or nil for zero.
	EgressPriority *uint8
}

// admittedTPIDs is the set of tag protocol identifiers this version admits
// (`LNK-TAG-003`). A tag protocol identifier is a per-level field rather than a
// global constant, which is why it is part of the child's key.
var admittedTPIDs = map[uint16]bool{0x8100: true, 0x88A8: true, 0x9100: true, 0x9200: true}

// maxWireTagDepth is the maximum number of admitted tag headers in one frame
// (`LNK-CAR-006`). A priority tag consumes one level of the same budget as a
// membership tag.
const maxWireTagDepth = 2

// etherHeaderLen is the Ethernet header this layer builds and strips: two
// addresses and the length/type field. Tags are counted separately because
// they are inserted into it.
const etherHeaderLen = 14

// tagLen is the length of one 802.1Q-style tag header (`LNK-TAG-001`).
const tagLen = 4

// The same three numbers, for a driver to answer [EtherResource.MaxWireFrame]
// with. A resource is asked for the largest frame it can carry, and the largest
// any carrier over it could need is its declared MTU plus this layer's header
// plus the deepest tag path this layer admits.
//
// They are exported here rather than restated in each driver for the reason
// every duplication in this family is refused: a boundary stated in two places
// drifts, and the copy that drifts silently is the one still being trusted.
const (
	EtherHeaderLen  = etherHeaderLen
	TagLen          = tagLen
	MaxWireTagDepth = maxWireTagDepth
)

// Carrier is a declared object with stable identity whose backing resource has
// a lifetime owned elsewhere (`LNK-CAR-003`). The declaration belongs to this
// engine; the resource is present or absent, and neither its absence nor its
// replacement removes anything declared over it.
type Carrier struct {
	engine *Engine
	parent *Carrier
	nature Nature
	prov   Provenance

	// name is a root's identity and the whole of it (`LNK-CAR-003`). A child
	// has none: its identity is its key under its parent.
	name     string
	selector RawSelector
	tpid     uint16
	vid      uint16

	mtu  int
	node *NodeAddr
	prio *uint8

	// mark and stations are the carrier's marks (`LNK-CAR-031`): every unit
	// arriving on it, and every unit from one declared node address, which
	// replaces the carrier's. Neither is a property a link announces.
	mark     stated
	stations map[NodeAddr]stated
	// accepts is the bits of a mark the resource presents that are taken into
	// a delivery's (`LNK-CAR-033`); zero until declared.
	accepts Mark

	children []*Carrier
	links    []*Link
	res      Resource

	// via and pres are a presented carrier's whole backing: the binding it
	// hangs from and the framing contract that came with it (`LNK-CAR-025`,
	// `LNK-FRAME-010`). framings is what the presenter answered once, when the
	// carrier was declared, because the set is closed after that.
	via      *binding
	pres     Presenter
	framings []*Framing

	// conv is a conversing presenter's half of a presented carrier bearing
	// raw (`LNK-CAR-035`), where pres is nil. held and stated are what it last
	// said: whether its session holds, and the mtu the session agreed. hdr is
	// what it adds to every datagram on the binding below.
	conv   Converser
	held   bool
	stated int
	hdr    int

	// promiscOn is what the attached resource was last successfully asked for,
	// and promiscErr is the refusal if it would not widen (`LNK-CAR-024`).
	// Both are a root's; a child has no promiscuity of its own and neither has
	// a carrier at all -- these record an answer, not a declaration, which is
	// the link's (`LNK-LNK-017`).
	promiscOn  bool
	promiscErr error

	// send serializes emission through one backing resource, and is used on a
	// root alone because a derived carrier emits through its root's. A driver
	// is spared being safe against two concurrent sends, and this is where it
	// is spared it (`LNK-CAR-019`).
	send sync.Mutex
}

// Engine holds the declared tree. Nothing in it is discovered: it is given
// carrier declarations, links and bindings, and it never enumerates host
// interfaces to invent them (`LNK-NOT-005`).
type Engine struct {
	mu    sync.Mutex
	roots []*Carrier

	// bindings are held here rather than on a link, because a link owns exactly
	// what `LNK-LNK-007` lists and a binding table is not one of those things.
	bindings map[*Link][]*binding

	// marks are the links' declared marks (`LNK-CAR-031`), held beside the
	// links for the reason bindings are: a link owns exactly what
	// `LNK-LNK-007` lists, and a mark somebody declared about it is not one of
	// those things.
	marks map[*Link]stated

	// pending and dispatch carry announcements. They are separate locks so a
	// handler may call back into the engine while its own event is being
	// delivered; see [Engine.flush]. dispatch also serialises frame delivery
	// against announcements, which is what orders the two (`LNK-LNK-014`).
	pending  []notification
	dispatch sync.Mutex

	// counters records why frames were dropped, indexed by the reason. Every
	// frame this engine drops increments exactly one (`LNK-DEL-004`).
	counters [dropReasonCount]uint64
}

// New returns an engine with nothing declared.
func New() *Engine { return &Engine{} }

// Roots returns the root carriers, in declaration order.
func (e *Engine) Roots() []*Carrier {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]*Carrier, len(e.roots))
	copy(out, e.roots)
	return out
}

func (a EtherAttrs) validate() error {
	if a.MTU <= 0 {
		return refuse("LNK-CAR-013", "mtu must be a positive service-data-unit budget, not %d", a.MTU)
	}
	if a.EgressPriority != nil && *a.EgressPriority > 7 {
		return refuse("LNK-CAR-012", "egress_priority must be 0 through 7, not %d", *a.EgressPriority)
	}
	return nil
}

// declareRoot is the shared body of the two root declarations. A root
// identifies its backing resource by its name and by nothing else
// (`LNK-CAR-003`), so two declarations carrying one name are two identities
// claiming one thing, and the second is refused for the same reason
// `LNK-CAR-006` refuses two children claiming the same tagged frames.
//
// Before version 0.12, the comparison included the carrier kind. Declaring
// the same backing resource once as Ethernet and once as TAP therefore passed
// the uniqueness check. Comparing names alone rejects that duplicate.
func (e *Engine) declareRoot(c *Carrier) (*Carrier, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, r := range e.roots {
		if r.name == c.name {
			return nil, refuse("LNK-CAR-003",
				"a carrier already identifies the backing resource named %s", c.name)
		}
	}
	c.engine = e
	e.roots = append(e.roots, c)
	return c, nil
}

// validateRoot is what both root declarations owe before they are admitted: a
// name, because it is the identity, and a provenance that a root may hold.
func validateRoot(name string, prov Provenance) error {
	if name == "" {
		return refuse("LNK-CAR-015", "a root carrier needs a name; it is its identity")
	}
	switch prov {
	case ProvenancePhysical, ProvenanceVirtual:
		return nil
	case ProvenanceDerived:
		return refuse("LNK-CAR-004", "`derived` is a tag level's provenance; a root declares physical or virtual")
	default:
		return refuse("LNK-CAR-004", "a root declares its provenance: physical or virtual")
	}
}

func (c *Carrier) resourceName() string {
	switch {
	case c.parent != nil:
		return fmt.Sprintf("%s.%d", c.parent.resourceName(), c.vid)
	case c.via != nil:
		// A presented carrier has no name of its own to declare
		// (`LNK-CAR-026`), so what a refusal prints is where it hangs from.
		return fmt.Sprintf("%s presented over %s", c.via.proto, c.via.link.carrier.resourceName())
	default:
		return c.name
	}
}

// DeclareEther declares a root bearing `ether`.
//
// It names no device, no socket and no VNI, and that is `LNK-CAR-018` seen from
// this side: a driver is handed in as a value by [Carrier.Attach], and this
// layer never learns which one arrived.
func (e *Engine) DeclareEther(d EtherDecl) (*Carrier, error) {
	if err := d.validate(); err != nil {
		return nil, err
	}
	if err := validateRoot(d.Name, d.Provenance); err != nil {
		return nil, err
	}
	return e.declareRoot(&Carrier{nature: NatureEther, prov: d.Provenance, name: d.Name,
		mtu: d.MTU, node: d.Node, prio: d.EgressPriority})
}

// DeclareRaw declares a root bearing `raw`: bare network-layer datagrams under
// exactly one selector.
func (e *Engine) DeclareRaw(d RawDecl) (*Carrier, error) {
	if d.MTU <= 0 {
		return nil, refuse("LNK-CAR-013", "mtu must be a positive datagram size, not %d", d.MTU)
	}
	if d.Selector != SelectorIPv4 && d.Selector != SelectorIPv6 && d.Selector != SelectorIP {
		return nil, refuse("LNK-CAR-010", "a raw declaration names exactly one selector: ipv4, ipv6, or ip for a resource whose datagrams each say their version")
	}
	if err := validateRoot(d.Name, d.Provenance); err != nil {
		return nil, err
	}
	return e.declareRoot(&Carrier{nature: NatureRaw, prov: d.Provenance, name: d.Name,
		selector: d.Selector, mtu: d.MTU})
}

// checkVID refuses a VLAN identifier no tagged child may have (`LNK-CAR-006`).
// It is one function because the rule is refused in two places: here, for a
// declaration made in code, and by [ChildVocabulary.Draft], for one an operator
// wrote, where the number may be wider than any vid before it is refused.
func checkVID(v uint64) error {
	if v == 0 || v > 4094 {
		return refuse("LNK-CAR-006", "a tagged child's vid is 1 through 4094, not %d", v)
	}
	return nil
}

// DeclareVLAN separates one tagged broadcast domain out of this carrier's.
func (c *Carrier) DeclareVLAN(d VLANDecl) (*Carrier, error) {
	e := c.engine
	e.mu.Lock()
	defer e.mu.Unlock()

	if !c.declared() {
		return nil, c.withdrawn()
	}
	if c.nature != NatureEther {
		return nil, refuse("LNK-CAR-010", "a tagged child's legal parent is any carrier that bears ether, and %s bears %s",
			c.resourceName(), c.nature)
	}
	if !admittedTPIDs[d.TPID] {
		return nil, refuse("LNK-TAG-003", "tag protocol identifier 0x%04X is not admitted by this version", d.TPID)
	}
	if err := checkVID(uint64(d.VID)); err != nil {
		return nil, err
	}
	if d.EgressPriority != nil && *d.EgressPriority > 7 {
		return nil, refuse("LNK-CAR-012", "egress_priority must be 0 through 7, not %d", *d.EgressPriority)
	}
	if depth := c.tagDepth() + 1; depth > maxWireTagDepth {
		return nil, refuse("LNK-CAR-006", "wire tag depth %d exceeds the maximum of %d", depth, maxWireTagDepth)
	}
	for _, ch := range c.children {
		if ch.tpid == d.TPID && ch.vid == d.VID {
			return nil, refuse("LNK-CAR-006", "%s already has a child keyed (0x%04X, %d)",
				c.resourceName(), d.TPID, d.VID)
		}
	}
	child := &Carrier{engine: e, parent: c, nature: NatureEther, prov: ProvenanceDerived,
		tpid: d.TPID, vid: d.VID, prio: d.EgressPriority}
	// A declaration made while a present resource is known not to carry the
	// required wire size is refused rather than left to fail later
	// (`LNK-CAR-017`).
	if err := child.capabilityRefusal(); err != nil {
		return nil, err
	}
	c.children = append(c.children, child)
	return child, nil
}

// Nature returns the one link nature this carrier admits (`LNK-CAR-010`).
func (c *Carrier) Nature() Nature { return c.nature }

// Role returns whether this carrier creates a pipe or separates a domain out of
// a parent's (`LNK-CAR-005`).
func (c *Carrier) Role() Role {
	switch {
	case c.parent != nil:
		return RoleChild
	case c.via != nil:
		return RolePresented
	default:
		return RoleRoot
	}
}

// Name returns a root's identity. A child has none of its own and reports its
// parent's name with its VID, which is what every refusal in this package
// prints.
func (c *Carrier) Name() string { return c.resourceName() }

// Provenance returns who owns the lifetime of the backing resource, as the
// declaration said (`LNK-CAR-004`). A child's is always `derived`.
func (c *Carrier) Provenance() Provenance { return c.prov }

// Parent returns the carrier this one separates a domain out of, or nil for a
// root.
func (c *Carrier) Parent() *Carrier { return c.parent }

// Children returns the tagged children, in declaration order.
func (c *Carrier) Children() []*Carrier {
	c.engine.mu.Lock()
	defer c.engine.mu.Unlock()
	out := make([]*Carrier, len(c.children))
	copy(out, c.children)
	return out
}

// Key returns a tagged child's (tpid, vid). It is meaningless on a root, which
// reports (0, 0).
func (c *Carrier) Key() (tpid, vid uint16) { return c.tpid, c.vid }

// Attach hands this carrier its backing resource. Replacing one is attaching
// another; the declaration and everything over it survives either way
// (`LNK-CAR-003`).
func (c *Carrier) Attach(r Resource) error {
	c.engine.mu.Lock()
	if !c.declared() {
		defer c.engine.mu.Unlock()
		return c.withdrawn()
	}
	if c.parent != nil {
		c.engine.mu.Unlock()
		return refuse("LNK-CAR-003", "carrier %s is present exactly when its parent is; it has no resource of its own", c.resourceName())
	}
	if r == nil {
		c.engine.mu.Unlock()
		return refuse("LNK-CAR-003", "attaching nothing is not how a resource goes away; use Detach")
	}
	if c.nature == NatureEther {
		if _, ok := r.(EtherResource); !ok {
			c.engine.mu.Unlock()
			return refuse("LNK-CAR-010", "carrier %s bears ether and needs an EtherResource", c.resourceName())
		}
	}
	before := make(map[*Link]Snapshot)
	c.snapshots(before)
	c.res = r
	// A replacement is a different resource and knows nothing of what the last
	// one was asked for, so what the links want is asked again here.
	c.promiscOn, c.promiscErr = false, nil
	c.syncPromiscuous()
	c.engine.queueChanges(before)
	c.engine.mu.Unlock()
	c.engine.flush()
	// A replacement resource may be able to narrow its receive set, and the
	// subscriptions that were in force are still in force (`LNK-BIND-008`).
	return c.engine.refreshGroups(c)
}

// Detach says the backing resource has gone. The carrier declaration and the
// links over it are left intact: a resource that vanished is not a declaration
// that was removed.
func (c *Carrier) Detach() {
	c.engine.mu.Lock()
	before := make(map[*Link]Snapshot)
	c.snapshots(before)
	c.res = nil
	c.promiscOn, c.promiscErr = false, nil
	c.engine.queueChanges(before)
	c.engine.mu.Unlock()
	c.engine.flush()
}

// Remove withdraws the carrier declaration (`LNK-CAR-022`). Withdrawal is the
// only thing that ends a declaration: losing the backing resource does not, and
// this is not losing it -- the resource is neither closed nor detached here,
// because its lifetime is owned outside this layer and the reason this layer
// opens nothing is the reason it closes nothing. In the teardown order of
// lan-engine's teardown order, closing it is the step after this one.
//
// A carrier bearing a link or a derived child is refused rather than cascaded.
// The cascade is the same operation with the announcements hidden inside it:
// every link under the carrier would disappear, every protocol bound to one
// would have to be told and to release under `LNK-LNK-015`, and all of it would
// happen in one call from a caller who had disabled nothing and could not say
// which of those releases finished. Refusing is what makes the tree come apart
// link before carrier and derived before root.
//
// Withdrawing a carrier that is already withdrawn is not a failure. A teardown
// does not fail, and a step whose work is already done has nothing to report.
func (c *Carrier) Remove() error {
	e := c.engine
	e.mu.Lock()
	defer e.mu.Unlock()
	if !c.declared() {
		return nil
	}
	if n := len(c.links); n > 0 {
		return refuse("LNK-CAR-022",
			"carrier %s still bears %d link declaration(s); a link is removed before the carrier under it", c.resourceName(), n)
	}
	if n := len(c.children); n > 0 {
		return refuse("LNK-CAR-022",
			"carrier %s still bears %d derived carrier(s); a tree comes apart derived before root", c.resourceName(), n)
	}
	switch {
	case c.parent != nil:
		c.parent.children = without(c.parent.children, c)
	case c.via != nil:
		// Withdrawing a presented carrier is withdrawing the binding it hangs
		// from, and there is nothing else it could be: the two are one
		// declaration seen from two tiers.
		b := c.via
		kept := e.bindings[b.link][:0]
		for _, existing := range e.bindings[b.link] {
			if existing != b {
				kept = append(kept, existing)
			}
		}
		if len(kept) == 0 {
			delete(e.bindings, b.link)
		} else {
			e.bindings[b.link] = kept
		}
	default:
		e.roots = without(e.roots, c)
	}
	return nil
}

// declared reports whether the carrier declaration still stands, which is
// membership in whatever holds it. Withdrawal spends the identity
// (`LNK-CAR-022`), so a handle to a withdrawn carrier is a handle to nothing
// and everything that would extend the declaration refuses. The engine lock is
// held.
func (c *Carrier) declared() bool {
	if c.via != nil {
		// A presented carrier's declaration is the binding it hangs from, so
		// it stands exactly while that binding does (`LNK-CAR-025`). There is
		// no second membership to keep consistent with it, which is
		// `LNK-CAR-026`'s point about there being no name of its own.
		return c.engine.bound(c.via)
	}
	if c.parent != nil {
		return slices.Contains(c.parent.children, c)
	}
	return slices.Contains(c.engine.roots, c)
}

// withdrawn is the refusal every such extension gives, so that a caller holding
// a spent handle is told which clause it is on the wrong side of rather than
// watching a declaration succeed against nothing. The engine lock is held.
func (c *Carrier) withdrawn() error {
	return refuse("LNK-CAR-022",
		"carrier %s has been withdrawn, and withdrawal spends the identity", c.resourceName())
}

// without returns the slice with one carrier taken out of it, keeping the
// order of the rest, because declaration order is what [Engine.Roots] and
// [Carrier.Children] report.
func without(cs []*Carrier, c *Carrier) []*Carrier {
	kept := cs[:0]
	for _, existing := range cs {
		if existing != c {
			kept = append(kept, existing)
		}
	}
	return kept
}

// Present reports whether the backing resource is there. A child is present
// exactly when its parent is (`LNK-CAR-003`).
func (c *Carrier) Present() bool {
	c.engine.mu.Lock()
	defer c.engine.mu.Unlock()
	return c.present()
}

func (c *Carrier) present() bool {
	if c.via != nil {
		// `LNK-CAR-025`: present exactly when the binding exists and its link
		// is up. Both halves are checked because they are different facts --
		// a removed binding and a down link are the two ways a presentation
		// ends, and only one of them is reversible.
		// A conversing presenter adds the third half: its session holds
		// (`LNK-CAR-035`).
		return c.engine.bound(c.via) && c.via.link.up() && (c.conv == nil || c.held)
	}
	if c.parent != nil {
		return c.parent.present()
	}
	return c.res != nil
}

// root walks to the carrier whose resource actually moves octets. A presented
// carrier's is the root under the binding it hangs from, which is what makes a
// group subscription taken out over a presentation reach a real receive set.
func (c *Carrier) root() *Carrier {
	for {
		switch {
		case c.parent != nil:
			c = c.parent
		case c.via != nil:
			c = c.via.link.carrier
		default:
			return c
		}
	}
}

// MTU returns the carrier's service-data-unit budget. A `vlan` child's is its
// parent's, because the membership tag is inserted before the length/type field
// and does not consume the budget (`LNK-CAR-013`).
func (c *Carrier) MTU() int {
	c.engine.mu.Lock()
	defer c.engine.mu.Unlock()
	return c.mtu_()
}

func (c *Carrier) mtu_() int {
	if c.conv != nil {
		// `LNK-CAR-035`: what the session agreed, and never more than the
		// ceiling below less what the presenter adds.
		n := c.via.link.ceiling() - c.hdr
		if c.stated < n {
			n = c.stated
		}
		if n < 0 {
			return 0
		}
		return n
	}
	if c.via != nil {
		// `LNK-CAR-026`: the ceiling below, less the presenter's own header.
		// This layer performs the subtraction and does not know what the
		// octets subtracted are for, which is the arrangement `LNK-FRAME-006`
		// arrived at in 0.13 and this repeats one tier up.
		n := c.via.link.ceiling() - c.pres.HeaderLen()
		if n < 0 {
			return 0
		}
		return n
	}
	if c.parent != nil {
		return c.parent.mtu_()
	}
	return c.mtu
}

// NodeAddress returns the carrier's effective node address and whether it has
// one. A declared address is authoritative and a resource-reported one is never
// silently substituted for it; where none was declared, the resource must
// provide one before an ether link over this carrier can be up. A `vlan`
// child's is its parent's, and a `raw` carrier has none (`LNK-CAR-014`).
func (c *Carrier) NodeAddress() (NodeAddr, bool) {
	c.engine.mu.Lock()
	defer c.engine.mu.Unlock()
	return c.nodeAddress()
}

func (c *Carrier) nodeAddress() (NodeAddr, bool) {
	if c.conv != nil {
		// A conversing presenter's carrier bears raw, and raw has no address
		// (`LNK-CAR-014`, `LNK-CAR-035`).
		return NodeAddr{}, false
	}
	if c.via != nil {
		// A presented carrier is in the broadcast domain of the link it was
		// presented from and has no address of its own (`LNK-CAR-014`).
		return c.via.link.carrier.nodeAddress()
	}
	if c.nature != NatureEther {
		return NodeAddr{}, false
	}
	if c.parent != nil {
		return c.parent.nodeAddress()
	}
	if c.node != nil {
		return *c.node, true
	}
	if er, ok := c.res.(EtherResource); ok {
		return er.NodeAddress()
	}
	return NodeAddr{}, false
}

// EgressPriority returns the carrier's configured priority, if it has one.
func (c *Carrier) EgressPriority() (uint8, bool) {
	if c.prio == nil {
		return 0, false
	}
	return *c.prio, true
}

// promiscWanted is the disjunction `LNK-LNK-017` describes: the resource under
// a root is asked for a broader receive set while any link in that root's
// subtree wants one. No carrier stores a copy of it -- it is recomputed from
// the links, because a stored copy is a second place for the answer to be
// wrong. The engine lock is held.
func (c *Carrier) promiscWanted() bool {
	for _, l := range c.links {
		if l.promisc && l.enabled {
			return true
		}
	}
	for _, ch := range c.children {
		if ch.promiscWanted() {
			return true
		}
	}
	return false
}

// syncPromiscuous asks the backing resource to widen or narrow its receive set
// if what the links want has changed (`LNK-CAR-024`). It is called on the
// transitions and never on the path of a frame. The engine lock is held.
//
// The two directions are deliberately not symmetric. A failure to widen is
// recorded, and the link that asked stays down under [Link.up]; a failure to
// narrow is discarded, because the resource then stays wider than it needs to
// be and that is always safe -- what this engine accepts is `LNK-DEL-002`'s and
// never the resource's. Errors here are possible in one direction only, and
// that is by construction rather than by luck.
func (c *Carrier) syncPromiscuous() {
	r := c.root()
	want := r.promiscWanted()

	er, ok := r.res.(EtherResource)
	if !ok {
		// Nothing to ask. An absent resource keeps its links down anyway, and
		// a replacement is asked when it is attached.
		r.promiscOn, r.promiscErr = false, nil
		return
	}
	if want == r.promiscOn && r.promiscErr == nil {
		return
	}
	if !want && !r.promiscOn {
		r.promiscErr = nil
		return
	}
	if err := er.SetPromiscuous(want); err != nil {
		if want {
			r.promiscOn, r.promiscErr = false, err
		}
		return
	}
	r.promiscOn, r.promiscErr = want, nil
}

// PromiscuousRefusal reports why the backing resource would not widen its
// receive set, or nil. It is a root's answer and every promiscuous link under
// it is down for that one reason.
func (c *Carrier) PromiscuousRefusal() error {
	c.engine.mu.Lock()
	defer c.engine.mu.Unlock()
	return c.root().promiscErr
}

// TagDepth is the number of admitted tag headers a frame on this carrier
// carries: zero on a root, one per `vlan` ancestor including itself.
func (c *Carrier) TagDepth() int {
	c.engine.mu.Lock()
	defer c.engine.mu.Unlock()
	return c.tagDepth()
}

func (c *Carrier) tagDepth() int {
	n := 0
	for x := c; x != nil; x = x.parent {
		if x.parent != nil {
			n++
		}
	}
	return n
}

// Shape is the derived description of a carrier's place in the tree
// (`LNK-CAR-008`). These names have no independent state and no
// packet-processing rule may depend on a configured mode field, which is why
// there is no setter for one.
type Shape uint8

const (
	// ShapeEmpty: neither direct ether links nor tagged children yet. It is
	// none of the three names rather than a fourth mode.
	ShapeEmpty Shape = iota
	ShapeAccessOnly
	ShapeTrunkOnly
	ShapeHybrid
)

func (s Shape) String() string {
	switch s {
	case ShapeAccessOnly:
		return "access-only"
	case ShapeTrunkOnly:
		return "trunk-only"
	case ShapeHybrid:
		return "hybrid"
	default:
		return "empty"
	}
}

// Shape derives access-only, trunk-only or hybrid from the actual tree.
func (c *Carrier) Shape() Shape {
	c.engine.mu.Lock()
	defer c.engine.mu.Unlock()
	direct := false
	for _, l := range c.links {
		if l.nature == NatureEther {
			direct = true
			break
		}
	}
	tagged := len(c.children) > 0
	switch {
	case direct && tagged:
		return ShapeHybrid
	case direct:
		return ShapeAccessOnly
	case tagged:
		return ShapeTrunkOnly
	default:
		return ShapeEmpty
	}
}

// requiredWireFrame is the largest frame this carrier's links must be able to
// put on the wire: the Ethernet header, one tag header per tag level, and the
// service-data-unit budget.
// LargestWireFrame reports the largest wire frame any link at or below this
// carrier can admit: this layer's header, the deepest tag path declared under
// it, and the MTU that budget is measured against (`LNK-CAR-017`).
//
// It is exported because whoever reads the backing resource has to size a
// buffer with it, and this is the one number such a reader must not work out
// for itself. It is the same arithmetic that decides which declarations a
// resource is capable of carrying, and a second copy of it outside this layer
// is a copy that disagrees quietly about a tag level -- which is a receive
// buffer one tag too small and a frame silently truncated into a well-formed
// short one.
func (c *Carrier) LargestWireFrame() int {
	c.engine.mu.Lock()
	defer c.engine.mu.Unlock()
	return c.largestWireFrame()
}

// largestWireFrame is that maximum over the subtree, because a tagged child's
// frames arrive through its root and are read into the root's buffer. The
// engine lock is held.
func (c *Carrier) largestWireFrame() int {
	max := c.requiredWireFrame()
	for _, ch := range c.children {
		if n := ch.largestWireFrame(); n > max {
			max = n
		}
	}
	return max
}

func (c *Carrier) requiredWireFrame() int {
	return etherHeaderLen + tagLen*c.tagDepth() + c.mtu_()
}

// capabilityRefusal reports the error `LNK-CAR-017` requires when a declaration
// is made while a present resource is known not to carry the required wire
// size. A resource that is absent, or whose capability is not yet knowable,
// refuses nothing -- the declaration may stand and the links stay down.
func (c *Carrier) capabilityRefusal() error {
	if c.nature != NatureEther {
		return nil
	}
	max, known := c.wireCapability()
	if !known {
		return nil
	}
	if need := c.requiredWireFrame(); max < need {
		return refuse("LNK-CAR-017",
			"the present resource carries %d octets and this declaration requires %d", max, need)
	}
	return nil
}

// wireCapability reports what the attached resource can carry, and whether that
// is knowable. An absent resource is not knowable.
func (c *Carrier) wireCapability() (int, bool) {
	r := c.root()
	if r.res == nil {
		return 0, false
	}
	er, ok := r.res.(EtherResource)
	if !ok {
		return 0, false
	}
	return er.MaxWireFrame()
}
