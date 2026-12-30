// SPDX-License-Identifier: LGPL-3.0-or-later

package lsl

import (
	"strconv"
	"strings"
)

// A deployment states three kinds of thing about this layer, and there are
// three vocabularies below because of it: a root carrier, a tagged child, and a
// link. One vocabulary is one **thing's** statement of the keys it accepts, so
// a vocabulary that had to say which carrier a line was about would be the
// vocabulary of many things at once.
//
// Until version 0.19 there was one vocabulary and it did exactly that: its keys
// read `carrier/*/mtu` and `carrier/*/link/*/promiscuous`, with a `*` inside
// them standing for a name an operator chooses. That `*` was doing the work a
// mount does. It named the thing a line was about, which is the business of
// whoever hangs this vocabulary somewhere -- the deployment writes the words
// `lan carrier office`, and the layer never chose any of them -- and a
// vocabulary that names its own things cannot be handed a value, because
// nothing in the line says which of its things the value belongs to. Splitting
// the list is what makes `LNK-CAR-028` implementable at all.
//
// The tree these hang in is this layer's and not a deployment's, so the paths
// are published here rather than written out by whoever mounts them: the depth
// is bounded by `LNK-CAR-006` at two wire tag levels, and a deployment counting
// to two in its own wiring would be the second copy of that bound, to be found
// still saying two on the day this document says three.
const RootMount = "carrier/*"

// ChildMounts are where a tagged child's keys hang: one path per tag level
// `LNK-CAR-006` admits, each inside the one above it.
func ChildMounts() []string {
	var out []string
	at := RootMount
	for depth := 1; depth <= maxWireTagDepth; depth++ {
		at += "/child/*/*"
		out = append(out, at)
	}
	return out
}

// LinkMounts are where a link's keys hang: one path under every carrier, root
// and child alike, since a carrier bears links at every depth (`LNK-LNK-001`).
func LinkMounts() []string {
	out := []string{RootMount + "/link/*"}
	for _, at := range ChildMounts() {
		out = append(out, at+"/link/*")
	}
	return out
}

// StationMounts are where a station's keys hang: one path under every carrier
// that can bear `ether`, root and child alike (`LNK-CAR-031`). A station on a
// carrier bearing `raw` has a mount and is refused when it is declared, because
// the nature is a value of the carrier and not of the path.
func StationMounts() []string {
	out := []string{RootMount + "/station/*"}
	for _, at := range ChildMounts() {
		out = append(out, at+"/station/*")
	}
	return out
}

// RootVocabulary is what a deployment may state about one **root** carrier: a
// carrier declared at the top of the tree, which is what makes it a root
// (`LNK-CAR-005`).
//
// A key is here exactly when this layer is the party that refuses a value for
// it. For most of them the refusal is already a clause and already code --
// `LNK-CAR-013` for `mtu`, `LNK-CAR-012` for `egress_priority`, `LNK-CAR-004`
// for `provenance`. For the rest it is the reading of the value: whether a word
// is a nature, whether six octets are a node address. Nobody else may read
// those, so nobody else could refuse one.
//
// **Role is not a key.** `LNK-CAR-010` describes a carrier by its nature and
// its role, and the role is where the carrier was declared: at the top it is a
// root, under `child` it is a child, and a presented carrier is declared by its
// presenter and never by an operator (`LNK-CAR-025`). Stating it as well would
// be the place in the tree written a second time.
//
// **A root is named by its name and nothing else is.** `LNK-CAR-003` and
// `LNK-CAR-015` make the name the whole of a root's identity, and it is the
// name the mount carries rather than a key: it is handed to [RootVocabulary.Draft].
//
// A presented carrier states nothing at all. `LNK-CAR-026` derives every
// property it has and its presenter declares it, so there is no vocabulary for
// one and no mount it could hang at.
//
// It is a type with no fields, and every type in its two methods is the
// standard library's, so an interface a deployment declares for it is satisfied
// structurally and this package imports nothing of whoever configures it.
type RootVocabulary struct{}

// Keys returns every key a deployment may state about one root carrier.
//
// What each key accepts, and the clause that refuses a value of it:
//
//	nature           ether or raw (`LNK-CAR-010`); sdu is presented and never
//	                 declared (`LNK-CAR-025`)
//	provenance       physical or virtual (`LNK-CAR-004`)
//	resource         a name this layer does not resolve (`LNK-CAR-028`)
//	mtu              a positive budget (`LNK-CAR-013`)
//	node_address     six octets in hexadecimal (`LNK-CAR-014`)
//	selector         ipv4, ipv6 or ip, on a raw root only (`LNK-CAR-010`)
//	egress_priority  0 through 7, on an ether root only (`LNK-CAR-012`)
//	mark             a name of a mark this layer does not resolve (`LNK-CAR-028`)
func (RootVocabulary) Keys() []string {
	return []string{
		"nature",
		"provenance",
		"resource",
		"mtu",
		"node_address",
		"selector",
		"egress_priority",
		"mark",
	}
}

// Draft makes the thing one root's stated values are handed to. The name is the
// root's identity (`LNK-CAR-015`) and it arrives from the mount, because it is
// the deployment that chose it and no key of this layer's could.
func (RootVocabulary) Draft(name string) *RootDraft { return &RootDraft{name: name} }

// A RootDraft is one root carrier being stated, in the words an operator wrote
// (`LNK-CAR-028`).
//
// It refuses a word it cannot read, one word at a time, so that the refusal
// reaches the line the word was written on. What it cannot refuse one word at a
// time is a combination -- a selector on a carrier bearing `ether`, a node
// address on one bearing `raw` -- because the keys arrive in whatever order
// they were written and the nature may be the last of them. Those are refused
// by [RootDraft.Declare], which is the first moment the whole of a declaration
// exists.
type RootDraft struct {
	name string

	nature Nature
	prov   Provenance

	resource string
	haveRes  bool

	mtu int

	node     *NodeAddr
	selector RawSelector
	prio     *uint8

	mark     string
	haveMark bool
}

// State reads one key's words.
func (d *RootDraft) State(key string, value []string) error {
	switch key {
	case "nature":
		w, err := word("LNK-CAR-010", key, value)
		if err != nil {
			return err
		}
		switch w {
		case "ether":
			d.nature = NatureEther
		case "raw":
			d.nature = NatureRaw
		case "sdu":
			return refuse("LNK-CAR-025", "`sdu` is presented by a protocol engine and is never declared; nothing an operator writes brings one into existence")
		default:
			return refuse("LNK-CAR-010", "a carrier bears `ether` or `raw`, and %q is neither", w)
		}
		return nil

	case "provenance":
		w, err := word("LNK-CAR-004", key, value)
		if err != nil {
			return err
		}
		switch w {
		case "physical":
			d.prov = ProvenancePhysical
		case "virtual":
			d.prov = ProvenanceVirtual
		case "derived":
			return refuse("LNK-CAR-004", "`derived` is a tag level's provenance; a root declares physical or virtual")
		case "presented":
			return refuse("LNK-CAR-025", "`presented` belongs to a carrier a protocol engine presents, which no declaration reaches")
		default:
			return refuse("LNK-CAR-004", "a root declares its provenance: physical or virtual, and %q is neither", w)
		}
		return nil

	case "resource":
		// The one word here this layer reads and does not use. It names
		// something this layer does not own (`LNK-CAR-018`), whoever assembles
		// the deployment resolves it, and what arrives here is the resource
		// itself through [Carrier.Attach]. So the only thing refusable about it
		// is that there is one of it, and `LNK-CAR-015` forbids the rest.
		w, err := word("LNK-CAR-028", key, value)
		if err != nil {
			return err
		}
		d.resource, d.haveRes = w, true
		return nil

	case "mtu":
		w, err := word("LNK-CAR-013", key, value)
		if err != nil {
			return err
		}
		n, err := strconv.Atoi(w)
		if err != nil || n <= 0 {
			return refuse("LNK-CAR-013", "mtu is a positive count of octets a link may use, and %q is not one", w)
		}
		d.mtu = n
		return nil

	case "node_address":
		w, err := word("LNK-CAR-014", key, value)
		if err != nil {
			return err
		}
		a, err := ParseNodeAddr(w)
		if err != nil {
			return err
		}
		d.node = &a
		return nil

	case "selector":
		w, err := word("LNK-CAR-010", key, value)
		if err != nil {
			return err
		}
		switch w {
		case "ipv4":
			d.selector = SelectorIPv4
		case "ipv6":
			d.selector = SelectorIPv6
		case "ip":
			d.selector = SelectorIP
		default:
			return refuse("LNK-CAR-010", "a raw declaration names ipv4, ipv6 or ip, and %q is none of them", w)
		}
		return nil

	case "egress_priority":
		p, err := priority(value)
		if err != nil {
			return err
		}
		d.prio = &p
		return nil

	case "mark":
		w, err := markName(value)
		if err != nil {
			return err
		}
		d.mark, d.haveMark = w, true
		return nil
	}
	return unknown("a root carrier", key, RootVocabulary{}.Keys())
}

// Mark is the word written under `mark`, for whoever resolves it to a number
// and hands that to [Carrier.SetMark]. This layer never resolves it: a mark's
// meaning is its declarer's (`LNK-CAR-030`), and so is its name.
func (d *RootDraft) Mark() (string, bool) { return d.mark, d.haveMark }

// Resource is the word written under `resource`, for whoever resolves it. This
// layer never does: it is a reference to a thing outside this document
// (`LNK-CAR-018`), and what this layer is handed is the resource and not the
// name of one.
func (d *RootDraft) Resource() (string, bool) { return d.resource, d.haveRes }

// Declare makes the carrier this draft read.
//
// Everything refused here is refused because it is a statement about the whole
// declaration rather than about one word: a nature that was never stated, and
// the two attributes whose legality depends on which nature it was.
func (d *RootDraft) Declare(e *Engine) (*Carrier, error) {
	switch d.nature {
	case NatureEther:
		decl, err := d.EtherDecl()
		if err != nil {
			return nil, err
		}
		return e.DeclareEther(decl)
	case NatureRaw:
		decl, err := d.RawDecl()
		if err != nil {
			return nil, err
		}
		return e.DeclareRaw(decl)
	}
	return nil, d.natureless()
}

// Nature is what the carrier was stated to bear, and zero where no nature was
// stated. It is how whoever assembles a deployment learns which of
// [RootDraft.EtherDecl] and [RootDraft.RawDecl] to ask for.
func (d *RootDraft) Nature() Nature { return d.nature }

// EtherDecl is the declaration this draft read, as a value, for a carrier
// bearing `ether`: the same declaration [RootDraft.Declare] makes, refused for
// the same reasons, for whoever declares it later or somewhere else.
//
// A deployment that holds its declarations before any engine exists needs
// them as values -- the MTU of a root is also the MTU of the pipe behind it,
// and whoever makes the pipe must read it off the carrier rather than have it
// written twice. Every word in it was read here (`LNK-CAR-028`); what is handed
// out is what this layer read, never the operator's word.
func (d *RootDraft) EtherDecl() (EtherDecl, error) {
	if d.nature != NatureEther {
		return EtherDecl{}, d.notNature(NatureEther)
	}
	if d.selector != 0 {
		return EtherDecl{}, refuse("LNK-CAR-010", "a selector belongs to a `raw` declaration; carrier %s bears ether and its links carry an EtherType each", d.name)
	}
	return EtherDecl{
		EtherAttrs: EtherAttrs{MTU: d.mtu, Node: d.node, EgressPriority: d.prio},
		Name:       d.name,
		Provenance: d.prov,
	}, nil
}

// RawDecl is [RootDraft.EtherDecl] for a carrier bearing `raw`.
func (d *RootDraft) RawDecl() (RawDecl, error) {
	if d.nature != NatureRaw {
		return RawDecl{}, d.notNature(NatureRaw)
	}
	if d.node != nil {
		return RawDecl{}, refuse("LNK-CAR-014", "carrier %s bears raw, and a raw carrier has no link-layer node address to declare", d.name)
	}
	if d.prio != nil {
		return RawDecl{}, refuse("LNK-CAR-012", "an egress priority is a field of a tag, and a raw carrier bears none")
	}
	return RawDecl{
		Name:       d.name,
		Provenance: d.prov,
		MTU:        d.mtu,
		Selector:   d.selector,
	}, nil
}

func (d *RootDraft) natureless() error {
	return refuse("LNK-CAR-010", "carrier %s states no nature, and what a carrier bears is not a thing this layer may assume", d.name)
}

func (d *RootDraft) notNature(want Nature) error {
	if d.nature == 0 {
		return d.natureless()
	}
	return refuse("LNK-CAR-010", "carrier %s bears %s, not %s", d.name, d.nature, want)
}

// ChildVocabulary is what a deployment may state about one **tagged child**: a
// broadcast domain separated out of its parent's by a tag (`LNK-CAR-005`).
//
// It states one key, and the six it does not state are the point of it. A child
// has no `nature`, `provenance`, `resource`, `mtu`, `node_address` or
// `selector`: the role table of `LNK-CAR-010` and clauses `LNK-CAR-013` and
// `LNK-CAR-014` derive every one of them from its parent, and a key that
// offered one would offer an operator a way to disagree with the derivation.
// The keys are absent rather than refused, which is the stronger of the two
// answers -- a refusal still admits the question.
//
// It has no name either. Its identity is the pair `(tpid, vid)` under its
// parent (`LNK-CAR-006`), so the mount carries two words where a root's carries
// one, and a name as well would be a second identity for the same child.
type ChildVocabulary struct{}

// Keys returns the two keys a tagged child has.
//
//	egress_priority  0 through 7 (`LNK-CAR-012`)
//	mark             a name of a mark this layer does not resolve (`LNK-CAR-028`)
//
// A child's mark is its own and is not inherited from its parent
// (`LNK-CAR-031`), which is why a child states one.
func (ChildVocabulary) Keys() []string { return []string{"egress_priority", "mark"} }

// Draft makes the thing one child's stated values are handed to, from the two
// words that name it, and refuses either word it cannot read.
//
// Neither is a name this layer may leave unread (`LNK-CAR-028`): `802.1Q` is a
// tag protocol identifier and `802.1X` is not, `10` is a VLAN identifier and
// `4097` is not, and there is nobody else who could say so. They are read here
// rather than when the child is declared because a word is refused where it was
// written, and a draft is made where its name was. What the two words cannot
// say on their own -- whether the parent bears `ether`, whether a third tag is
// one too many, whether a sibling already has this key -- is a statement about
// the child and its parent together, and [ChildDraft.Declare] refuses it.
func (ChildVocabulary) Draft(tpid, vid string) (*ChildDraft, error) {
	t, err := ParseTagProtocol(tpid)
	if err != nil {
		return nil, err
	}
	v, err := strconv.ParseUint(vid, 10, 16)
	if err != nil {
		return nil, refuse("LNK-CAR-006", "a VLAN identifier is a decimal number, and %q is not one", vid)
	}
	if err := checkVID(v); err != nil {
		return nil, err
	}
	return &ChildDraft{tpid: t, vid: uint16(v)}, nil
}

// A ChildDraft is one tagged child being stated.
type ChildDraft struct {
	tpid uint16
	vid  uint16
	prio *uint8

	mark     string
	haveMark bool
}

// State reads one key's words.
func (d *ChildDraft) State(key string, value []string) error {
	switch key {
	case "egress_priority":
		p, err := priority(value)
		if err != nil {
			return err
		}
		d.prio = &p
		return nil
	case "mark":
		w, err := markName(value)
		if err != nil {
			return err
		}
		d.mark, d.haveMark = w, true
		return nil
	}
	return unknown("a tagged child", key, ChildVocabulary{}.Keys())
}

// Mark is the word written under `mark`, for whoever resolves it.
func (d *ChildDraft) Mark() (string, bool) { return d.mark, d.haveMark }

// tagProtocols is how an operator writes each admitted tag protocol identifier
// (`LNK-TAG-003`): the name of the standard that assigned it where one did, and
// the number where none did.
//
// The asymmetry is the standards' and not this layer's. `0x8100` is IEEE
// 802.1Q and `0x88A8` is 802.1ad, the tag type that standard later folded back
// in as the S-TAG; the other two are what some equipment shipped before the
// question was settled, and there is no name to use because nobody gave them
// one.
var tagProtocols = []struct {
	word string
	tpid uint16
}{
	{"802.1Q", 0x8100},
	{"802.1ad", 0x88A8},
	{"0x9100", 0x9100},
	{"0x9200", 0x9200},
}

// ParseTagProtocol reads the word an operator writes for a tag protocol
// identifier.
//
// There is one spelling of each, which is why the two with names do not also
// take their numbers. A layer that took both would report one of them, and an
// operator would find their own file rewritten by a program that was only being
// helpful — and the whole reason this value is a word rather than a number is
// that a number a standard assigned is a name written in figures, which nobody
// chose and everybody can mistype.
func ParseTagProtocol(word string) (uint16, error) {
	for _, t := range tagProtocols {
		if t.word == word {
			return t.tpid, nil
		}
	}
	var admitted []string
	for _, t := range tagProtocols {
		admitted = append(admitted, t.word)
	}
	return 0, refuse("LNK-TAG-003", "a tag protocol identifier is written %s, and %q is none of them", strings.Join(admitted, ", "), word)
}

// TagProtocolWord writes a tag protocol identifier back the way an operator
// wrote it. It is here beside the reading because a spelling that cannot be
// written back is half a spelling: a configuration reported in one form and
// accepted only in another is a rendering that does not read back.
func TagProtocolWord(tpid uint16) (string, bool) {
	for _, t := range tagProtocols {
		if t.tpid == tpid {
			return t.word, true
		}
	}
	return "", false
}

// Declare separates this child out of the carrier above it.
func (d *ChildDraft) Declare(parent *Carrier) (*Carrier, error) {
	return parent.DeclareVLAN(d.VLANDecl())
}

// VLANDecl is the declaration this draft read, as a value, for whoever
// declares it later (see [RootDraft.EtherDecl]).
func (d *ChildDraft) VLANDecl() VLANDecl {
	return VLANDecl{TPID: d.tpid, VID: d.vid, EgressPriority: d.prio}
}

// LinkVocabulary is what a deployment may state about one **link**: the thing a
// protocol binds to (`LNK-LNK-001`).
//
// A link is named by its key within its carrier (`LNK-LNK-006`): an
// encapsulation's name for a link over a carrier bearing `ether`, and `raw` for
// the one link a `raw` carrier bears (`LNK-LNK-004`). That key is the mount's,
// like every other name, which is why neither of the two keys below is it.
type LinkVocabulary struct{}

// Keys returns the two switches a link has.
//
//	enabled          a link's administrative state (`LNK-LNK-003`)
//	promiscuous      an ether link's reception (`LNK-LNK-017`)
func (LinkVocabulary) Keys() []string { return []string{"enabled", "promiscuous"} }

// Draft makes the thing one link's stated values are handed to, from the word
// that names it, and refuses that word if it names no link.
//
// A link is named `raw` or by an encapsulation (`LNK-LNK-004`, `LNK-LNK-006`),
// and a word that is neither names nothing this layer could declare over any
// carrier, so it is refused where it was written (`LNK-CAR-028`). Which of the
// two a carrier takes is its nature's answer, and the nature is a value of the
// carrier and not of this word: [LinkDraft.Declare] refuses `raw` over `ether`
// and an encapsulation over `raw`.
func (LinkVocabulary) Draft(key string) (*LinkDraft, error) {
	if key == NatureRaw.String() {
		return &LinkDraft{raw: true}, nil
	}
	for _, e := range Encapsulations() {
		if e.String() == key {
			return &LinkDraft{encap: e}, nil
		}
	}
	return nil, refuse("LNK-LNK-006", "a link is named %s or by its encapsulation, and %q is none of %s",
		NatureRaw, key, strings.Join(encapsulationNames(), ", "))
}

// A LinkDraft is one link being stated.
type LinkDraft struct {
	raw   bool
	encap Encapsulation

	enabled     bool
	haveEnabled bool
	promisc     bool
	havePromisc bool
}

// State reads one key's words.
func (d *LinkDraft) State(key string, value []string) error {
	switch key {
	case "enabled":
		b, err := boolean("LNK-LNK-003", key, value)
		if err != nil {
			return err
		}
		d.enabled, d.haveEnabled = b, true
		return nil
	case "promiscuous":
		b, err := boolean("LNK-LNK-017", key, value)
		if err != nil {
			return err
		}
		d.promisc, d.havePromisc = b, true
		return nil
	}
	return unknown("a link", key, LinkVocabulary{}.Keys())
}

// Raw reports whether this is the one link of a carrier bearing `raw`, and
// Encapsulation which encapsulation it is otherwise (`LNK-LNK-006`).
func (d *LinkDraft) Raw() bool { return d.raw }

// Encapsulation is the link's key over a carrier bearing `ether`, and zero for
// the link of one bearing `raw`.
func (d *LinkDraft) Encapsulation() Encapsulation { return d.encap }

// Enabled is the link's administrative state as declared: enabled unless
// `enabled false` was stated (`LNK-LNK-003`), for the reason
// [LinkDraft.Declare] gives.
func (d *LinkDraft) Enabled() bool { return !d.haveEnabled || d.enabled }

// Promiscuous is the reception that was stated, and whether one was. A link
// bearing `raw` refuses one when it is declared (`LNK-LNK-017`).
func (d *LinkDraft) Promiscuous() (on, stated bool) { return d.promisc, d.havePromisc }

// Over refuses this link under that root, or under a child of it, for every
// reason [LinkDraft.Declare] would, before any carrier exists: a raw link over a
// carrier bearing `ether`, an encapsulation over one bearing `raw`, and a
// reception stated for the link of a `raw` carrier. A deployment that holds its
// declarations as values asks this where it would otherwise have declared.
//
// It takes the root's draft and not a nature, because no entry point of this
// layer takes a nature a caller could name (`LNK-CAR-018`); a child bears what
// its root bears.
func (d *LinkDraft) Over(root *RootDraft) error {
	n := root.nature
	if n == 0 {
		return root.natureless()
	}
	switch {
	case d.raw && n != NatureRaw:
		return refuse("LNK-CAR-010", "a carrier bearing %s cannot bear a raw link", n)
	case !d.raw && n != NatureEther:
		return refuse("LNK-CAR-010", "a carrier bearing %s cannot bear an ether link", n)
	case d.raw && d.havePromisc:
		return refuse("LNK-LNK-017", "promiscuous reception is an ether link's; a raw link has no destination address to widen the acceptance of")
	}
	return nil
}

// Declare declares this link over the carrier it was written under, and puts it
// in the state that was stated for it.
//
// A link stated with no `enabled` is enabled, because a link is enabled or
// disabled **by declaration** (`LNK-LNK-003`) and declaring it is what an
// operator did by writing it down. What `enabled false` buys is a link that
// exists, holds its identity and carries nothing: the shape a deployment wants
// when a carrier is being prepared rather than used. Enabled is still not up —
// up is derived, and the four conditions of that clause decide it.
func (d *LinkDraft) Declare(c *Carrier) (*Link, error) {
	var l *Link
	if d.raw {
		if d.havePromisc {
			return nil, refuse("LNK-LNK-017", "promiscuous reception is an ether link's; a raw link has no destination address to widen the acceptance of")
		}
		raw, err := c.DeclareRawLink()
		if err != nil {
			return nil, err
		}
		l = &raw.Link
	} else {
		ether, err := c.DeclareEtherLink(d.encap)
		if err != nil {
			return nil, err
		}
		if d.havePromisc {
			if err := ether.SetPromiscuous(d.promisc); err != nil {
				return nil, err
			}
		}
		l = &ether.Link
	}
	if d.haveEnabled && !d.enabled {
		l.Disable()
	}
	return l, nil
}

// StationVocabulary is what a deployment may state about one **station** of a
// carrier: the node address units come from, and the mark they are delivered
// with in place of the carrier's (`LNK-CAR-031`).
//
// A station is named by its node address, which is the mount's word and is read
// here like any other node address (`LNK-CAR-028`). What that makes a mark by
// station is a classification and not an authentication: a node address is
// whatever the sender wrote.
type StationVocabulary struct{}

// Keys returns the one key a station has.
//
//	mark             a name of a mark this layer does not resolve (`LNK-CAR-028`)
func (StationVocabulary) Keys() []string { return []string{"mark"} }

// Draft makes the thing one station's stated values are handed to, and refuses
// a name that is not a node address.
func (StationVocabulary) Draft(name string) (*StationDraft, error) {
	a, err := ParseNodeAddr(name)
	if err != nil {
		return nil, err
	}
	return &StationDraft{station: a}, nil
}

// A StationDraft is one station being stated.
type StationDraft struct {
	station  NodeAddr
	mark     string
	haveMark bool
}

// State reads one key's words.
func (d *StationDraft) State(key string, value []string) error {
	if key == "mark" {
		w, err := markName(value)
		if err != nil {
			return err
		}
		d.mark, d.haveMark = w, true
		return nil
	}
	return unknown("a station", key, StationVocabulary{}.Keys())
}

// Station is the node address that names this station.
func (d *StationDraft) Station() NodeAddr { return d.station }

// Mark is the word written under `mark`, for whoever resolves it.
func (d *StationDraft) Mark() (string, bool) { return d.mark, d.haveMark }

// markName is the whole of what this layer reads of a mark's name: that it is
// one word. The name is resolved by whoever assembles the deployment, and what
// reaches this layer is the number (`LNK-CAR-028`).
func markName(value []string) (string, error) {
	return word("LNK-CAR-028", "mark", value)
}

func encapsulationNames() []string {
	var out []string
	for _, e := range Encapsulations() {
		out = append(out, e.String())
	}
	return out
}

// ParseNodeAddr reads a node address as `LNK-CAR-028` writes one: six octets in
// hexadecimal separated by colons, in either case.
//
// The two spellings it refuses are the two a reader will try. IEEE writes the
// same address `52-54-00-12-34-56` and the console this family's grammar comes
// from writes it `5254.0012.3456`; a layer that took all three would report one
// of them, and an operator would find their own file rewritten by a program
// that was only being helpful.
func ParseNodeAddr(s string) (NodeAddr, error) {
	var a NodeAddr
	parts := strings.Split(s, ":")
	if len(parts) != len(a) {
		return a, refuse("LNK-CAR-014", "a node address is six octets in hexadecimal separated by colons, like 52:54:00:12:34:56, and %q is not one", s)
	}
	for i, p := range parts {
		if len(p) != 2 {
			return a, refuse("LNK-CAR-014", "each octet of a node address is two hexadecimal digits, and %q is not", p)
		}
		b, err := strconv.ParseUint(p, 16, 8)
		if err != nil {
			return a, refuse("LNK-CAR-014", "%q is not a hexadecimal octet", p)
		}
		a[i] = byte(b)
	}
	return a, nil
}

// word is the one thing every key has in common: a value of it is one word.
// Which clause says so is the key's own, because a refusal that named a general
// rule about arity would send its reader looking for a clause about arity.
func word(clause, key string, value []string) (string, error) {
	if len(value) != 1 {
		return "", refuse(clause, "%s is stated by one word, and %q is %d", key, strings.Join(value, " "), len(value))
	}
	return value[0], nil
}

func priority(value []string) (uint8, error) {
	w, err := word("LNK-CAR-012", "egress_priority", value)
	if err != nil {
		return 0, err
	}
	p, err := strconv.Atoi(w)
	if err != nil || p < 0 || p > 7 {
		return 0, refuse("LNK-CAR-012", "an egress priority is 0 through 7, and %q is not", w)
	}
	return uint8(p), nil
}

func boolean(clause, key string, value []string) (bool, error) {
	w, err := word(clause, key, value)
	if err != nil {
		return false, err
	}
	switch w {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, refuse(clause, "%s is true or false, and %q is neither; a surface that also took yes, on and 1 would report one of the four to an operator who wrote another", key, w)
}

// unknown refuses a key no vocabulary of this layer states. The list is closed
// and is printed, because a key list is the whole of what a vocabulary says
// exists and a refusal that withheld it would send its reader to this file.
func unknown(thing, key string, keys []string) error {
	return refuse("LNK-CAR-028", "%q is not a key of %s; the list is closed and is %s", key, thing, strings.Join(keys, ", "))
}
