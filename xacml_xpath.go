package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/beevik/etree"
)

// AttributeSelector (XACML 3.0 §5.30): an XPath expression evaluated over
// the <Content> of a request category. idpdbg evaluates the subset of
// XPath that policies use in practice, and refuses the rest rather than
// guessing:
//
//	path      := ["/" | "//"] step (("/" | "//") step)*
//	step      := name | "*" | "@" name | "text()" | "." | ".." , each name
//	             optionally prefix:local, followed by predicates
//	predicate := "[" (integer | "@" name "=" literal | name "=" literal |
//	             "text()" "=" literal | "." "=" literal) "]"
//
// Prefixes resolve through the namespace declarations in scope of the
// AttributeSelector in the policy. The context node is the <Content>
// element.

type xpStep struct {
	axis  string // "child", "descendant", "attr", "text", "self", "parent"
	name  string // local name, "*" for any
	ns    string // namespace URI ("" for none); nsAny for unprefixed "*"
	preds []xpPred
}

type xpPred struct {
	pos   int    // 1-based position, or 0
	kind  string // "attr", "child", "text"
	name  string
	ns    string
	value string
}

const nsAny = "\x00any"

type xpNode struct {
	el  *etree.Element
	str *string // an attribute or text() result
}

func (n xpNode) str2() string {
	if n.str != nil {
		return *n.str
	}
	return ""
}

// subtreeSizes gives len(value()) of every element under root, and the
// etree tokens (children of every kind, comments included, and attributes)
// of its subtree, in one post-order pass, charging each element's tokens.
func (e *xeval) subtreeSizes(root *etree.Element) (sizes, tokens map[*etree.Element]int, _ *xerr) {
	sizes, tokens = map[*etree.Element]int{}, map[*etree.Element]int{}
	var walk func(el *etree.Element) (int, int, *xerr)
	walk = func(el *etree.Element) (int, int, *xerr) {
		own := 1 + len(el.Child) + len(el.Attr)
		if err := e.charge(own); err != nil {
			return 0, 0, err
		}
		total, toks := 0, own
		for _, t := range el.Child {
			switch c := t.(type) {
			case *etree.CharData:
				total += len(c.Data)
			case *etree.Element:
				n, k, err := walk(c)
				if err != nil {
					return 0, 0, err
				}
				total += n
				toks += k
			}
		}
		sizes[el], tokens[el] = total, toks
		return total, toks, nil
	}
	_, _, err := walk(root)
	return sizes, tokens, err
}

func (n xpNode) value() string {
	if n.str != nil {
		return *n.str
	}
	var b strings.Builder
	var walk func(e *etree.Element)
	walk = func(e *etree.Element) {
		for _, t := range e.Child {
			switch c := t.(type) {
			case *etree.CharData:
				b.WriteString(c.Data)
			case *etree.Element:
				walk(c)
			}
		}
	}
	walk(n.el)
	return b.String()
}

// compileXPath parses the supported subset; resolve maps a prefix to its
// namespace URI.
func compileXPath(path string, resolve func(prefix string) (string, bool)) ([]xpStep, error) {
	p := strings.TrimSpace(path)
	if p == "" {
		return nil, fmt.Errorf("empty path")
	}
	var steps []xpStep
	desc := false
	if strings.HasPrefix(p, "//") {
		desc, p = true, p[2:]
	} else if strings.HasPrefix(p, "/") {
		p = p[1:]
	}
	qname := func(s string) (string, string, error) {
		if s == "*" {
			return "*", nsAny, nil
		}
		prefix, local, ok := strings.Cut(s, ":")
		if !ok {
			return s, "", nil
		}
		uri, found := resolve(prefix)
		if !found {
			return "", "", fmt.Errorf("namespace prefix %q is not declared in the policy", prefix)
		}
		return local, uri, nil
	}
	for len(p) > 0 {
		// One step: up to the next "/" outside brackets and quotes.
		end, depth, quote := len(p), 0, byte(0)
		for i := 0; i < len(p); i++ {
			ch := p[i]
			switch {
			case quote != 0:
				if ch == quote {
					quote = 0
				}
			case ch == '\'' || ch == '"':
				quote = ch
			case ch == '[':
				depth++
			case ch == ']':
				depth--
			case ch == '/' && depth == 0:
				end = i
			}
			if end != len(p) {
				break
			}
		}
		raw := p[:end]
		p = p[end:]
		nextDesc := false
		if strings.HasPrefix(p, "//") {
			nextDesc, p = true, p[2:]
		} else if strings.HasPrefix(p, "/") {
			p = p[1:]
			if p == "" {
				return nil, fmt.Errorf("path ends with /")
			}
		}
		base, predStr, _ := strings.Cut(raw, "[")
		st := xpStep{axis: "child"}
		if desc {
			st.axis = "descendant"
		}
		switch {
		case base == "text()":
			st.axis = "text"
		case base == ".":
			st.axis = "self"
		case base == "..":
			st.axis = "parent"
		case strings.HasPrefix(base, "@"):
			st.axis = "attr"
			local, ns, err := qname(base[1:])
			if err != nil {
				return nil, err
			}
			st.name, st.ns = local, ns
		case base == "" || strings.ContainsAny(base, "()|+<>!=$,"):
			return nil, fmt.Errorf("step %q is outside the XPath subset idpdbg evaluates (location paths with child and descendant steps, @attributes, text() and simple predicates)", raw)
		default:
			local, ns, err := qname(base)
			if err != nil {
				return nil, err
			}
			st.name, st.ns = local, ns
		}
		if predStr != "" {
			for _, ps := range strings.Split("["+predStr, "[")[1:] {
				ps = strings.TrimSuffix(strings.TrimSpace(ps), "]")
				pr, err := compilePred(ps, qname)
				if err != nil {
					return nil, err
				}
				st.preds = append(st.preds, pr)
			}
		}
		if (st.axis == "attr" || st.axis == "text") && len(p) > 0 {
			return nil, fmt.Errorf("%q must be the last step", raw)
		}
		if steps = append(steps, st); len(steps) > xpMaxSteps {
			return nil, fmt.Errorf("the path has more than %d steps", xpMaxSteps)
		}
		desc = nextDesc
	}
	return steps, nil
}

func compilePred(s string, qname func(string) (string, string, error)) (xpPred, error) {
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		if n < 1 {
			return xpPred{}, fmt.Errorf("position predicate [%d] must be 1 or more", n)
		}
		return xpPred{pos: n}, nil
	}
	lhs, rhs, ok := strings.Cut(s, "=")
	if !ok {
		return xpPred{}, fmt.Errorf("predicate [%s] is outside the XPath subset (a position, or a comparison with =)", s)
	}
	lhs, rhs = strings.TrimSpace(lhs), strings.TrimSpace(rhs)
	if len(rhs) < 2 || (rhs[0] != '\'' && rhs[0] != '"') || rhs[len(rhs)-1] != rhs[0] {
		return xpPred{}, fmt.Errorf("predicate [%s]: compare with a quoted literal", s)
	}
	pr := xpPred{value: rhs[1 : len(rhs)-1]}
	switch {
	case lhs == "text()" || lhs == ".":
		pr.kind = "text"
	case strings.HasPrefix(lhs, "@"):
		local, ns, err := qname(lhs[1:])
		if err != nil {
			return xpPred{}, err
		}
		pr.kind, pr.name, pr.ns = "attr", local, ns
	default:
		local, ns, err := qname(lhs)
		if err != nil {
			return xpPred{}, err
		}
		pr.kind, pr.name, pr.ns = "child", local, ns
	}
	return pr, nil
}

func xpNameMatch(e *etree.Element, name, ns string) bool {
	if name != "*" && e.Tag != name {
		return false
	}
	return ns == nsAny || e.NamespaceURI() == ns
}

func xpAttr(e *etree.Element, name, ns string) (string, bool) {
	for _, a := range e.Attr {
		if a.Space == "xmlns" || (a.Space == "" && a.Key == "xmlns") || a.Key != name {
			continue
		}
		if ns == "" && a.Space == "" || ns != "" && a.NamespaceURI() == ns {
			return a.Value, true
		}
	}
	return "", false
}

func xpPredOK(e *etree.Element, pr xpPred) bool {
	switch pr.kind {
	case "text":
		return xpNode{el: e}.value() == pr.value
	case "attr":
		v, ok := xpAttr(e, pr.name, pr.ns)
		return ok && v == pr.value
	case "child":
		for _, c := range e.ChildElements() {
			if xpNameMatch(c, pr.name, pr.ns) && (xpNode{el: c}).value() == pr.value {
				return true
			}
		}
	}
	return false
}

// Limits on AttributeSelector evaluation: the number of location steps, the
// nodes one step may select, and the elements visited in all.
const (
	xpMaxSteps = 64
	xpMaxNodes = 100000
	xpMaxWork  = 1000000
)

// preorder calls f on e and its descendants in document order, without
// recursion, so deeply nested content cannot exhaust the stack.
func preorder(e *etree.Element, f func(*etree.Element)) {
	stack := []*etree.Element{e}
	for len(stack) > 0 {
		x := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		f(x)
		kids := x.ChildElements()
		for i := len(kids) - 1; i >= 0; i-- {
			stack = append(stack, kids[i])
		}
	}
}

// xpIndex is what evalXPath needs about a whole document, built once per
// evaluation: each element's document-order position (parent steps can
// leave the Content element, so it covers the whole request) and the bytes
// of text under it (what a node's string value costs to build).
type xpIndex struct {
	order  map[*etree.Element]int
	sizes  map[*etree.Element]int
	tokens map[*etree.Element]int // etree tokens in each subtree (see subtreeSizes)
	// anc counts the attributes of an element and all its ancestors: what
	// resolving a namespace prefix (NamespaceURI) may scan.
	anc map[*etree.Element]int
}

// nsCost is the work of resolving e's namespace (or a prefixed attribute's
// on e): a scan of the attributes of e and every ancestor.
func (ix *xpIndex) nsCost(e *etree.Element) int {
	if ix == nil || ix.anc == nil {
		return 0
	}
	return ix.anc[e]
}

// attrWork is the namespace lookups of xpAttr(e, name, ns): one per
// attribute with that local name, when a namespace is asked for.
func (ix *xpIndex) attrWork(e *etree.Element, name, ns string) int {
	if ns == "" {
		return 0
	}
	n := 0
	for _, a := range e.Attr {
		if a.Key == name {
			n++
		}
	}
	return n * ix.nsCost(e)
}

// nameWork is the work of xpNameMatch(e, name, ns): a namespace lookup
// only when the local name matches and a namespace is asked for.
func (ix *xpIndex) nameWork(e *etree.Element, name, ns string) int {
	if ns == nsAny || name != "*" && e.Tag != name {
		return 0
	}
	return ix.nsCost(e)
}

func docTop(e *etree.Element) *etree.Element {
	for e.Parent() != nil {
		e = e.Parent()
	}
	return e
}

// docIndex builds, charges and caches the index of the document holding el.
func (e *xeval) docIndex(el *etree.Element) (*xpIndex, *xerr) {
	top := docTop(el)
	if ix := e.xpIdx[top]; ix != nil {
		return ix, nil
	}
	ix := &xpIndex{order: map[*etree.Element]int{}, anc: map[*etree.Element]int{}}
	preorder(top, func(x *etree.Element) {
		ix.order[x] = len(ix.order)
		ix.anc[x] = len(x.Attr) // preorder: the parent is already in anc
		if p := x.Parent(); p != nil {
			ix.anc[x] += ix.anc[p]
		}
	})
	if err := e.charge(len(ix.order)); err != nil {
		return nil, err
	}
	sizes, tokens, err := e.subtreeSizes(top)
	if err != nil {
		return nil, err
	}
	ix.sizes, ix.tokens = sizes, tokens
	if e.xpIdx == nil {
		e.xpIdx = map[*etree.Element]*xpIndex{}
	}
	e.xpIdx[top] = ix
	return ix, nil
}

// evalXPath evaluates steps from ctx. Each step yields a node-set: no node
// twice, in document order.
func evalXPath(ctx *etree.Element, steps []xpStep) ([]xpNode, error) {
	ix := &xpIndex{order: map[*etree.Element]int{}}
	preorder(docTop(ctx), func(e *etree.Element) { ix.order[e] = len(ix.order) })
	nodes, _, err := evalXPathIdx(ctx, steps, ix)
	return nodes, err
}

// evalXPathIdx is evalXPath with a prebuilt index; it also returns the work
// it did (elements visited, and the text predicates compared, by size when
// ix has sizes) for the caller's budget.
func evalXPathIdx(ctx *etree.Element, steps []xpStep, ix *xpIndex) ([]xpNode, int, error) {
	if len(steps) > xpMaxSteps {
		return nil, 0, fmt.Errorf("the path has more than %d steps", xpMaxSteps)
	}
	order := ix.order
	work := 0
	cur := []xpNode{{el: ctx}}
	for _, st := range steps {
		var next []xpNode
		// cur holds each element once, so attribute and text results, one
		// per element, are distinct as well.
		seen := map[*etree.Element]bool{}
		walked := map[*etree.Element]bool{}
		positional := false
		for _, pr := range st.preds {
			positional = positional || pr.pos > 0
		}
		for _, n := range cur {
			if n.el == nil {
				continue
			}
			var cand []*etree.Element
			switch st.axis {
			case "child":
				kids := n.el.ChildElements()
				// ChildElements walks every token: comments and text too.
				if work += 1 + len(n.el.Child); work > xpMaxWork {
					return nil, work, fmt.Errorf("the path visits more than %d elements", xpMaxWork)
				}
				for _, c := range kids {
					if work += ix.nameWork(c, st.name, st.ns); work > xpMaxWork {
						return nil, work, fmt.Errorf("the path does more than %d units of work", xpMaxWork)
					}
					if xpNameMatch(c, st.name, st.ns) {
						cand = append(cand, c)
					}
				}
			case "descendant":
				// Without a position predicate the result does not depend on
				// the context node, so a subtree already walked from an
				// ancestor adds nothing.
				if !positional && walked[n.el] {
					continue
				}
				preorder(n.el, func(c *etree.Element) {
					work += len(c.Child) // preorder walks every token
					if c == n.el {
						return
					}
					work++
					walked[c] = true
					// Past the budget, finish the walk cheaply: the error
					// is returned below, before cand is used.
					if work += ix.nameWork(c, st.name, st.ns); work <= xpMaxWork && xpNameMatch(c, st.name, st.ns) {
						cand = append(cand, c)
					}
				})
				if work > xpMaxWork {
					return nil, work, fmt.Errorf("the path does more than %d units of work", xpMaxWork)
				}
			case "self":
				cand = []*etree.Element{n.el}
			case "parent":
				if p := n.el.Parent(); p != nil {
					cand = []*etree.Element{p}
				}
			case "attr":
				work += ix.attrWork(n.el, st.name, st.ns)
				if work += 1 + len(n.el.Attr); work > xpMaxWork {
					return nil, work, fmt.Errorf("the path visits more than %d elements", xpMaxWork)
				}
				if v, ok := xpAttr(n.el, st.name, st.ns); ok {
					next = append(next, xpNode{el: n.el, str: &v})
				}
				continue
			case "text":
				if work += 1 + len(n.el.Child); work > xpMaxWork {
					return nil, work, fmt.Errorf("the path visits more than %d elements", xpMaxWork)
				}
				t := n.el.Text()
				if t != "" {
					next = append(next, xpNode{el: n.el, str: &t})
				}
				continue
			}
			if work += len(cand); work > xpMaxWork {
				return nil, work, fmt.Errorf("the path visits more than %d elements", xpMaxWork)
			}
			for _, pr := range st.preds {
				var keep []*etree.Element
				for i, c := range cand {
					if work += xpPredCost(c, pr, ix); work > xpMaxWork {
						return nil, work, fmt.Errorf("the path's predicates do more than %d units of work", xpMaxWork)
					}
					if pr.pos > 0 && i+1 == pr.pos || pr.pos == 0 && xpPredOK(c, pr) {
						keep = append(keep, c)
					}
				}
				cand = keep
			}
			for _, c := range cand {
				if !seen[c] {
					seen[c] = true
					next = append(next, xpNode{el: c})
				}
			}
		}
		if len(next) > xpMaxNodes {
			return nil, work, fmt.Errorf("a step selects more than %d nodes", xpMaxNodes)
		}
		sort.SliceStable(next, func(i, j int) bool { return order[next[i].el] < order[next[j].el] })
		cur = next
	}
	return cur, work, nil
}

// xpPredCost is the work of testing pr on c: building a string value costs
// one unit per 64 bytes of the text under it, plus the tokens walked.
func xpPredCost(c *etree.Element, pr xpPred, ix *xpIndex) int {
	if pr.pos > 0 {
		return 0
	}
	switch pr.kind {
	case "text":
		return 1 + ix.sizes[c]/64 + ix.tokens[c]
	case "child":
		n := 1 + len(c.Child)
		for _, k := range c.ChildElements() {
			n += ix.nameWork(k, pr.name, pr.ns)
			if n > xpMaxWork {
				return n
			}
			if xpNameMatch(k, pr.name, pr.ns) {
				n += ix.sizes[k]/64 + ix.tokens[k]
			}
		}
		return n
	case "attr":
		n := 1 + len(c.Attr)
		return n + ix.attrWork(c, pr.name, pr.ns)
	}
	return 1
}

// nsResolver resolves prefixes through the namespace declarations in scope
// of el.
func nsResolver(el *etree.Element) func(string) (string, bool) {
	return func(prefix string) (string, bool) {
		for e := el; e != nil; e = e.Parent() {
			for _, a := range e.Attr {
				if a.Space == "xmlns" && a.Key == prefix {
					return a.Value, true
				}
			}
		}
		return "", false
	}
}

// selector evaluates an AttributeSelector into a bag.
func (e *xeval) selector(el *etree.Element) (*xbag, *xerr) {
	cat, path, t := el.SelectAttrValue("Category", ""), el.SelectAttrValue("Path", ""), shortType(el.SelectAttrValue("DataType", ""))
	if el.SelectAttrValue("ContextSelectorId", "") != "" {
		return nil, perr("AttributeSelector with ContextSelectorId (an xpathExpression attribute as context) is not supported")
	}
	steps, err := compileXPath(path, nsResolver(el))
	if err != nil {
		return nil, &xerr{stSyntax, "AttributeSelector Path " + path + ": " + err.Error()}
	}
	b := &xbag{T: t}
	if content := e.req.content[cat]; content != nil {
		ix, ierr := e.docIndex(content)
		if ierr != nil {
			return nil, ierr
		}
		nodes, work, err := evalXPathIdx(content, steps, ix)
		// Work done before an error counts too.
		if cerr := e.charge(work + len(nodes)); cerr != nil {
			return nil, cerr
		}
		if err != nil {
			return nil, perr("AttributeSelector %s: %s", path, err)
		}
		// Sizes cover the whole document: a parent step can select
		// elements outside Content, whose text is built all the same.
		sizes := ix.sizes
		for _, n := range nodes {
			// Charged before it is built: nested nodes repeat their
			// descendants' text.
			size := len(n.str2())
			if n.str == nil {
				size = sizes[n.el]
				// Building the value walks every token of the subtree.
				if err := e.charge(ix.tokens[n.el]); err != nil {
					return nil, err
				}
			}
			if err := e.chargeBytes(size + xvSize); err != nil {
				return nil, err
			}
			v, err := parseXV(t, strings.TrimSpace(n.value()))
			if err != nil {
				return nil, &xerr{stSyntax, "AttributeSelector " + path + ": " + err.Error()}
			}
			b.V = append(b.V, v)
		}
	}
	if len(b.V) == 0 && el.SelectAttrValue("MustBePresent", "false") == "true" {
		e.missing = append(e.missing, M{"category": cat, "path": path, "data_type": t})
		return nil, &xerr{stMissing, "AttributeSelector " + path + " selects nothing in the " + shortType(cat) + " content"}
	}
	return b, nil
}
