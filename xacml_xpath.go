package main

import (
	"fmt"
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
		steps = append(steps, st)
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

func evalXPath(ctx *etree.Element, steps []xpStep) []xpNode {
	cur := []xpNode{{el: ctx}}
	for _, st := range steps {
		var next []xpNode
		for _, n := range cur {
			if n.el == nil {
				continue
			}
			var cand []*etree.Element
			switch st.axis {
			case "child":
				for _, c := range n.el.ChildElements() {
					if xpNameMatch(c, st.name, st.ns) {
						cand = append(cand, c)
					}
				}
			case "descendant":
				var walk func(e *etree.Element)
				walk = func(e *etree.Element) {
					for _, c := range e.ChildElements() {
						if xpNameMatch(c, st.name, st.ns) {
							cand = append(cand, c)
						}
						walk(c)
					}
				}
				walk(n.el)
			case "self":
				cand = []*etree.Element{n.el}
			case "parent":
				if p := n.el.Parent(); p != nil {
					cand = []*etree.Element{p}
				}
			case "attr":
				if v, ok := xpAttr(n.el, st.name, st.ns); ok {
					next = append(next, xpNode{str: &v})
				}
				continue
			case "text":
				t := n.el.Text()
				if t != "" {
					next = append(next, xpNode{str: &t})
				}
				continue
			}
			for _, pr := range st.preds {
				var keep []*etree.Element
				for i, c := range cand {
					if pr.pos > 0 && i+1 == pr.pos || pr.pos == 0 && xpPredOK(c, pr) {
						keep = append(keep, c)
					}
				}
				cand = keep
			}
			for _, c := range cand {
				next = append(next, xpNode{el: c})
			}
		}
		cur = next
	}
	return cur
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
		for _, n := range evalXPath(content, steps) {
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
