package main

import (
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/beevik/etree"
)

// ALFA (Abbreviated Language for Authorization, the OASIS XACML TC's
// draft) compiled to XACML 3.0, so the evaluator runs it as it runs XACML.
// The subset covers what ALFA policies are made of:
//
//	namespace a.b { ... }                     (nested; import lines are skipped)
//	attribute name { id = "urn:..." category = subjectCat type = string }
//	obligation name = "urn:..."   advice name = "urn:..."
//	policyset name { target ... apply alg  policy-or-policyset-or-reference ... }
//	policy name { target ... apply alg  rule ... }
//	rule [name] { permit|deny  target ...  condition expr  on permit|deny { obligation|advice name { attr = expr } } }
//	target clause a == "x" or b > 3 and c == true clause ...
//
// Conditions use and, or, not(...), comparisons (== != < <= > >=), literals
// ("text", 42, 4.2, true, "2026-01-01":date), attributes (bags: compared
// with any-of), and XACML functions in ALFA's camelCase (stringOneAndOnly,
// stringIsIn, anyOf(function[stringEqual], ...)).

type alfaTok struct {
	kind string // ident, string, number, op, punct
	val  string
	line int
}

func alfaLex(src string) ([]alfaTok, error) {
	var toks []alfaTok
	line := 1
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case strings.HasPrefix(src[i:], "//"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case strings.HasPrefix(src[i:], "/*"):
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				return nil, fmt.Errorf("line %d: unterminated comment", line)
			}
			line += strings.Count(src[i:i+2+end], "\n")
			i += end + 4
		case c == '"':
			j := i + 1
			var b strings.Builder
			for ; j < len(src) && src[j] != '"'; j++ {
				if src[j] == '\\' && j+1 < len(src) {
					j++
				}
				b.WriteByte(src[j])
			}
			if j >= len(src) {
				return nil, fmt.Errorf("line %d: unterminated string", line)
			}
			toks = append(toks, alfaTok{"string", b.String(), line})
			i = j + 1
		case unicode.IsDigit(rune(c)) || (c == '-' && i+1 < len(src) && unicode.IsDigit(rune(src[i+1]))):
			j := i + 1
			for j < len(src) && (unicode.IsDigit(rune(src[j])) || src[j] == '.') {
				j++
			}
			toks = append(toks, alfaTok{"number", src[i:j], line})
			i = j
		case unicode.IsLetter(rune(c)) || c == '_':
			j := i + 1
			for j < len(src) && (unicode.IsLetter(rune(src[j])) || unicode.IsDigit(rune(src[j])) || src[j] == '_' || src[j] == '.' || src[j] == '*') {
				j++
			}
			toks = append(toks, alfaTok{"ident", strings.TrimSuffix(src[i:j], "."), line})
			i = j
		default:
			for _, op := range []string{"==", "!=", "<=", ">=", "<", ">", "="} {
				if strings.HasPrefix(src[i:], op) {
					toks = append(toks, alfaTok{"op", op, line})
					i += len(op)
					goto next
				}
			}
			if strings.ContainsRune("{}()[],:", rune(c)) {
				toks = append(toks, alfaTok{"punct", string(c), line})
				i++
				continue
			}
			return nil, fmt.Errorf("line %d: unexpected %q", line, c)
		next:
		}
	}
	return toks, nil
}

type alfaAttr struct{ id, cat, typ string }

type alfaDef struct {
	kind string // policy, policyset
	name string
	ns   string
	toks []alfaTok // the body, between the braces
}

type alfaCompiler struct {
	toks    []alfaTok
	pos     int
	attrs   map[string]alfaAttr
	obls    map[string]string
	advs    map[string]string
	defs    map[string]*alfaDef
	order   []*alfaDef
	inlined map[string]bool
	ruleN   int
	lim     *alfaLimits // shared by all sub-compilers of one source
}

// Limits on one compilation. Nesting is parsed by recursion, so it is
// bounded to keep the stack small, and policy sets referenced more than
// once are copied each time, so the copies are bounded too.
const (
	alfaMaxDepth  = 256
	alfaMaxInline = 100000 // tokens of inlined policy and policyset bodies
)

type alfaLimits struct {
	depth  int
	inline int
}

// enter counts one level of nesting; leave undoes it.
func (a *alfaCompiler) enter() error {
	if a.lim.depth++; a.lim.depth > alfaMaxDepth {
		return a.errf("nested more than %d levels deep", alfaMaxDepth)
	}
	return nil
}

func (a *alfaCompiler) leave() { a.lim.depth-- }

func (a *alfaCompiler) peek() alfaTok {
	if a.pos < len(a.toks) {
		return a.toks[a.pos]
	}
	return alfaTok{kind: "eof"}
}

func (a *alfaCompiler) next() alfaTok {
	t := a.peek()
	a.pos++
	return t
}

func (a *alfaCompiler) errf(format string, args ...any) error {
	return fmt.Errorf("line %d: %s", a.peek().line, fmt.Sprintf(format, args...))
}

func (a *alfaCompiler) expect(val string) error {
	if t := a.next(); t.val != val {
		a.pos--
		return a.errf("expected %q, found %q", val, t.val)
	}
	return nil
}

// block returns the tokens between a { and its matching }.
func (a *alfaCompiler) block() ([]alfaTok, error) {
	if err := a.expect("{"); err != nil {
		return nil, err
	}
	start, depth := a.pos, 1
	for a.pos < len(a.toks) {
		switch t := a.next(); {
		case t.kind == "punct" && t.val == "{":
			depth++
		case t.kind == "punct" && t.val == "}":
			if depth--; depth == 0 {
				return a.toks[start : a.pos-1], nil
			}
		}
	}
	return nil, a.errf("missing }")
}

var alfaCategories = map[string]string{"subjectCat": catSubject, "resourceCat": catResource, "actionCat": catAction, "environmentCat": catEnv}

var alfaTypes = map[string]string{
	"string": "http://www.w3.org/2001/XMLSchema#string", "integer": "http://www.w3.org/2001/XMLSchema#integer",
	"double": "http://www.w3.org/2001/XMLSchema#double", "boolean": "http://www.w3.org/2001/XMLSchema#boolean",
	"date": "http://www.w3.org/2001/XMLSchema#date", "dateTime": "http://www.w3.org/2001/XMLSchema#dateTime",
	"time": "http://www.w3.org/2001/XMLSchema#time", "anyURI": "http://www.w3.org/2001/XMLSchema#anyURI",
	"rfc822Name": "urn:oasis:names:tc:xacml:1.0:data-type:rfc822Name", "x500Name": "urn:oasis:names:tc:xacml:1.0:data-type:x500Name",
	"ipAddress": "urn:oasis:names:tc:xacml:2.0:data-type:ipAddress", "dnsName": "urn:oasis:names:tc:xacml:2.0:data-type:dnsName",
	"dayTimeDuration": "http://www.w3.org/2001/XMLSchema#dayTimeDuration", "yearMonthDuration": "http://www.w3.org/2001/XMLSchema#yearMonthDuration",
}

// declarations reads a namespace body: attribute, obligation and advice
// declarations, and policy and policy set definitions (kept for later).
func (a *alfaCompiler) declarations(ns string) error {
	for a.peek().kind != "eof" {
		t := a.next()
		switch t.val {
		case "namespace":
			name := a.next().val
			body, err := a.block()
			if err != nil {
				return err
			}
			sub := &alfaCompiler{toks: body, attrs: a.attrs, obls: a.obls, advs: a.advs, defs: a.defs, order: a.order, lim: a.lim}
			if err := a.enter(); err != nil {
				return err
			}
			err = sub.declarations(strings.Trim(ns+"."+name, "."))
			a.leave()
			if err != nil {
				return err
			}
			a.order = sub.order
		case "import":
			a.next()
		case "attribute":
			name := a.next().val
			body, err := a.block()
			if err != nil {
				return err
			}
			at := alfaAttr{typ: "string"}
			for i := 0; i+2 < len(body)+1 && i < len(body); i++ {
				if i+2 >= len(body) || body[i+1].val != "=" {
					continue
				}
				k, v := body[i].val, body[i+2].val
				switch k {
				case "id":
					at.id = v
				case "category":
					if c := alfaCategories[v]; c != "" {
						v = c
					}
					at.cat = v
				case "type":
					at.typ = v
				}
				i += 2
			}
			if at.id == "" || at.cat == "" || alfaTypes[at.typ] == "" {
				return fmt.Errorf("line %d: attribute %s needs id, category and a known type (got type %q)", t.line, name, at.typ)
			}
			a.attrs[name] = at
			a.attrs[ns+"."+name] = at
		case "obligation", "advice":
			name := a.next().val
			if err := a.expect("="); err != nil {
				return err
			}
			id := a.next().val
			if t.val == "obligation" {
				a.obls[name] = id
			} else {
				a.advs[name] = id
			}
		case "policy", "policyset":
			name := a.next().val
			body, err := a.block()
			if err != nil {
				return err
			}
			d := &alfaDef{kind: t.val, name: name, ns: ns, toks: body}
			if a.defs[name] != nil {
				return fmt.Errorf("line %d: %s %s is defined twice", t.line, t.val, name)
			}
			a.defs[name] = d
			a.order = append(a.order, d)
			// Nested definitions inside a policy set are found when it is built.
			if err := a.collectNested(body, ns); err != nil {
				return err
			}
		case "function", "infix", "category", "type", "ruleCombinator", "policyCombinator":
			// Declarations of the standard library: skip their body.
			for a.peek().kind != "eof" && a.peek().val != "{" && a.peek().val != "=" {
				a.next()
			}
			if a.peek().val == "{" {
				if _, err := a.block(); err != nil {
					return err
				}
			} else if a.peek().val == "=" {
				a.next()
				a.next()
			}
		default:
			return fmt.Errorf("line %d: unexpected %q at namespace level", t.line, t.val)
		}
	}
	return nil
}

func (a *alfaCompiler) collectNested(body []alfaTok, ns string) error {
	// Each nested definition is scanned again for its own braces, so the
	// nesting is bounded here as it is when the definitions are built.
	depth := 0
	for _, t := range body {
		switch {
		case t.kind == "punct" && t.val == "{":
			if depth++; depth > alfaMaxDepth {
				return fmt.Errorf("line %d: nested more than %d levels deep", t.line, alfaMaxDepth)
			}
		case t.kind == "punct" && t.val == "}":
			depth--
		}
	}
	for i := 0; i+1 < len(body); i++ {
		if (body[i].val == "policy" || body[i].val == "policyset") && body[i].kind == "ident" && i+2 < len(body) && body[i+2].val == "{" {
			sub := &alfaCompiler{toks: body[i+1:]}
			name := sub.next().val
			if inner, err := sub.block(); err == nil && a.defs[name] == nil {
				a.defs[name] = &alfaDef{kind: body[i].val, name: name, ns: ns, toks: inner}
			}
		}
	}
	return nil
}

var alfaAlgs = map[string]string{
	"denyOverrides": "3.0:%s-combining-algorithm:deny-overrides", "permitOverrides": "3.0:%s-combining-algorithm:permit-overrides",
	"orderedDenyOverrides": "3.0:%s-combining-algorithm:ordered-deny-overrides", "orderedPermitOverrides": "3.0:%s-combining-algorithm:ordered-permit-overrides",
	"denyUnlessPermit": "3.0:%s-combining-algorithm:deny-unless-permit", "permitUnlessDeny": "3.0:%s-combining-algorithm:permit-unless-deny",
	"firstApplicable": "1.0:%s-combining-algorithm:first-applicable", "onlyOneApplicable": "1.0:%s-combining-algorithm:only-one-applicable",
}

func (a *alfaCompiler) build(d *alfaDef, parent *etree.Element) error {
	if a.inlined[d.name] {
		return fmt.Errorf("%s %s refers to itself", d.kind, d.name)
	}
	if a.lim.inline += len(d.toks) + 1; a.lim.inline > alfaMaxInline {
		return fmt.Errorf("policy references expand to more than %d tokens (a policy or policyset referenced many times over?)", alfaMaxInline)
	}
	if err := a.enter(); err != nil {
		return err
	}
	defer a.leave()
	a.inlined[d.name] = true
	defer delete(a.inlined, d.name)
	isSet := d.kind == "policyset"
	el := parent.CreateElement(map[bool]string{true: "PolicySet", false: "Policy"}[isSet])
	el.CreateAttr(map[bool]string{true: "PolicySetId", false: "PolicyId"}[isSet], strings.Trim(d.ns+"."+d.name, "."))
	el.CreateAttr("Version", "1.0")
	algAttr, kind := "RuleCombiningAlgId", "rule"
	if isSet {
		algAttr, kind = "PolicyCombiningAlgId", "policy"
	}
	el.CreateAttr(algAttr, "")
	target := el.CreateElement("Target")
	b := &alfaCompiler{toks: d.toks, attrs: a.attrs, obls: a.obls, advs: a.advs, defs: a.defs, inlined: a.inlined, lim: a.lim}
	alg := ""
	for b.peek().kind != "eof" {
		t := b.next()
		switch t.val {
		case "target":
			if err := b.target(target); err != nil {
				return err
			}
		case "apply":
			name := b.next().val
			f := alfaAlgs[name]
			if f == "" || (name == "onlyOneApplicable" && !isSet) {
				return fmt.Errorf("line %d: unknown combining algorithm %s for a %s", t.line, name, d.kind)
			}
			alg = "urn:oasis:names:tc:xacml:" + fmt.Sprintf(f, kind)
		case "rule":
			if isSet {
				return fmt.Errorf("line %d: a policyset holds policies, not rules", t.line)
			}
			if err := b.rule(el); err != nil {
				return err
			}
		case "policy", "policyset":
			if !isSet {
				return fmt.Errorf("line %d: a policy holds rules, not %s", t.line, t.val)
			}
			name := b.next().val
			if _, err := b.block(); err != nil {
				return err
			}
			if err := a.build(a.defs[name], el); err != nil {
				return err
			}
		default:
			if t.kind == "ident" && isSet {
				ref := a.defs[t.val]
				if ref == nil {
					if i := strings.LastIndex(t.val, "."); i >= 0 {
						ref = a.defs[t.val[i+1:]]
					}
				}
				if ref == nil {
					return fmt.Errorf("line %d: %s is not a defined policy or policyset", t.line, t.val)
				}
				if err := a.build(ref, el); err != nil {
					return err
				}
				continue
			}
			return fmt.Errorf("line %d: unexpected %q in %s %s", t.line, t.val, d.kind, d.name)
		}
	}
	if alg == "" {
		return fmt.Errorf("%s %s has no apply (combining algorithm)", d.kind, d.name)
	}
	el.CreateAttr(algAttr, alg)
	// Target must come before the children.
	el.RemoveChild(target)
	el.InsertChildAt(0, target)
	return nil
}

func (a *alfaCompiler) attrRef(name string) (alfaAttr, bool) {
	at, ok := a.attrs[name]
	if !ok {
		if i := strings.LastIndex(name, "."); i >= 0 {
			at, ok = a.attrs[name[i+1:]]
		}
	}
	return at, ok
}

func designator(parent *etree.Element, at alfaAttr) *etree.Element {
	d := parent.CreateElement("AttributeDesignator")
	d.CreateAttr("Category", at.cat)
	d.CreateAttr("AttributeId", at.id)
	d.CreateAttr("DataType", alfaTypes[at.typ])
	d.CreateAttr("MustBePresent", "false")
	return d
}

func attrValue(parent *etree.Element, typ, v string) {
	av := parent.CreateElement("AttributeValue")
	av.CreateAttr("DataType", alfaTypes[typ])
	av.SetText(v)
}

var alfaMatchFn = map[string]string{"==": "equal", "<": "greater-than", "<=": "greater-than-or-equal", ">": "less-than", ">=": "less-than-or-equal"}

// target reads clause after clause: each an AnyOf, its or-separated parts
// AllOfs, their and-separated comparisons Matches.
func (a *alfaCompiler) target(t *etree.Element) error {
	for a.peek().val == "clause" {
		a.next()
		anyOf := t.CreateElement("AnyOf")
		allOf := anyOf.CreateElement("AllOf")
	matches:
		for {
			name := a.next()
			at, ok := a.attrRef(name.val)
			if !ok {
				return fmt.Errorf("line %d: %s is not a declared attribute", name.line, name.val)
			}
			op := a.next()
			fn, ok := alfaMatchFn[op.val]
			if !ok {
				return fmt.Errorf("line %d: a target compares with == < <= > >=, not %s", op.line, op.val)
			}
			lit := a.next()
			typ, v, err := a.literal(lit, at.typ)
			if err != nil {
				return err
			}
			m := allOf.CreateElement("Match")
			m.CreateAttr("MatchId", "urn:oasis:names:tc:xacml:1.0:function:"+typ+"-"+fn)
			attrValue(m, typ, v)
			designator(m, at)
			switch a.peek().val {
			case "and":
				a.next()
				continue
			case "or":
				a.next()
				allOf = anyOf.CreateElement("AllOf")
				continue
			}
			break matches
		}
	}
	return nil
}

// literal reads a literal; a "text":type suffix names its type.
func (a *alfaCompiler) literal(t alfaTok, want string) (string, string, error) {
	typ := want
	switch t.kind {
	case "string":
		if a.peek().val == ":" {
			a.next()
			typ = a.next().val
		} else if want == "" {
			typ = "string"
		}
	case "number":
		if want == "" {
			typ = map[bool]string{true: "double", false: "integer"}[strings.Contains(t.val, ".")]
		}
	case "ident":
		if t.val != "true" && t.val != "false" {
			return "", "", fmt.Errorf("line %d: %s is not a literal", t.line, t.val)
		}
		if want == "" {
			typ = "boolean"
		}
	default:
		return "", "", fmt.Errorf("line %d: %q is not a literal", t.line, t.val)
	}
	if alfaTypes[typ] == "" {
		return "", "", fmt.Errorf("line %d: unknown type %s", t.line, typ)
	}
	return typ, t.val, nil
}

func (a *alfaCompiler) rule(policy *etree.Element) error {
	name := ""
	if a.peek().kind == "ident" {
		name = a.next().val
	}
	if name == "" {
		a.ruleN++
		name = fmt.Sprintf("rule%d", a.ruleN)
	}
	body, err := a.block()
	if err != nil {
		return err
	}
	r := policy.CreateElement("Rule")
	r.CreateAttr("RuleId", name)
	b := &alfaCompiler{toks: body, attrs: a.attrs, obls: a.obls, advs: a.advs, lim: a.lim}
	var target, cond *etree.Element
	effect := ""
	for b.peek().kind != "eof" {
		t := b.next()
		switch t.val {
		case "permit", "deny":
			effect = map[string]string{"permit": "Permit", "deny": "Deny"}[t.val]
		case "target":
			target = etree.NewElement("Target")
			if err := b.target(target); err != nil {
				return err
			}
		case "condition":
			cond = etree.NewElement("Condition")
			if _, err := b.expr(cond); err != nil {
				return err
			}
		case "on":
			on := b.next().val
			body, err := b.block()
			if err != nil {
				return err
			}
			if err := b.effectBlock(r, on, body); err != nil {
				return err
			}
		default:
			return fmt.Errorf("line %d: unexpected %q in rule %s", t.line, t.val, name)
		}
	}
	if effect == "" {
		return fmt.Errorf("rule %s has neither permit nor deny", name)
	}
	r.CreateAttr("Effect", effect)
	// Children in schema order: Target, Condition, then expressions.
	var exprs []*etree.Element
	for _, c := range r.ChildElements() {
		exprs = append(exprs, c)
		r.RemoveChild(c)
	}
	if target != nil {
		r.AddChild(target)
	}
	if cond != nil {
		r.AddChild(cond)
	}
	for _, x := range exprs {
		r.AddChild(x)
	}
	return nil
}

// effectBlock reads on permit|deny { obligation name { attr = expr } }.
func (a *alfaCompiler) effectBlock(r *etree.Element, on string, body []alfaTok) error {
	b := &alfaCompiler{toks: body, attrs: a.attrs, obls: a.obls, advs: a.advs, lim: a.lim}
	fulfill := map[string]string{"permit": "Permit", "deny": "Deny"}[on]
	if fulfill == "" {
		return fmt.Errorf("on %s: write on permit or on deny", on)
	}
	for b.peek().kind != "eof" {
		t := b.next()
		var id string
		var tag, idAttr, onAttr string
		switch t.val {
		case "obligation":
			tag, idAttr, onAttr = "ObligationExpressions", "ObligationId", "FulfillOn"
			id = b.obls[b.peek().val]
		case "advice":
			tag, idAttr, onAttr = "AdviceExpressions", "AdviceId", "AppliesTo"
			id = b.advs[b.peek().val]
		default:
			return fmt.Errorf("line %d: expected obligation or advice, found %q", t.line, t.val)
		}
		name := b.next()
		if id == "" {
			return fmt.Errorf("line %d: %s %s is not declared", name.line, t.val, name.val)
		}
		group := kid(r, tag)
		if group == nil {
			group = r.CreateElement(tag)
		}
		x := group.CreateElement(strings.TrimSuffix(tag, "s"))
		x.CreateAttr(idAttr, id)
		x.CreateAttr(onAttr, fulfill)
		if b.peek().val == "{" {
			inner, err := b.block()
			if err != nil {
				return err
			}
			c := &alfaCompiler{toks: inner, attrs: a.attrs, lim: a.lim}
			for c.peek().kind != "eof" {
				an := c.next()
				at, ok := c.attrRef(an.val)
				if !ok {
					return fmt.Errorf("line %d: %s is not a declared attribute", an.line, an.val)
				}
				if err := c.expect("="); err != nil {
					return err
				}
				aa := x.CreateElement("AttributeAssignmentExpression")
				aa.CreateAttr("AttributeId", at.id)
				aa.CreateAttr("Category", at.cat)
				if _, err := c.primary(aa); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// ---- conditions ----

// An expression's kind: a bag (an attribute) or a single value of a type.
type alfaVal struct {
	bag bool
	typ string
}

func (a *alfaCompiler) expr(parent *etree.Element) (alfaVal, error) { return a.orExpr(parent) }

func (a *alfaCompiler) boolChain(parent *etree.Element, word string, sub func(*etree.Element) (alfaVal, error)) (alfaVal, error) {
	holder := etree.NewElement("x")
	v, err := sub(holder)
	if err != nil {
		return v, err
	}
	if a.peek().val != word {
		parent.AddChild(holder.ChildElements()[0])
		return v, nil
	}
	ap := parent.CreateElement("Apply")
	ap.CreateAttr("FunctionId", "urn:oasis:names:tc:xacml:1.0:function:"+word)
	ap.AddChild(holder.ChildElements()[0])
	for a.peek().val == word {
		a.next()
		if _, err := sub(ap); err != nil {
			return v, err
		}
	}
	return alfaVal{typ: "boolean"}, nil
}

func (a *alfaCompiler) orExpr(parent *etree.Element) (alfaVal, error) {
	return a.boolChain(parent, "or", a.andExpr)
}

func (a *alfaCompiler) andExpr(parent *etree.Element) (alfaVal, error) {
	return a.boolChain(parent, "and", a.comparison)
}

var alfaCmpFn = map[string]string{"==": "equal", "!=": "equal", "<": "less-than", "<=": "less-than-or-equal", ">": "greater-than", ">=": "greater-than-or-equal"}
var alfaFlip = map[string]string{"==": "==", "!=": "!=", "<": ">", "<=": ">=", ">": "<", ">=": "<="}

func (a *alfaCompiler) comparison(parent *etree.Element) (alfaVal, error) {
	lh := etree.NewElement("x")
	lv, err := a.primary(lh)
	if err != nil {
		return lv, err
	}
	op := a.peek()
	if op.kind != "op" || op.val == "=" {
		parent.AddChild(lh.ChildElements()[0])
		return lv, nil
	}
	a.next()
	rh := etree.NewElement("x")
	rv, err := a.primary(rh)
	if err != nil {
		return rv, err
	}
	l, r := lh.ChildElements()[0], rh.ChildElements()[0]
	typ := lv.typ
	if typ == "" {
		typ = rv.typ
	}
	if lv.typ != "" && rv.typ != "" && lv.typ != rv.typ {
		return lv, fmt.Errorf("line %d: compares %s with %s", op.line, lv.typ, rv.typ)
	}
	o := op.val
	// The value goes first: f(value, each element of the bag).
	if lv.bag && !rv.bag {
		l, r, o = r, l, alfaFlip[o]
	}
	fn := "urn:oasis:names:tc:xacml:1.0:function:" + typ + "-" + alfaCmpFn[o]
	out := parent
	if op.val == "!=" {
		out = parent.CreateElement("Apply")
		out.CreateAttr("FunctionId", "urn:oasis:names:tc:xacml:1.0:function:not")
	}
	switch {
	case !lv.bag && !rv.bag:
		ap := out.CreateElement("Apply")
		ap.CreateAttr("FunctionId", fn)
		ap.AddChild(l)
		ap.AddChild(r)
	default:
		hi := "any-of"
		if lv.bag && rv.bag {
			hi = "any-of-any"
		}
		ap := out.CreateElement("Apply")
		ap.CreateAttr("FunctionId", "urn:oasis:names:tc:xacml:3.0:function:"+hi)
		f := ap.CreateElement("Function")
		f.CreateAttr("FunctionId", fn)
		ap.AddChild(l)
		ap.AddChild(r)
	}
	return alfaVal{typ: "boolean"}, nil
}

// alfaFnID turns ALFA's camelCase function name into the XACML function
// identifier: stringOneAndOnly -> ...:function:string-one-and-only.
func alfaFnID(name string) (string, string) {
	var b strings.Builder
	for i, r := range name {
		if unicode.IsUpper(r) && i > 0 {
			b.WriteByte('-')
		}
		b.WriteRune(unicode.ToLower(r))
	}
	n := b.String()
	// Type names keep their capitals: anyURI, dateTime, rfc822Name, ...
	for _, t := range xtypes {
		lower := strings.ToLower(regexpCamel(t))
		if strings.HasPrefix(n, lower+"-") || n == lower {
			n = t + n[len(lower):]
		}
	}
	ns := "1.0"
	for _, p := range []string{"any-of", "all-of", "map", "string-starts-with", "string-ends-with", "string-contains", "string-from-", "boolean-from-string", "integer-from-string", "double-from-string"} {
		if strings.HasPrefix(n, p) {
			ns = "3.0"
		}
	}
	return "urn:oasis:names:tc:xacml:" + ns + ":function:" + n, n
}

// regexpCamel spells a type name the way alfaFnID lowers it.
func regexpCamel(t string) string {
	var b strings.Builder
	for i, r := range t {
		if unicode.IsUpper(r) && i > 0 {
			b.WriteByte('-')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (a *alfaCompiler) primary(parent *etree.Element) (alfaVal, error) {
	if err := a.enter(); err != nil {
		return alfaVal{}, err
	}
	defer a.leave()
	t := a.next()
	switch {
	case t.val == "(":
		v, err := a.expr(parent)
		if err != nil {
			return v, err
		}
		return v, a.expect(")")
	case t.val == "not":
		ap := parent.CreateElement("Apply")
		ap.CreateAttr("FunctionId", "urn:oasis:names:tc:xacml:1.0:function:not")
		if err := a.expect("("); err != nil {
			return alfaVal{}, err
		}
		if _, err := a.expr(ap); err != nil {
			return alfaVal{}, err
		}
		return alfaVal{typ: "boolean"}, a.expect(")")
	case t.val == "function" && a.peek().val == "[":
		a.next()
		name := a.next()
		if err := a.expect("]"); err != nil {
			return alfaVal{}, err
		}
		id, _ := alfaFnID(name.val)
		f := parent.CreateElement("Function")
		f.CreateAttr("FunctionId", id)
		return alfaVal{}, nil
	case t.kind == "ident" && t.val != "true" && t.val != "false":
		if at, ok := a.attrRef(t.val); ok && a.peek().val != "(" {
			designator(parent, at)
			return alfaVal{bag: true, typ: at.typ}, nil
		}
		if a.peek().val != "(" {
			return alfaVal{}, fmt.Errorf("line %d: %s is neither a declared attribute nor a function call", t.line, t.val)
		}
		a.next()
		id, short := alfaFnID(t.val)
		ap := parent.CreateElement("Apply")
		ap.CreateAttr("FunctionId", id)
		for a.peek().val != ")" {
			if _, err := a.expr(ap); err != nil {
				return alfaVal{}, err
			}
			if a.peek().val == "," {
				a.next()
			}
			if a.peek().kind == "eof" {
				return alfaVal{}, a.errf("missing ) after the arguments of %s", t.val)
			}
		}
		a.next()
		typ, rest := splitFn(short)
		switch {
		case rest == "bag-size":
			return alfaVal{typ: "integer"}, nil
		case strings.HasSuffix(rest, "one-and-only"):
			return alfaVal{typ: typ}, nil
		case strings.HasSuffix(rest, "bag"):
			return alfaVal{bag: true, typ: typ}, nil
		case strings.Contains(rest, "concatenate"), strings.HasPrefix(rest, "normalize"), rest == "substring":
			return alfaVal{typ: typ}, nil
		case rest == "add" || rest == "subtract" || rest == "multiply" || rest == "divide" || rest == "mod" || rest == "abs":
			return alfaVal{typ: typ}, nil
		}
		return alfaVal{typ: "boolean"}, nil
	default:
		typ, v, err := a.literal(t, "")
		if err != nil {
			return alfaVal{}, err
		}
		attrValue(parent, typ, v)
		return alfaVal{typ: typ}, nil
	}
}

// compileALFA compiles ALFA source to an XACML 3.0 Policy or PolicySet.
// root names the top-level policy when the source defines several.
func compileALFA(src, root string) (*etree.Element, error) {
	toks, err := alfaLex(src)
	if err != nil {
		return nil, err
	}
	a := &alfaCompiler{toks: toks, attrs: map[string]alfaAttr{}, obls: map[string]string{}, advs: map[string]string{}, defs: map[string]*alfaDef{}, inlined: map[string]bool{}, lim: &alfaLimits{}}
	if err := a.declarations(""); err != nil {
		return nil, err
	}
	var top *alfaDef
	if root != "" {
		if top = a.defs[root]; top == nil {
			return nil, fmt.Errorf("no policy or policyset named %s", root)
		}
	} else {
		// The one top-level definition no other definition refers to.
		referenced := map[string]bool{}
		for _, d := range a.order {
			for _, t := range d.toks {
				if t.kind == "ident" && a.defs[t.val] != nil && t.val != d.name {
					referenced[t.val] = true
				}
			}
		}
		var cands []string
		for _, d := range a.order {
			if !referenced[d.name] {
				cands = append(cands, d.name)
				top = d
			}
		}
		if len(cands) != 1 {
			return nil, fmt.Errorf("the source defines %d top-level policies (%s): pass alfa_root to pick one", len(cands), strings.Join(cands, ", "))
		}
	}
	if top == nil {
		return nil, errors.New("the source defines no policy or policyset")
	}
	doc := etree.NewDocument()
	holder := doc.CreateElement("x")
	if err := a.build(top, holder); err != nil {
		return nil, err
	}
	el := holder.ChildElements()[0]
	el.CreateAttr("xmlns", "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17")
	return el, nil
}
