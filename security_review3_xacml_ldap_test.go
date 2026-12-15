package main

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/beevik/etree"
	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// within runs f and fails the test if it does not return in d. A run that
// overruns keeps going in the background until the test binary exits.
func within(t *testing.T, d time.Duration, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("did not return within %s", d)
	}
}

// ---- ALFA nesting depth ----

func TestSecReview3ALFANestingDepth(t *testing.T) {
	const n = 10000
	src := "namespace n { policy p { apply denyOverrides rule { permit condition " +
		strings.Repeat("(", n) + "true" + strings.Repeat(")", n) + " } } }"
	_, err := runOp(context.Background(), findOp("xacml.evaluate"), M{"policy": src}, false, nil)
	if err == nil || !strings.Contains(err.Error(), "ALFA:") || !strings.Contains(err.Error(), "nested more than") {
		t.Fatalf("10000 nested parentheses: want an ALFA nesting error, got %v", err)
	}
	// Ordinary nesting still compiles.
	ok := "namespace n { policy p { apply denyOverrides rule { permit condition " +
		strings.Repeat("(", 50) + "not(true)" + strings.Repeat(")", 50) + " } } }"
	if _, err := runOp(context.Background(), findOp("xacml.evaluate"), M{"policy": ok}, false, nil); err != nil {
		t.Fatalf("50 levels: %v", err)
	}
	// Nested namespaces and nested policy sets are bounded the same way.
	ns := strings.Repeat("namespace a { ", 1000) + "policy p { apply denyOverrides rule { permit } }" + strings.Repeat(" }", 1000)
	if _, err := runOp(context.Background(), findOp("xacml.evaluate"), M{"policy": ns}, false, nil); err == nil || !strings.Contains(err.Error(), "nested more than") {
		t.Fatalf("1000 nested namespaces: want a nesting error, got %v", err)
	}
}

// ---- XACML / ALFA reference DAGs ----

func alfaDAG(n int) string {
	var b strings.Builder
	b.WriteString("namespace n { policy P0 { apply denyOverrides rule { permit } }\n")
	for k := 1; k <= n; k++ {
		fmt.Fprintf(&b, "policyset P%d { apply firstApplicable P%d P%d }\n", k, k-1, k-1)
	}
	b.WriteString("}")
	return b.String()
}

func xacmlVarDAG(n int) string {
	var b strings.Builder
	b.WriteString(`<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="vars" Version="1.0" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides"><Target/>`)
	fmt.Fprintf(&b, `<VariableDefinition VariableId="v0"><AttributeValue DataType="%s">a</AttributeValue></VariableDefinition>`, xsString)
	for k := 1; k <= n; k++ {
		fmt.Fprintf(&b, `<VariableDefinition VariableId="v%d"><Apply FunctionId="%sstring-concatenate"><VariableReference VariableId="v%d"/><VariableReference VariableId="v%d"/></Apply></VariableDefinition>`, k, fnPrefix, k-1, k-1)
	}
	fmt.Fprintf(&b, `<Rule RuleId="r" Effect="Permit"><Condition><Apply FunctionId="%sstring-equal"><VariableReference VariableId="v%d"/><AttributeValue DataType="%s">x</AttributeValue></Apply></Condition></Rule></Policy>`, fnPrefix, n, xsString)
	return b.String()
}

func xacmlSetDAG(n int) string {
	const alg = "urn:oasis:names:tc:xacml:3.0:policy-combining-algorithm:deny-overrides"
	var b strings.Builder
	fmt.Fprintf(&b, `<PolicySet xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicySetId="root" Version="1.0" PolicyCombiningAlgId="%s"><Target/>`, alg)
	for k := n; k >= 1; k-- {
		fmt.Fprintf(&b, `<PolicySet PolicySetId="S%d" Version="1.0" PolicyCombiningAlgId="%s"><Target/><PolicySetIdReference>S%d</PolicySetIdReference><PolicySetIdReference>S%d</PolicySetIdReference></PolicySet>`, k, alg, k-1, k-1)
	}
	fmt.Fprintf(&b, `<PolicySet PolicySetId="S0" Version="1.0" PolicyCombiningAlgId="%s"><Target/><Policy PolicyId="p0" Version="1.0" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides"><Target/>%s</Policy></PolicySet>`, alg, xrule("r", "Permit", "NA"))
	b.WriteString(`</PolicySet>`)
	return b.String()
}

func TestSecReview3XACMLDagBudget(t *testing.T) {
	t.Run("alfa policyset DAG", func(t *testing.T) {
		within(t, 5*time.Second, func() {
			_, err := runOp(context.Background(), findOp("xacml.evaluate"), M{"policy": alfaDAG(30), "alfa_root": "P30"}, false, nil)
			if err == nil || !strings.Contains(err.Error(), "expand to more than") {
				t.Errorf("ALFA DAG n=30: want an expansion error, got %v", err)
			}
		})
		// A small DAG still compiles.
		if _, err := runOp(context.Background(), findOp("xacml.evaluate"), M{"policy": alfaDAG(4), "alfa_root": "P4"}, false, nil); err != nil {
			t.Errorf("ALFA DAG n=4: %v", err)
		}
	})
	t.Run("VariableReference DAG", func(t *testing.T) {
		within(t, 5*time.Second, func() {
			res, err := runOp(context.Background(), findOp("xacml.evaluate"), M{"policy": xacmlVarDAG(30), "request": subjectRequest("a@med.example.com")}, false, nil)
			if err != nil {
				t.Errorf("variable DAG n=30: %v", err)
				return
			}
			if res["decision"] != "Indeterminate" || !strings.Contains(fmt.Sprint(res["status"]), "more than") {
				t.Errorf("variable DAG n=30: want Indeterminate for an over-long string, got %v %v", res["decision"], res["status"])
			}
		})
		// Memoized, a small DAG evaluates normally: v4 is 16 a's, not x.
		res, err := runOp(context.Background(), findOp("xacml.evaluate"), M{"policy": xacmlVarDAG(4), "request": subjectRequest("a@med.example.com")}, false, nil)
		if err != nil || res["decision"] != "NotApplicable" {
			t.Errorf("variable DAG n=4: %v %v %v", err, res["decision"], res["status"])
		}
	})
	t.Run("PolicySetIdReference DAG", func(t *testing.T) {
		within(t, 5*time.Second, func() {
			res, err := runOp(context.Background(), findOp("xacml.evaluate"), M{"policy": xacmlSetDAG(30), "request": subjectRequest("a@med.example.com")}, false, nil)
			if err != nil {
				t.Errorf("policy set DAG n=30: %v", err)
				return
			}
			if res["decision"] != "Indeterminate" || !strings.Contains(fmt.Sprint(res["status"]), "evaluation stopped") {
				t.Errorf("policy set DAG n=30: want Indeterminate from the step budget, got %v %v", res["decision"], res["status"])
			}
			if tr, _ := res["trace"].([]M); len(tr) > xacmlMaxTrace {
				t.Errorf("trace has %d entries, more than %d", len(tr), xacmlMaxTrace)
			}
		})
	})
	t.Run("cancelled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		within(t, 5*time.Second, func() {
			res, err := runOp(ctx, findOp("xacml.evaluate"), M{"policy": xacmlSetDAG(30), "request": subjectRequest("a@med.example.com")}, false, nil)
			if err != nil || res["decision"] != "Indeterminate" || !strings.Contains(fmt.Sprint(res["status"]), "cancelled") {
				t.Errorf("cancelled: want Indeterminate (cancelled), got %v %v %v", err, res["decision"], res["status"])
			}
		})
	})
}

// ---- AttributeSelector node-set semantics ----

func TestSecReview3XPathNodeSetDedup(t *testing.T) {
	d := etree.NewDocument()
	if err := d.ReadFromString("<Content>" + strings.Repeat(`<e xmlns="">`, 30) + "v" + strings.Repeat("</e>", 30) + "</Content>"); err != nil {
		t.Fatal(err)
	}
	none := func(string) (string, bool) { return "", false }
	for path, want := range map[string]int{"//e": 30, "//e//e": 29, "//e//e//e": 28, "//e//e//e//e//e": 26} {
		steps, err := compileXPath(path, none)
		if err != nil {
			t.Fatal(err)
		}
		got, err := evalXPath(d.Root(), steps)
		if err != nil || len(got) != want {
			t.Errorf("%s over a 30-chain: got %d nodes (%v), want %d", path, len(got), err, want)
			continue
		}
		// Document order: each node is the parent of the next.
		for i := 1; i < len(got); i++ {
			if got[i].el.Parent() != got[i-1].el {
				t.Errorf("%s: node %d is not in document order", path, i)
				break
			}
		}
	}
	if _, err := compileXPath(strings.Repeat("/e", xpMaxSteps+1), none); err == nil {
		t.Errorf("a path of %d steps compiled", xpMaxSteps+1)
	}

	// '//b/..' selects the one a, so one-and-only succeeds and the rule permits.
	policy := `<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="p" Version="1.0" RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit"><Target/>` +
		`<Rule RuleId="r" Effect="Permit"><Condition><Apply FunctionId="` + fnPrefix + `string-equal"><Apply FunctionId="` + fnPrefix + `string-one-and-only">` +
		`<AttributeSelector Category="urn:oasis:names:tc:xacml:3.0:attribute-category:resource" Path="//b/.." DataType="` + xsString + `" MustBePresent="true"/></Apply>` +
		`<AttributeValue DataType="` + xsString + `">xy</AttributeValue></Apply></Condition></Rule></Policy>`
	request := `<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" CombinedDecision="false" ReturnPolicyIdList="false">` +
		`<Attributes Category="urn:oasis:names:tc:xacml:3.0:attribute-category:resource"><Content><a xmlns=""><b>x</b><b>y</b></a></Content></Attributes></Request>`
	res, err := runOp(context.Background(), findOp("xacml.evaluate"), M{"policy": policy, "request": request}, false, nil)
	if err != nil || res["decision"] != "Permit" {
		t.Fatalf("one-and-only(//b/..): want Permit, got %v %v %v", err, res["decision"], res["status"])
	}
}

// ---- LDAP writes with a stored bind password over MCP ----

// Over MCP, the stored ldap_password binds for reads only: every write
// (and with it any password, key or group change) needs it in the call.
func TestSecReview3LDAPStoredBindWrites(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const admin, alice = "cn=admin,dc=example,dc=com", "uid=alice,ou=people,dc=example,dc=com"
	d := newMockDirectory(t)
	t.Setenv("IDPDBG_LDAP_PASSWORD", "adminpw") // dummy stored secret of the mock
	t.Setenv("IDPDBG_ALLOWED_HOSTS", d.addr)
	ctx := context.Background()
	base := M{"url": d.addr, "bind_dn": admin}
	with := func(extra M) M {
		m := M{}
		for k, v := range base {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	writes := []struct {
		op   string
		args M
	}{
		{"ldap.passwd", M{"user_dn": alice}},
		{"ldap.passwd", M{"user_dn": alice, "new_password": "chosen-by-caller"}},
		{"ldap.modify", M{"dn": alice, "changes": []any{map[string]any{"op": "add", "attr": "msDS-KeyCredentialLink", "values": []any{"x"}}}}},
		{"ldap.modify", M{"dn": "cn=admins,dc=example,dc=com", "changes": []any{map[string]any{"op": "add", "attr": "member", "values": []any{alice}}}}},
		{"ldap.modify", M{"dn": alice, "changes": []any{map[string]any{"op": "replace", "attr": "description", "values": []any{"x"}}}}},
		{"ldap.add", M{"dn": "uid=mallory,ou=people,dc=example,dc=com", "attributes": map[string]any{"objectClass": "inetOrgPerson", "uid": "mallory", "userPassword": "x"}}},
		{"ldap.delete", M{"dn": alice}},
		{"ldap.rename", M{"dn": alice, "new_rdn": "uid=alice2"}},
	}
	for _, w := range writes {
		res, err := runOp(ctx, findOp(w.op), with(w.args), false, nil)
		if err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("%s %v with the stored bind over MCP: want a refusal, got %v %v", w.op, w.args, err, res)
		}
	}

	// Reads still use the stored bind.
	res, err := runOp(ctx, findOp("ldap.search"), with(M{"base_dn": "dc=example,dc=com", "filter": "(uid=alice)"}), false, nil)
	if err != nil || hasFailure(res) {
		t.Errorf("ldap.search with the stored bind: %v %v", err, res["checks"])
	}
	// The CLI may write with it.
	res, err = runOp(ctx, findOp("ldap.modify"), with(M{"dn": alice, "changes": []any{map[string]any{"op": "replace", "attr": "description", "values": []any{"cli"}}}}), true, nil)
	if err != nil || hasFailure(res) {
		t.Errorf("ldap.modify from the CLI: %v %v", err, res["checks"])
	}
	// With ldap_password passed in the call the caller holds the authority.
	t.Setenv("IDPDBG_LDAP_PASSWORD", "")
	res, err = runOp(ctx, findOp("ldap.passwd"), with(M{"ldap_password": "adminpw", "user_dn": "uid=user2,ou=people,dc=example,dc=com"}), false, nil)
	if g, _ := res["generated_password"].(string); err != nil || !strings.HasPrefix(g, "gen-") {
		t.Errorf("explicit ldap_password: want the generated password, got %q %v", g, err)
	}
	res, err = runOp(ctx, findOp("ldap.modify"), with(M{"ldap_password": "adminpw", "dn": alice, "changes": []any{map[string]any{"op": "replace", "attr": "description", "values": []any{"x"}}}}), false, nil)
	if err != nil || hasFailure(res) {
		t.Errorf("explicit ldap_password with ldap.modify: %v %v", err, res["checks"])
	}
}

// ---- paged ldap.search ----

// endlessPager answers binds, and every search with one entry and a fresh
// paging cookie until maxPages pages were served.
type endlessPager struct {
	addr     string
	pages    atomic.Int64
	abandons atomic.Int64
}

func newEndlessPager(t *testing.T, maxPages int64, delay time.Duration) *endlessPager {
	s := &endlessPager{}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	s.addr = "ldap://" + l.Addr().String()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				for {
					p, err := ber.ReadPacket(conn)
					if err != nil || len(p.Children) < 2 {
						return
					}
					id, op := pint(p.Children[0]), p.Children[1]
					switch op.Tag {
					case ldap.ApplicationBindRequest:
						conn.Write(envelope(id, ldapResult(ldap.ApplicationBindResponse, 0, "")))
					case ldap.ApplicationSearchRequest:
						var pg *ldap.ControlPaging
						if len(p.Children) > 2 {
							for _, c := range p.Children[2].Children {
								if ctl, err := ldap.DecodeControl(c); err == nil {
									if x, ok := ctl.(*ldap.ControlPaging); ok {
										pg = x
									}
								}
							}
						}
						if pg != nil && pg.PagingSize == 0 {
							s.abandons.Add(1)
							conn.Write(envelope(id, ldapResult(ldap.ApplicationSearchResultDone, 0, ""), &ldap.ControlPaging{}))
							continue
						}
						n := s.pages.Add(1)
						time.Sleep(delay)
						e := &mockEntry{dn: fmt.Sprintf("cn=e%d,dc=x", n), attrs: map[string][]string{"cn": {"e"}}, names: map[string]string{"cn": "cn"}}
						conn.Write(envelope(id, entryPacket(e, nil)))
						next := &ldap.ControlPaging{}
						if n < maxPages {
							next.SetCookie([]byte("c"))
						}
						conn.Write(envelope(id, ldapResult(ldap.ApplicationSearchResultDone, 0, ""), next))
					default:
						return
					}
				}
			}(conn)
		}
	}()
	return s
}

func TestSecReview3LDAPPagedLimit(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	s := newEndlessPager(t, 2000, 0)
	var res M
	var err error
	within(t, 10*time.Second, func() {
		res, err = runOp(context.Background(), findOp("ldap.search"), M{"url": s.addr, "base_dn": "dc=x", "limit": 1, "page_size": 1}, false, nil)
	})
	if requests := s.pages.Load() + s.abandons.Load(); requests > 2 {
		t.Fatalf("limit=1 page_size=1: %d search requests (%d pages, %d abandons), want at most 2", requests, s.pages.Load(), s.abandons.Load())
	}
	if err != nil || res["count"] != 1 || res["truncated"] != true {
		t.Errorf("limit=1: err=%v count=%v truncated=%v", err, res["count"], res["truncated"])
	}
	// A search that ends on its own is not truncated.
	s2 := newEndlessPager(t, 3, 0)
	res, err = runOp(context.Background(), findOp("ldap.search"), M{"url": s2.addr, "base_dn": "dc=x", "limit": 10, "page_size": 1}, false, nil)
	if err != nil || res["count"] != 3 || res["truncated"] != false || s2.abandons.Load() != 0 {
		t.Errorf("3 pages: err=%v count=%v truncated=%v abandons=%d", err, res["count"], res["truncated"], s2.abandons.Load())
	}
}

func TestSecReview3LDAPPagedCancel(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	s := newEndlessPager(t, 1<<30, 2*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := runOp(ctx, findOp("ldap.search"), M{"url": s.addr, "base_dn": "dc=x", "limit": 1 << 20, "page_size": 1}, false, nil)
		done <- err
	}()
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Errorf("cancelled search returned no error")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("paged search still running 2s after cancel (%d pages served)", s.pages.Load())
	}
}
