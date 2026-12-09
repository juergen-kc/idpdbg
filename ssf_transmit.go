package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Shared Signals the other way round: idpdbg as a transmitter (SSF 1.0, CAEP
// Interoperability Profile 1.0), so that a receiver can be tested. It serves
// the configuration, keys, stream management, verification and poll
// endpoints on localhost, pushes to the receiver's endpoint, sends the
// events asked for (and, with tamper, broken ones), and reports how the
// receiver behaved.

const (
	ssfTxProfileRef = "CAEP Interoperability Profile 1.0"
	ssfTxDefaultAud = "https://receiver.idpdbg.test"
)

// txSET is a SET idpdbg sent, and what the receiver made of it.
type txSET struct {
	JTI, Token, Event, Stream string
	Tamper                    string // "" for a good SET
	Verdict                   string // acknowledged, rejected, accepted, error...
	Detail                    string
	delivered                 bool
}

type txStream struct {
	Config   M
	Status   string
	queue    []string // jtis, oldest first
	push     bool
	endpoint string
	auth     string
}

type ssfTransmitter struct {
	mu        sync.Mutex
	c         *Ctx
	issuer    string
	token     string
	audience  string
	kid       string
	key       *rsa.PrivateKey
	other     *rsa.PrivateKey // signs the unknown_kid tamper
	events    []string        // full event type URIs to send
	tampers   []string
	subject   M
	streams   map[string]*txStream
	sets      map[string]*txSET
	order     []string
	requests  []M
	seen      map[string]bool // what the receiver did
	problems  []string        // receiver mistakes worth a check of their own
	sentFirst map[string]bool // streams that got their events
	pushHTTP  *http.Client
	wake      chan struct{}
	deleted   bool
}

var txEventBodies = map[string]M{
	"session-revoked":          {},
	"credential-change":        {"credential_type": "password", "change_type": "update"},
	"device-compliance-change": {"previous_status": "compliant", "current_status": "not-compliant"},
	"assurance-level-change":   {"namespace": "NIST-AAL", "current_level": "nist-aal2", "previous_level": "nist-aal1", "change_direction": "increase"},
	"token-claims-change":      {"claims": M{"role": "auditor"}},
	"session-established":      {},
	"session-presented":        {},
	"risk-level-change":        {"principal": "USER", "current_level": "HIGH", "previous_level": "LOW", "risk_reason": "idpdbg test event"},
}

// txEventType expands a short CAEP name to its URI; RISC and SSF URIs pass.
func txEventType(s string) (string, error) {
	if strings.Contains(s, "://") {
		if _, ok := knownEvents[s]; !ok {
			return "", fmt.Errorf("events: %s is not a CAEP, RISC or SSF event type idpdbg knows", s)
		}
		return s, nil
	}
	if _, ok := txEventBodies[s]; ok {
		return caepBase + s, nil
	}
	return "", fmt.Errorf("events: %q is not a CAEP event (session-revoked, credential-change, device-compliance-change, ...), or give the full event type URI", s)
}

func (t *ssfTransmitter) eventBody(typ string) M {
	short := typ[strings.LastIndex(typ, "/")+1:]
	b := M{"event_timestamp": time.Now().Unix()}
	if strings.HasPrefix(typ, caepBase) {
		b["initiating_entity"] = "admin"
		b["reason_admin"] = M{"en": "idpdbg test event"}
		for k, v := range txEventBodies[short] {
			b[k] = v
		}
		return b
	}
	for _, m := range knownEvents[typ] { // RISC: fill what the type requires
		b[m] = "password"
	}
	return b
}

func (t *ssfTransmitter) sign(key *rsa.PrivateKey, kid string, claims M) string {
	tok, err := signJWS(key, "RS256", M{"typ": "secevent+jwt", "kid": kid}, claims)
	if err != nil {
		panic(err) // RS256 with idpdbg's own key cannot fail
	}
	return tok
}

// enqueue makes a SET for a stream and queues it. Called with t.mu held.
func (t *ssfTransmitter) enqueue(s *txStream, typ string, body M, sub any, tamper string) {
	jti := randToken(16)
	claims := M{"iss": t.issuer, "aud": t.audience, "iat": time.Now().Unix(), "jti": jti, "txn": randToken(8),
		"sub_id": sub, "events": M{typ: body}}
	key, kid := t.key, t.kid
	switch tamper {
	case "wrong_issuer":
		claims["iss"] = "https://transmitter.evil.example"
	case "wrong_audience":
		claims["aud"] = "https://someone-else.example"
	case "unknown_kid":
		key, kid = t.other, "idpdbg-unknown-key"
	}
	tok := t.sign(key, kid, claims)
	if tamper == "bad_signature" {
		b := []byte(tok)
		i := strings.LastIndex(tok, ".") + 5
		if b[i] == 'A' {
			b[i] = 'B'
		} else {
			b[i] = 'A'
		}
		tok = string(b)
	}
	sid := str(s.Config["stream_id"])
	t.sets[jti] = &txSET{JTI: jti, Token: tok, Event: typ, Stream: sid, Tamper: tamper}
	t.order = append(t.order, jti)
	s.queue = append(s.queue, jti)
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

func (t *ssfTransmitter) note(r *http.Request, status int) {
	t.requests = append(t.requests, M{"method": r.Method, "path": r.URL.Path, "status": status, "at": time.Now().UTC().Format(time.RFC3339)})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func ssfError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, M{"error": code, "error_description": desc})
}

// authorized checks the bearer token (CAEP Interoperability Profile §2.7.2:
// only in the Authorization header). Called with t.mu held.
func (t *ssfTransmitter) authorized(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Query().Get("access_token") != "" {
		t.seen["token_in_query"] = true
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_request"`)
		ssfError(w, 401, "invalid_request", "access tokens are only accepted in the Authorization header")
		t.note(r, 401)
		return false
	}
	if r.Header.Get("Authorization") != "Bearer "+t.token {
		t.seen["bad_token"] = true
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		ssfError(w, 401, "invalid_token", "missing or wrong bearer token")
		t.note(r, 401)
		return false
	}
	return true
}

func (t *ssfTransmitter) streamFor(w http.ResponseWriter, r *http.Request, id string) *txStream {
	s := t.streams[id]
	if s == nil {
		ssfError(w, 404, "not_found", "no stream "+id)
		t.note(r, 404)
	}
	return s
}

func (t *ssfTransmitter) metadata() M {
	return M{
		"spec_version": "1_0", "issuer": t.issuer, "jwks_uri": t.issuer + "/jwks.json",
		"delivery_methods_supported": []string{ssfPush, ssfPoll},
		"configuration_endpoint":     t.issuer + "/ssf/stream", "status_endpoint": t.issuer + "/ssf/status",
		"add_subject_endpoint": t.issuer + "/ssf/subjects:add", "remove_subject_endpoint": t.issuer + "/ssf/subjects:remove",
		"verification_endpoint": t.issuer + "/ssf/verify",
		"authorization_schemes": []M{{"spec_urn": "urn:ietf:rfc:6749"}},
		"default_subjects":      "ALL",
	}
}

func (t *ssfTransmitter) supported() []string {
	var out []string
	for k := range txEventBodies {
		out = append(out, caepBase+k)
	}
	for k := range knownEvents {
		if strings.HasPrefix(k, riscBase) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// pushAllowed keeps the transmitter from posting to arbitrary hosts over MCP:
// there a receiver may only push-subscribe a loopback endpoint.
func (t *ssfTransmitter) pushAllowed(u *url.URL) bool {
	if t.c.CLI {
		return true
	}
	// Only the literal name: a *.localhost name goes to the resolver, which
	// need not answer with a loopback address.
	h := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func (t *ssfTransmitter) handleStream(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.authorized(w, r) {
		return
	}
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		var body M
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
			ssfError(w, 400, "invalid_request", "the body is not a JSON object")
			t.note(r, 400)
			t.problems = append(t.problems, r.Method+" stream: the body is not a JSON object")
			return
		}
		var s *txStream
		if r.Method == http.MethodPost {
			s = &txStream{Config: M{"stream_id": randToken(12), "iss": t.issuer, "aud": t.audience}, Status: "enabled"}
		} else if s = t.streamFor(w, r, str(body["stream_id"])); s == nil {
			return
		}
		t.seen[map[string]string{"POST": "created", "PUT": "replaced", "PATCH": "updated"}[r.Method]] = true
		if d, ok := body["delivery"].(map[string]any); ok || r.Method != http.MethodPatch {
			method := ssfPoll // the profile: no delivery means poll
			if ok {
				method = str(d["method"])
			}
			switch method {
			case ssfPoll:
				s.push, s.endpoint, s.auth = false, "", ""
				s.Config["delivery"] = M{"method": ssfPoll, "endpoint_url": t.issuer + "/ssf/poll/" + str(s.Config["stream_id"])}
			case ssfPush:
				u, err := url.Parse(str(d["endpoint_url"]))
				switch {
				case err != nil || u.Host == "":
					ssfError(w, 400, "invalid_request", "push delivery needs an absolute endpoint_url")
					t.problems = append(t.problems, "push stream without an absolute endpoint_url")
					t.note(r, 400)
					return
				case u.Scheme != "https":
					ssfError(w, 400, "invalid_request", "push delivery requires an https endpoint_url (RFC 8935 §5.3)")
					t.problems = append(t.problems, "push endpoint_url is not https: "+u.String())
					t.note(r, 400)
					return
				case !t.pushAllowed(u):
					ssfError(w, 400, "invalid_request", "over MCP idpdbg pushes only to a loopback endpoint")
					t.note(r, 400)
					return
				}
				s.push, s.endpoint, s.auth = true, u.String(), str(d["authorization_header"])
				dc := M{"method": ssfPush, "endpoint_url": s.endpoint}
				if s.auth == "" {
					t.problems = append(t.problems, "push stream without authorization_header: anyone who learns the endpoint can post SETs to it")
				}
				s.Config["delivery"] = dc
			default:
				ssfError(w, 400, "invalid_request", "delivery.method must be "+ssfPush+" or "+ssfPoll)
				t.problems = append(t.problems, "unknown delivery method "+method)
				t.note(r, 400)
				return
			}
		}
		if req, ok := body["events_requested"].([]any); ok || r.Method != http.MethodPatch {
			var requested, delivered []string
			sup := t.supported()
			for _, e := range req {
				requested = append(requested, fmt.Sprint(e))
				if contains(sup, fmt.Sprint(e)) {
					delivered = append(delivered, fmt.Sprint(e))
				} else {
					t.problems = append(t.problems, "asked for an event type idpdbg does not send: "+fmt.Sprint(e))
				}
			}
			s.Config["events_requested"], s.Config["events_delivered"] = requested, delivered
		}
		if d, ok := body["description"]; ok {
			s.Config["description"] = d
		}
		s.Config["events_supported"] = t.supported()
		t.streams[str(s.Config["stream_id"])] = s
		status := 200
		if r.Method == http.MethodPost {
			status = 201
		}
		writeJSON(w, status, s.Config)
		t.note(r, status)
	case http.MethodGet:
		t.seen["read"] = true
		if id := r.URL.Query().Get("stream_id"); id != "" {
			if s := t.streamFor(w, r, id); s != nil {
				writeJSON(w, 200, s.Config)
				t.note(r, 200)
			}
			return
		}
		all := []M{} // an empty list, not null, when there are none
		for _, s := range t.streams {
			all = append(all, s.Config)
		}
		writeJSON(w, 200, all)
		t.note(r, 200)
	case http.MethodDelete:
		id := r.URL.Query().Get("stream_id")
		if s := t.streamFor(w, r, id); s != nil {
			delete(t.streams, id)
			t.seen["deleted"], t.deleted = true, true
			w.WriteHeader(204)
			t.note(r, 204)
		}
	default:
		ssfError(w, 405, "invalid_request", "method not allowed")
		t.note(r, 405)
	}
}

func (t *ssfTransmitter) handleStatus(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.authorized(w, r) {
		return
	}
	if r.Method == http.MethodGet {
		t.seen["status_read"] = true
		if s := t.streamFor(w, r, r.URL.Query().Get("stream_id")); s != nil {
			writeJSON(w, 200, M{"stream_id": s.Config["stream_id"], "status": s.Status})
			t.note(r, 200)
		}
		return
	}
	var body M
	json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	s := t.streamFor(w, r, str(body["stream_id"]))
	if s == nil {
		return
	}
	switch st := str(body["status"]); st {
	case "enabled", "paused", "disabled":
		t.seen["status_set"] = true
		s.Status = st
		writeJSON(w, 200, M{"stream_id": s.Config["stream_id"], "status": st, "reason": body["reason"]})
		t.note(r, 200)
	default:
		ssfError(w, 400, "invalid_request", "status must be enabled, paused or disabled")
		t.problems = append(t.problems, "set an unknown stream status "+st)
		t.note(r, 400)
	}
}

func (t *ssfTransmitter) handleSubjects(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.authorized(w, r) {
		return
	}
	var body M
	json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	if t.streamFor(w, r, str(body["stream_id"])) == nil {
		return
	}
	var cs Checks
	checkSubject(&cs, "subject", body["subject"])
	for _, ck := range cs {
		if ck.Status == "fail" {
			t.problems = append(t.problems, "a subject it added or removed: "+ck.Name+" "+ck.Detail)
		}
	}
	t.seen[strings.TrimPrefix(r.URL.Path, "/ssf/")] = true
	w.WriteHeader(200)
	t.note(r, 200)
}

func (t *ssfTransmitter) handleVerify(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.authorized(w, r) {
		return
	}
	var body M
	json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	s := t.streamFor(w, r, str(body["stream_id"]))
	if s == nil {
		return
	}
	t.seen["verification"] = true
	ev := M{}
	if st, ok := body["state"]; ok {
		ev["state"] = st
	}
	sid := str(s.Config["stream_id"])
	t.enqueue(s, ssfEvBase+"verification", ev, M{"format": "opaque", "id": sid}, "")
	// The events asked for follow the first verification, then the broken
	// ones: a receiver that verifies its stream is ready for them.
	if !t.sentFirst[sid] {
		t.sentFirst[sid] = true
		delivered, _ := s.Config["events_delivered"].([]string)
		for _, typ := range t.events {
			if len(delivered) > 0 && !contains(delivered, typ) {
				continue
			}
			t.enqueue(s, typ, t.eventBody(typ), t.subject, "")
		}
		for _, tm := range t.tampers {
			t.enqueue(s, caepBase+"session-revoked", t.eventBody(caepBase+"session-revoked"), t.subject, tm)
		}
	}
	w.WriteHeader(204)
	t.note(r, 204)
}

// handlePoll is RFC 8936: acknowledgements and errors in, SETs out.
func (t *ssfTransmitter) handlePoll(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	if !t.authorized(w, r) {
		t.mu.Unlock()
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/ssf/poll/")
	s := t.streamFor(w, r, id)
	if s == nil || s.push {
		if s != nil {
			ssfError(w, 400, "invalid_request", "this stream delivers by push")
			t.note(r, 400)
		}
		t.mu.Unlock()
		return
	}
	t.seen["polled"] = true
	var body struct {
		Ack               []string                     `json:"ack"`
		SetErrs           map[string]map[string]string `json:"setErrs"`
		MaxEvents         *int                         `json:"maxEvents"`
		ReturnImmediately bool                         `json:"returnImmediately"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil && err != io.EOF {
		ssfError(w, 400, "invalid_request", "the poll request is not JSON")
		t.problems = append(t.problems, "a poll request that is not JSON")
		t.note(r, 400)
		t.mu.Unlock()
		return
	}
	for _, j := range body.Ack {
		set := t.sets[j]
		switch {
		case set == nil || set.Stream != id || !set.delivered:
			t.problems = append(t.problems, "acknowledged a jti it was never sent: "+j)
		case set.Tamper != "":
			set.Verdict, set.Detail = "accepted", "acknowledged"
		default:
			set.Verdict = "acknowledged"
		}
	}
	for j, e := range body.SetErrs {
		set := t.sets[j]
		switch {
		case set == nil || set.Stream != id:
			t.problems = append(t.problems, "reported an error for a jti it was never sent: "+j)
		case set.Tamper != "":
			set.Verdict, set.Detail = "rejected", e["err"]+": "+e["description"]
		default:
			set.Verdict, set.Detail = "error", e["err"]+": "+e["description"]
		}
	}
	max := 10
	if body.MaxEvents != nil {
		max = *body.MaxEvents
	}
	collect := func() (M, bool) {
		sets := M{}
		more := false
		for _, j := range s.queue {
			if set := t.sets[j]; set.Verdict == "" {
				if len(sets) == max {
					more = true
					break
				}
				sets[j] = set.Token
				set.delivered = true
			}
		}
		return sets, more
	}
	sets, more := collect()
	t.mu.Unlock()
	if len(sets) == 0 && !body.ReturnImmediately && max > 0 { // long poll, briefly
		select {
		case <-t.wake:
		case <-time.After(3 * time.Second):
		case <-r.Context().Done():
		}
		t.mu.Lock()
		sets, more = collect()
		t.mu.Unlock()
	}
	t.mu.Lock()
	writeJSON(w, 200, M{"sets": sets, "moreAvailable": more})
	t.note(r, 200)
	t.mu.Unlock()
}

// pushLoop delivers each push stream's queue (RFC 8935).
func (t *ssfTransmitter) pushLoop(ctx context.Context) {
	for {
		t.mu.Lock()
		type job struct {
			set            *txSET
			endpoint, auth string
		}
		var jobs []job
		for _, s := range t.streams {
			if !s.push || s.Status != "enabled" {
				continue
			}
			for _, j := range s.queue {
				if set := t.sets[j]; set.Verdict == "" && !set.delivered {
					set.delivered = true
					jobs = append(jobs, job{set, s.endpoint, s.auth})
				}
			}
		}
		t.mu.Unlock()
		for _, jb := range jobs {
			req, err := http.NewRequestWithContext(ctx, "POST", jb.endpoint, strings.NewReader(jb.set.Token))
			if err != nil {
				t.mu.Lock()
				jb.set.Verdict, jb.set.Detail = "undelivered", err.Error()
				t.mu.Unlock()
				continue
			}
			req.Header.Set("Content-Type", "application/secevent+jwt")
			req.Header.Set("Accept", "application/json")
			if jb.auth != "" {
				req.Header.Set("Authorization", jb.auth)
			}
			resp, err := t.pushHTTP.Do(req)
			t.mu.Lock()
			switch {
			case err != nil:
				jb.set.Verdict, jb.set.Detail = "undelivered", err.Error()
			default:
				b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
				resp.Body.Close()
				var e map[string]any
				json.Unmarshal(b, &e)
				code := str(e["err"])
				switch {
				case resp.StatusCode == 202 && jb.set.Tamper == "":
					jb.set.Verdict = "acknowledged"
				case resp.StatusCode == 202:
					jb.set.Verdict, jb.set.Detail = "accepted", "HTTP 202"
				case jb.set.Tamper != "" && resp.StatusCode == 400:
					jb.set.Verdict, jb.set.Detail = "rejected", strings.TrimSpace(code+": "+str(e["description"]))
				default:
					jb.set.Verdict, jb.set.Detail = "error", fmt.Sprintf("HTTP %d %s", resp.StatusCode, strings.TrimSpace(string(b)))
				}
			}
			t.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.wake:
		case <-time.After(300 * time.Millisecond):
		}
	}
}

// resolved: every SET has a verdict.
func (t *ssfTransmitter) resolved() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.sets) == 0 {
		return false
	}
	for _, s := range t.sets {
		if s.Verdict == "" {
			return false
		}
	}
	return true
}

// expectedPushErr is the RFC 8935 §2.4 error code that fits each broken SET.
var expectedPushErr = map[string]string{"bad_signature": "invalid_key", "unknown_kid": "invalid_key", "wrong_issuer": "invalid_issuer", "wrong_audience": "invalid_audience"}

func (t *ssfTransmitter) report(cs *Checks, out M) {
	t.mu.Lock()
	defer t.mu.Unlock()
	cs.ok(t.seen["created"], "receiver created a stream", "", ssfRef+" §8.1.1.1")
	cs.ok(!t.seen["token_in_query"], "bearer token only in the Authorization header", "the receiver sent access_token in the URL", ssfTxProfileRef+" §2.7.2")
	if t.seen["bad_token"] {
		cs.add("bearer token", "info", "a request came without the right token and was refused", "RFC 6750 §3.1")
	}
	cs.ok(t.seen["verification"], "receiver requested stream verification", "", ssfTxProfileRef+" §2.4.5.2")
	var did []string
	for _, k := range []string{"read", "status_read", "status_set", "updated", "replaced", "subjects:add", "subjects:remove", "polled", "deleted"} {
		if t.seen[k] {
			did = append(did, strings.ReplaceAll(k, "_", " "))
		}
	}
	cs.add("stream management the receiver used", "info", strings.Join(did, ", "), ssfRef+" §8.1")
	for _, p := range t.problems {
		cs.add("receiver mistake", "fail", p, ssfRef+" §8.1")
	}
	var sets []M
	for _, j := range t.order {
		s := t.sets[j]
		short := s.Event[strings.LastIndex(s.Event, "/")+1:]
		e := M{"jti": s.JTI, "event": short, "verdict": s.Verdict}
		if s.Tamper != "" {
			e["tamper"] = s.Tamper
		}
		if s.Detail != "" {
			e["detail"] = s.Detail
		}
		sets = append(sets, e)
		switch {
		case s.Tamper == "":
			v := s.Verdict
			if v == "" {
				v = "no answer in time"
			}
			cs.ok(s.Verdict == "acknowledged", "receiver acknowledged "+short+" ("+s.JTI[:8]+")", strings.TrimSpace(v+" "+s.Detail), "RFC 8935 §2 / RFC 8936 §2.4")
		default:
			name := "receiver rejected the SET with " + strings.ReplaceAll(s.Tamper, "_", " ")
			switch s.Verdict {
			case "rejected":
				st, detail := "pass", s.Detail
				if want := expectedPushErr[s.Tamper]; want != "" && !strings.HasPrefix(s.Detail, want) {
					st, detail = "warn", s.Detail+" (RFC 8935 §2.4 has "+want+" for this)"
				}
				cs.add(name, st, detail, "RFC 8935 §2.4 / RFC 8936 §2.4")
			case "accepted":
				cs.add(name, "fail", "the receiver accepted it ("+s.Detail+")", "RFC 8417 §5")
			case "":
				cs.add(name, "fail", "no answer in time: the receiver neither acknowledged it nor reported an error", "RFC 8936 §2.4")
			default:
				cs.add(name, "warn", s.Verdict+" "+s.Detail, "RFC 8935 §2.4")
			}
		}
	}
	out["sets"] = sets
	out["requests"] = t.requests
}

func runSSFTransmit(c *Ctx) (M, error) {
	var events []string
	for _, e := range c.List("events") {
		typ, err := txEventType(e)
		if err != nil {
			return nil, err
		}
		events = append(events, typ)
	}
	for _, tm := range c.List("tamper") {
		if expectedPushErr[tm] == "" {
			return nil, fmt.Errorf("tamper %q: bad_signature, unknown_kid, wrong_issuer or wrong_audience", tm)
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	port := c.Int("port")
	issuer := fmt.Sprintf("https://localhost:%d", port)
	token := c.Str("receiver_token")
	generated := token == ""
	if generated {
		token = randToken(24)
	}
	if c.Rec != nil {
		c.Rec.addSecret(token)
	}
	subject := M{"format": "iss_sub", "iss": issuer, "sub": c.Str("subject")}
	if strings.Contains(c.Str("subject"), "@") {
		subject = M{"format": "email", "email": c.Str("subject")}
	}
	pushTLS := c.TLS.Clone()
	t := &ssfTransmitter{c: c, issuer: issuer, token: token, audience: c.Str("audience"), kid: "idpdbg-" + randToken(6), key: key, other: other,
		events: events, tampers: c.List("tamper"), subject: subject, streams: map[string]*txStream{}, sets: map[string]*txSET{},
		seen: map[string]bool{}, sentFirst: map[string]bool{}, wake: make(chan struct{}, 1),
		pushHTTP: &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: pushTLS, Proxy: nil},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/ssf-configuration", func(w http.ResponseWriter, r *http.Request) {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.seen["config"] = true
		writeJSON(w, 200, t.metadata())
		t.note(r, 200)
	})
	mux.HandleFunc("/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.seen["jwks"] = true
		jwk, _ := publicJWK(&key.PublicKey)
		jwk["kid"], jwk["alg"], jwk["use"] = t.kid, "RS256", "sig"
		writeJSON(w, 200, M{"keys": []M{jwk}})
		t.note(r, 200)
	})
	mux.HandleFunc("/ssf/stream", t.handleStream)
	mux.HandleFunc("/ssf/status", t.handleStatus)
	mux.HandleFunc("/ssf/subjects:add", t.handleSubjects)
	mux.HandleFunc("/ssf/subjects:remove", t.handleSubjects)
	mux.HandleFunc("/ssf/verify", t.handleVerify)
	mux.HandleFunc("/ssf/poll/", t.handlePoll)

	// A token from the profile or the environment is a stored secret: over
	// MCP it is never echoed to the caller.
	shown := token
	if !generated && !c.CLI && c.guard != nil {
		shown = "(from the profile or IDPDBG_RECEIVER_TOKEN; not shown over MCP)"
	}
	out := M{"issuer": issuer, "metadata_url": issuer + "/.well-known/ssf-configuration", "receiver_token": shown, "audience": t.audience}
	var cert *tls.Certificate
	if c.Str("tls_cert") != "" {
		pair, err := tls.X509KeyPair([]byte(c.Str("tls_cert")), []byte(c.Str("tls_key")))
		if err != nil {
			return nil, fmt.Errorf("tls_cert/tls_key: %w", err)
		}
		cert = &pair
	} else {
		var fp string
		if cert, fp, err = loopbackCert(); err != nil {
			return nil, err
		}
		out["tls_certificate_pem"] = certPEM(mustParseCert(cert.Certificate[0]))
		out["tls_certificate_sha256"] = fp
	}
	stop, err := serveLoopbackTLS(port, mux, cert)
	if err != nil {
		return nil, err
	}
	defer stop()
	c.Log("Shared Signals transmitter at %s (bearer token in receiver_token%s); waiting up to %ds for a receiver", issuer,
		map[bool]string{true: ", certificate in tls_certificate_pem", false: ""}[out["tls_certificate_pem"] != nil], c.Int("wait"))

	ctx, cancel := context.WithCancel(c)
	defer cancel()
	goSafe(func() { t.pushLoop(ctx) })
	deadline := time.Now().Add(time.Duration(c.Int("wait")) * time.Second)
	var since time.Time
	for time.Now().Before(deadline) && ctx.Err() == nil {
		if t.resolved() {
			if since.IsZero() {
				since = time.Now()
			}
			t.mu.Lock()
			done := t.deleted || time.Since(since) > 3*time.Second
			t.mu.Unlock()
			if done {
				break
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	var cs Checks
	t.mu.Lock()
	cs.ok(t.seen["config"], "receiver read the transmitter configuration", "", ssfRef+" §7.2")
	cs.ok(t.seen["jwks"], "receiver fetched the signing keys from jwks_uri", "", ssfTxProfileRef+" §2.4.2")
	t.mu.Unlock()
	t.report(&cs, out)
	out["checks"] = cs
	return out, nil
}

// caepInteropMetadata applies the CAEP Interoperability Profile to a
// transmitter's configuration and keys (§2.3, §2.6).
func caepInteropMetadata(cs *Checks, cfg M, keys []M) {
	const ref = ssfTxProfileRef
	v := str(cfg["spec_version"])
	cs.ok(v == "1_0" || (v > "1_0" && !strings.Contains(v, "-ID")), "profile: spec_version is 1_0 or later", "spec_version="+v, ref+" §2.3.1")
	for _, m := range []struct{ name, sec string }{{"delivery_methods_supported", "2.3.2"}, {"jwks_uri", "2.3.3"}, {"configuration_endpoint", "2.3.4"},
		{"status_endpoint", "2.3.5"}, {"verification_endpoint", "2.3.6"}} {
		cs.ok(cfg[m.name] != nil && cfg[m.name] != "", "profile: "+m.name, "", ref+" §"+m.sec)
	}
	oauth := false
	for _, s := range anyList(cfg["authorization_schemes"]) {
		if sm, ok := s.(map[string]any); ok && str(sm["spec_urn"]) == "urn:ietf:rfc:6749" {
			oauth = true
		}
	}
	cs.ok(oauth, "profile: authorization_schemes has OAuth 2.0 (urn:ietf:rfc:6749)", "", ref+" §2.3.7")
	rs256 := false
	for _, k := range keys {
		if pub, err := jwkPublicKey(k); err == nil {
			if r, ok := pub.(*rsa.PublicKey); ok && r.N.BitLen() >= 2048 && (str(k["alg"]) == "" || str(k["alg"]) == "RS256") {
				rs256 = true
			}
		}
	}
	cs.ok(rs256, "profile: an RSA signing key of at least 2048 bits for RS256", fmt.Sprintf("%d key(s)", len(keys)), ref+" §2.6")
}

// caepInteropSET applies the profile to one SET (§2.5, §2.6, §2.8.1, §3).
func caepInteropSET(cs *Checks, token string, keys []M) {
	const ref = ssfTxProfileRef
	p, err := parseJWT(token)
	if err != nil || p.Claims == nil {
		return
	}
	alg := str(p.Header["alg"])
	cs.ok(alg == "RS256", "profile: signed with RS256", "alg="+alg, ref+" §2.6")
	for _, k := range keys {
		if str(k["kid"]) == str(p.Header["kid"]) {
			if pub, err := jwkPublicKey(k); err == nil {
				if r, ok := pub.(*rsa.PublicKey); ok {
					cs.ok(r.N.BitLen() >= 2048, "profile: signing key of at least 2048 bits", fmt.Sprintf("RSA %d", r.N.BitLen()), ref+" §2.6")
				}
			}
		}
	}
	events, _ := p.Claims["events"].(map[string]any)
	cs.ok(len(events) == 1, "profile: exactly one event in the SET", fmt.Sprintf("%d event(s)", len(events)), ref+" §2.8.1")
	// SSF's own stream events name the stream with an opaque subject
	// (SSF 1.0 §8.1.4, §8.1.5); the profile lists only verification.
	streamEvent := false
	for typ, body := range events {
		streamEvent = streamEvent || typ == ssfEvBase+"verification" || typ == ssfEvBase+"stream-updated"
		short := typ[strings.LastIndex(typ, "/")+1:]
		switch short {
		case "session-revoked", "credential-change", "device-compliance-change":
			bm, _ := body.(map[string]any)
			ra, _ := bm["reason_admin"].(map[string]any)
			cs.ok(len(ra) > 0, "profile: "+short+" has a non-empty reason_admin", "", ref+" §3")
		}
	}
	if sid, ok := p.Claims["sub_id"].(map[string]any); ok {
		f := str(sid["format"])
		okFormat := f == "email" || f == "iss_sub" || (f == "opaque" && streamEvent)
		cs.ok(okFormat, "profile: subject format is email or iss_sub (opaque only for verification and stream-updated)", "format="+f, ref+" §2.5, "+ssfRef+" §8.1.5")
	}
}

func init() {
	register(&Op{
		Name:        "ssf.transmit",
		SideEffects: true,
		Summary:     "Run a local Shared Signals transmitter (SSF 1.0, CAEP Interoperability Profile) on https://localhost to test a receiver: it serves the configuration, RS256 keys, stream management, verification and poll endpoints, pushes to the receiver's endpoint, sends the CAEP events asked for after the receiver verifies its stream, and with tamper also broken SETs. Reports what the receiver did: configuration and keys fetched, token use, stream requests, verification, every SET acknowledged, and every broken one rejected with the right error.",
		Params: []Param{
			{Name: "port", Type: "int", Default: 8769, Desc: "Loopback port; the issuer is https://localhost:<port>"},
			{Name: "events", Type: "list", Default: "session-revoked,credential-change,device-compliance-change", Desc: "Events to send after verification: CAEP short names (session-revoked, credential-change, device-compliance-change, assurance-level-change, token-claims-change, session-established, session-presented, risk-level-change) or full RISC event type URIs"},
			{Name: "tamper", Type: "list", Desc: "Also send broken SETs the receiver must reject: bad_signature, unknown_kid, wrong_issuer, wrong_audience"},
			{Name: "subject", Type: "string", Default: "alice", Desc: "Whom the events are about: an email address (email subject) or a sub for an iss_sub subject"},
			{Name: "audience", Type: "string", Default: ssfTxDefaultAud, Desc: "The aud the transmitter gives streams and SETs: the receiver's identifier"},
			{Name: "receiver_token", Type: "string", Secret: true, Desc: "Bearer token the receiver must send (default: a random one, returned in the result)"},
			{Name: "tls_cert", Type: "string", Path: true, Desc: "The transmitter's certificate chain (PEM); default a throwaway self-signed certificate for localhost, returned for the receiver to trust"},
			{Name: "tls_key", Type: "string", Path: true, Desc: "Its private key (PEM)"},
			{Name: "wait", Type: "int", Default: 120, Desc: "Seconds to wait for the receiver; the run ends earlier once every SET is answered"},
		},
		Run: runSSFTransmit,
	})
}
