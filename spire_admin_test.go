package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/agent/v1"
	bundlev1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/bundle/v1"
	localauthorityv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/localauthority/v1"
	trustdomainv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/trustdomain/v1"
	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

// adminSPIRE models the state the administration operations change: agents,
// the X.509 and JWT authorities through a rotation, and federation.
type adminSPIRE struct {
	bundlev1.UnimplementedBundleServer
	agentv1.UnimplementedAgentServer
	localauthorityv1.UnimplementedLocalAuthorityServer
	trustdomainv1.UnimplementedTrustDomainServer

	mu        sync.Mutex
	socket    string
	agents    map[string]*types.Agent
	auth      map[string]*fakeAuthorities // "x509", "jwt"
	relations map[string]*types.FederationRelationship
	federated map[string]*types.Bundle
	refreshOK bool
	t         *testing.T
}

type fakeAuthority struct {
	id      string
	cert    *x509.Certificate // x509
	pub     []byte            // jwt
	tainted bool
}

type fakeAuthorities struct {
	list                  []*fakeAuthority
	active, prepared, old string
	kind                  string
}

func newCA(t *testing.T) *x509.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	td, _ := url.Parse("spiffe://spire.test")
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{Organization: []string{"SPIFFE"}}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, URIs: []*url.URL{td}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func (a *fakeAuthorities) add(t *testing.T) *fakeAuthority {
	f := &fakeAuthority{}
	if a.kind == "x509" {
		f.cert = newCA(t)
		f.id = hex.EncodeToString(f.cert.SubjectKeyId)
	} else {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		f.pub, _ = x509.MarshalPKIXPublicKey(key.Public())
		f.id = fmt.Sprintf("jwt-%d", len(a.list)+1)
	}
	a.list = append(a.list, f)
	return f
}

func (a *fakeAuthorities) find(id string) *fakeAuthority {
	for _, f := range a.list {
		if f.id == id {
			return f
		}
	}
	return nil
}

func (a *fakeAuthorities) state(id string) *localauthorityv1.AuthorityState {
	if id == "" {
		return nil
	}
	return &localauthorityv1.AuthorityState{AuthorityId: id, ExpiresAt: time.Now().Add(24 * time.Hour).Unix()}
}

func newAdminSPIRE(t *testing.T) *adminSPIRE {
	if runtime.GOOS == "windows" {
		t.Skip("Unix sockets")
	}
	f := &adminSPIRE{agents: map[string]*types.Agent{}, relations: map[string]*types.FederationRelationship{}, federated: map[string]*types.Bundle{},
		auth: map[string]*fakeAuthorities{"x509": {kind: "x509"}, "jwt": {kind: "jwt"}}, t: t}
	for _, k := range []string{"x509", "jwt"} {
		f.auth[k].active = f.auth[k].add(t).id
	}
	for _, a := range []*types.Agent{
		{Id: spireID("/spire/agent/join_token/abc"), AttestationType: "join_token", X509SvidExpiresAt: time.Now().Add(time.Hour).Unix()},
		{Id: spireID("/spire/agent/x509pop/node1"), AttestationType: "x509pop", CanReattest: true},
	} {
		f.agents[spiffeIDOf(a.Id)] = a
	}
	dir, err := os.MkdirTemp("", "spire")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	f.socket = filepath.Join(dir, "api.sock")
	l, err := net.Listen("unix", f.socket)
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()
	bundlev1.RegisterBundleServer(s, f)
	agentv1.RegisterAgentServer(s, f)
	localauthorityv1.RegisterLocalAuthorityServer(s, f)
	trustdomainv1.RegisterTrustDomainServer(s, f)
	go s.Serve(l)
	t.Cleanup(s.Stop)
	return f
}

func (f *adminSPIRE) GetBundle(context.Context, *bundlev1.GetBundleRequest) (*types.Bundle, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b := &types.Bundle{TrustDomain: "spire.test"}
	for _, a := range f.auth["x509"].list {
		b.X509Authorities = append(b.X509Authorities, &types.X509Certificate{Asn1: a.cert.Raw, Tainted: a.tainted})
	}
	for _, a := range f.auth["jwt"].list {
		b.JwtAuthorities = append(b.JwtAuthorities, &types.JWTKey{KeyId: a.id, PublicKey: a.pub, Tainted: a.tainted, ExpiresAt: time.Now().Add(24 * time.Hour).Unix()})
	}
	return b, nil
}

// ---- agents ----

func (f *adminSPIRE) GetAgent(_ context.Context, r *agentv1.GetAgentRequest) (*types.Agent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if a := f.agents[spiffeIDOf(r.Id)]; a != nil {
		return a, nil
	}
	return nil, status.Error(codes.NotFound, "agent not found")
}

func (f *adminSPIRE) BanAgent(_ context.Context, r *agentv1.BanAgentRequest) (*emptypb.Empty, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.agents[spiffeIDOf(r.Id)]
	if a == nil {
		return nil, status.Error(codes.NotFound, "agent not found")
	}
	a.Banned = true
	return &emptypb.Empty{}, nil
}

func (f *adminSPIRE) DeleteAgent(_ context.Context, r *agentv1.DeleteAgentRequest) (*emptypb.Empty, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.agents[spiffeIDOf(r.Id)] == nil {
		return nil, status.Error(codes.NotFound, "agent not found")
	}
	delete(f.agents, spiffeIDOf(r.Id))
	return &emptypb.Empty{}, nil
}

// ---- authorities ----

func (f *adminSPIRE) prepare(kind string) (*localauthorityv1.AuthorityState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.auth[kind]
	a.prepared = a.add(f.t).id
	return a.state(a.prepared), nil
}

func (f *adminSPIRE) activate(kind, id string) (*localauthorityv1.AuthorityState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.auth[kind]
	if id != a.prepared {
		return nil, status.Error(codes.InvalidArgument, "unexpected authority ID")
	}
	a.old, a.active, a.prepared = a.active, a.prepared, ""
	return a.state(a.active), nil
}

func (f *adminSPIRE) taint(kind, id string) (*localauthorityv1.AuthorityState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.auth[kind]
	if id != a.old {
		return nil, status.Error(codes.InvalidArgument, "only the old authority can be tainted")
	}
	a.find(id).tainted = true
	return a.state(id), nil
}

func (f *adminSPIRE) revoke(kind, id string) (*localauthorityv1.AuthorityState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.auth[kind]
	x := a.find(id)
	if id != a.old || x == nil || !x.tainted {
		return nil, status.Error(codes.InvalidArgument, "only a tainted old authority can be revoked")
	}
	for i, y := range a.list {
		if y == x {
			a.list = append(a.list[:i], a.list[i+1:]...)
			break
		}
	}
	st := a.state(id)
	a.old = ""
	return st, nil
}

func (f *adminSPIRE) GetX509AuthorityState(context.Context, *localauthorityv1.GetX509AuthorityStateRequest) (*localauthorityv1.GetX509AuthorityStateResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.auth["x509"]
	return &localauthorityv1.GetX509AuthorityStateResponse{Active: a.state(a.active), Prepared: a.state(a.prepared), Old: a.state(a.old)}, nil
}

func (f *adminSPIRE) GetJWTAuthorityState(context.Context, *localauthorityv1.GetJWTAuthorityStateRequest) (*localauthorityv1.GetJWTAuthorityStateResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := f.auth["jwt"]
	return &localauthorityv1.GetJWTAuthorityStateResponse{Active: a.state(a.active), Prepared: a.state(a.prepared), Old: a.state(a.old)}, nil
}

func (f *adminSPIRE) PrepareX509Authority(context.Context, *localauthorityv1.PrepareX509AuthorityRequest) (*localauthorityv1.PrepareX509AuthorityResponse, error) {
	s, err := f.prepare("x509")
	return &localauthorityv1.PrepareX509AuthorityResponse{PreparedAuthority: s}, err
}

func (f *adminSPIRE) ActivateX509Authority(_ context.Context, r *localauthorityv1.ActivateX509AuthorityRequest) (*localauthorityv1.ActivateX509AuthorityResponse, error) {
	s, err := f.activate("x509", r.AuthorityId)
	return &localauthorityv1.ActivateX509AuthorityResponse{ActivatedAuthority: s}, err
}

func (f *adminSPIRE) TaintX509Authority(_ context.Context, r *localauthorityv1.TaintX509AuthorityRequest) (*localauthorityv1.TaintX509AuthorityResponse, error) {
	s, err := f.taint("x509", r.AuthorityId)
	return &localauthorityv1.TaintX509AuthorityResponse{TaintedAuthority: s}, err
}

func (f *adminSPIRE) RevokeX509Authority(_ context.Context, r *localauthorityv1.RevokeX509AuthorityRequest) (*localauthorityv1.RevokeX509AuthorityResponse, error) {
	s, err := f.revoke("x509", r.AuthorityId)
	return &localauthorityv1.RevokeX509AuthorityResponse{RevokedAuthority: s}, err
}

func (f *adminSPIRE) PrepareJWTAuthority(context.Context, *localauthorityv1.PrepareJWTAuthorityRequest) (*localauthorityv1.PrepareJWTAuthorityResponse, error) {
	s, err := f.prepare("jwt")
	return &localauthorityv1.PrepareJWTAuthorityResponse{PreparedAuthority: s}, err
}

func (f *adminSPIRE) ActivateJWTAuthority(_ context.Context, r *localauthorityv1.ActivateJWTAuthorityRequest) (*localauthorityv1.ActivateJWTAuthorityResponse, error) {
	s, err := f.activate("jwt", r.AuthorityId)
	return &localauthorityv1.ActivateJWTAuthorityResponse{ActivatedAuthority: s}, err
}

func (f *adminSPIRE) TaintJWTAuthority(_ context.Context, r *localauthorityv1.TaintJWTAuthorityRequest) (*localauthorityv1.TaintJWTAuthorityResponse, error) {
	s, err := f.taint("jwt", r.AuthorityId)
	return &localauthorityv1.TaintJWTAuthorityResponse{TaintedAuthority: s}, err
}

func (f *adminSPIRE) RevokeJWTAuthority(_ context.Context, r *localauthorityv1.RevokeJWTAuthorityRequest) (*localauthorityv1.RevokeJWTAuthorityResponse, error) {
	s, err := f.revoke("jwt", r.AuthorityId)
	return &localauthorityv1.RevokeJWTAuthorityResponse{RevokedAuthority: s}, err
}

// ---- federation ----

func (f *adminSPIRE) GetFederationRelationship(_ context.Context, r *trustdomainv1.GetFederationRelationshipRequest) (*types.FederationRelationship, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if fr := f.relations[r.TrustDomain]; fr != nil {
		return fr, nil
	}
	return nil, status.Error(codes.NotFound, "federation relationship does not exist")
}

func (f *adminSPIRE) BatchCreateFederationRelationship(_ context.Context, r *trustdomainv1.BatchCreateFederationRelationshipRequest) (*trustdomainv1.BatchCreateFederationRelationshipResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := &trustdomainv1.BatchCreateFederationRelationshipResponse{}
	for _, fr := range r.FederationRelationships {
		f.relations[fr.TrustDomain] = fr
		if fr.TrustDomainBundle != nil {
			f.federated[fr.TrustDomain] = fr.TrustDomainBundle
		}
		out.Results = append(out.Results, &trustdomainv1.BatchCreateFederationRelationshipResponse_Result{Status: &types.Status{}, FederationRelationship: fr})
	}
	return out, nil
}

func (f *adminSPIRE) BatchUpdateFederationRelationship(_ context.Context, r *trustdomainv1.BatchUpdateFederationRelationshipRequest) (*trustdomainv1.BatchUpdateFederationRelationshipResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := &trustdomainv1.BatchUpdateFederationRelationshipResponse{}
	for _, fr := range r.FederationRelationships {
		cur := f.relations[fr.TrustDomain]
		if r.InputMask.BundleEndpointUrl {
			cur.BundleEndpointUrl = fr.BundleEndpointUrl
		}
		if r.InputMask.BundleEndpointProfile {
			cur.BundleEndpointProfile = fr.BundleEndpointProfile
		}
		out.Results = append(out.Results, &trustdomainv1.BatchUpdateFederationRelationshipResponse_Result{Status: &types.Status{}, FederationRelationship: cur})
	}
	return out, nil
}

func (f *adminSPIRE) BatchDeleteFederationRelationship(_ context.Context, r *trustdomainv1.BatchDeleteFederationRelationshipRequest) (*trustdomainv1.BatchDeleteFederationRelationshipResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := &trustdomainv1.BatchDeleteFederationRelationshipResponse{}
	for _, td := range r.TrustDomains {
		st := &types.Status{}
		if f.relations[td] == nil {
			st = &types.Status{Code: int32(codes.NotFound), Message: "federation relationship not found"}
		}
		delete(f.relations, td)
		out.Results = append(out.Results, &trustdomainv1.BatchDeleteFederationRelationshipResponse_Result{Status: st, TrustDomain: td})
	}
	return out, nil
}

func (f *adminSPIRE) RefreshBundle(_ context.Context, r *trustdomainv1.RefreshBundleRequest) (*emptypb.Empty, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.relations[r.TrustDomain] == nil {
		return nil, status.Error(codes.NotFound, "no relationship")
	}
	if !f.refreshOK {
		return nil, status.Error(codes.Internal, "failed to fetch bundle: connection refused")
	}
	f.federated[r.TrustDomain] = &types.Bundle{TrustDomain: r.TrustDomain, X509Authorities: []*types.X509Certificate{{Asn1: f.auth["x509"].list[0].cert.Raw}}}
	return &emptypb.Empty{}, nil
}

func (f *adminSPIRE) GetFederatedBundle(_ context.Context, r *bundlev1.GetFederatedBundleRequest) (*types.Bundle, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if b := f.federated[r.TrustDomain]; b != nil {
		return b, nil
	}
	return nil, status.Error(codes.NotFound, "bundle not found")
}

func (f *adminSPIRE) BatchSetFederatedBundle(_ context.Context, r *bundlev1.BatchSetFederatedBundleRequest) (*bundlev1.BatchSetFederatedBundleResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := &bundlev1.BatchSetFederatedBundleResponse{}
	for _, b := range r.Bundle {
		f.federated[b.TrustDomain] = b
		out.Results = append(out.Results, &bundlev1.BatchSetFederatedBundleResponse_Result{Status: &types.Status{}, Bundle: b})
	}
	return out, nil
}

func (f *adminSPIRE) BatchDeleteFederatedBundle(_ context.Context, r *bundlev1.BatchDeleteFederatedBundleRequest) (*bundlev1.BatchDeleteFederatedBundleResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := &bundlev1.BatchDeleteFederatedBundleResponse{}
	for _, td := range r.TrustDomains {
		st := &types.Status{}
		switch {
		case f.federated[td] == nil:
			st = &types.Status{Code: int32(codes.NotFound), Message: "no such bundle"}
		case td == "used.test" && r.Mode == bundlev1.BatchDeleteFederatedBundleRequest_RESTRICT:
			st = &types.Status{Code: int32(codes.FailedPrecondition), Message: "cannot delete bundle; federated with 1 registration entries"}
		default:
			delete(f.federated, td)
		}
		out.Results = append(out.Results, &bundlev1.BatchDeleteFederatedBundleResponse_Result{Status: st, TrustDomain: td})
	}
	return out, nil
}

func TestSPIREAdmin(t *testing.T) {
	f := newAdminSPIRE(t)
	prof := socketProfile(t, f.socket)
	with := func(m M) M {
		out := M{"profile": prof["profile"]}
		for k, v := range m {
			out[k] = v
		}
		return out
	}

	t.Run("agents: ban, then delete", func(t *testing.T) {
		id := "spiffe://spire.test/spire/agent/x509pop/node1"
		res := run(t, "spire.agent_ban", with(M{"id": id}), nil)
		noFailures(t, res)
		wantStatus(t, res, "agent banned", "pass")
		wantStatus(t, run(t, "spire.agent_ban", with(M{"id": id}), nil), "agent banned", "info")
		del := run(t, "spire.agent_delete", with(M{"id": id}), nil)
		noFailures(t, del)
		wantStatus(t, del, "agent deleted", "pass")
		if !strings.Contains(checkOf(del, "re-attestation").Detail, "banned") {
			t.Errorf("re-attestation: %+v", checkOf(del, "re-attestation"))
		}
		if _, err := tryOp(t, "spire.agent_delete", with(M{"id": id})); err == nil || !strings.Contains(err.Error(), "NotFound") {
			t.Errorf("deleting an unknown agent: %v", err)
		}
		if _, err := tryOp(t, "spire.agent_ban", with(M{"id": "spiffe://spire.test/web"})); err == nil || !strings.Contains(err.Error(), "not an agent ID") {
			t.Errorf("a workload ID was taken for an agent: %v", err)
		}
	})

	for _, kind := range []string{"x509", "jwt"} {
		t.Run(kind+" authority rotation", func(t *testing.T) {
			a := f.auth[kind]
			first := a.active
			// Nothing is prepared yet: activate is refused before the server is asked.
			if _, err := tryOp(t, "spire.authority", with(M{"kind": kind, "action": "activate", "authority_id": "x"})); err == nil || !strings.Contains(err.Error(), "no prepared") {
				t.Errorf("activate without a prepared authority: %v", err)
			}
			p := run(t, "spire.authority", with(M{"kind": kind, "action": "prepare"}), nil)
			noFailures(t, p)
			wantStatus(t, p, "prepared authority is in the bundle", "pass")
			next := str(p["authority"].(M)["authority_id"])
			if _, err := tryOp(t, "spire.authority", with(M{"kind": kind, "action": "activate"})); err == nil || !strings.Contains(err.Error(), next) {
				t.Errorf("activate without authority_id should name the prepared one: %v", err)
			}
			if _, err := tryOp(t, "spire.authority", with(M{"kind": kind, "action": "activate", "authority_id": first})); err == nil {
				t.Error("activated an authority that is not the prepared one")
			}
			act := run(t, "spire.authority", with(M{"kind": kind, "action": "activate", "authority_id": next}), nil)
			noFailures(t, act)
			wantStatus(t, act, "previous authority is now old", "pass")
			tn := run(t, "spire.authority", with(M{"kind": kind, "action": "taint", "authority_id": first}), nil)
			noFailures(t, tn)
			wantStatus(t, tn, "authority tainted in the bundle", "pass")
			rv := run(t, "spire.authority", with(M{"kind": kind, "action": "revoke", "authority_id": first}), nil)
			noFailures(t, rv)
			wantStatus(t, rv, "authority removed from the bundle", "pass")
			if a.active != next || a.old != "" || len(a.list) != 1 {
				t.Errorf("state after rotation: active %s old %s, %d authorities", a.active, a.old, len(a.list))
			}
		})
	}
	if _, err := tryOp(t, "spire.authority", with(M{"kind": "jwt", "action": "taint_upstream", "subject_key_id": "ab"})); err == nil {
		t.Error("upstream authority actions are X.509 only")
	}

	t.Run("federation", func(t *testing.T) {
		if _, err := tryOp(t, "spire.federation_set", with(M{"federated_trust_domain": "spire.test", "bundle_endpoint_url": "https://x.test"})); err == nil {
			t.Error("federated with the server's own trust domain")
		}
		sp := run(t, "spire.federation_set", with(M{"federated_trust_domain": "partner.test", "bundle_endpoint_url": "https://partner.test:8443", "endpoint_profile": "https_spiffe"}), nil)
		wantStatus(t, sp, "federation relationship created", "pass")
		wantStatus(t, sp, "bootstrap bundle", "warn")
		wantStatus(t, sp, "endpoint SPIFFE ID is in the federated trust domain", "pass")
		if sp["relationship"].(M)["endpoint_spiffe_id"] != "spiffe://partner.test/spire/server" {
			t.Errorf("default endpoint ID: %v", sp["relationship"])
		}
		up := run(t, "spire.federation_set", with(M{"federated_trust_domain": "partner.test", "bundle_endpoint_url": "http://partner.test/bundle"}), nil)
		wantStatus(t, up, "federation relationship updated", "pass")
		wantStatus(t, up, "bundle endpoint is https", "fail")
		if up["relationship"].(M)["profile"] != "https_web" {
			t.Errorf("update: %v", up["relationship"])
		}
		wantStatus(t, run(t, "spire.federation_set", with(M{"federated_trust_domain": "lab.test", "bundle_endpoint_url": "https://lab.test", "endpoint_profile": "https_spiffe", "endpoint_spiffe_id": "spiffe://other.test/srv"}), nil),
			"endpoint SPIFFE ID is in the federated trust domain", "fail")

		wantStatus(t, run(t, "spire.federation_refresh", with(M{"federated_trust_domain": "partner.test"}), nil), "server fetched the bundle from the bundle endpoint", "fail")
		f.refreshOK = true
		rf := run(t, "spire.federation_refresh", with(M{"federated_trust_domain": "partner.test"}), nil)
		noFailures(t, rf)
		wantStatus(t, rf, "partner.test: bundle has authorities", "pass")
		if _, err := tryOp(t, "spire.federation_refresh", with(M{"federated_trust_domain": "nobody.test"})); err == nil {
			t.Error("refreshed a trust domain without a relationship")
		}

		ca := newCA(t)
		pemCA := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
		bs := run(t, "spire.federated_bundle_set", with(M{"federated_trust_domain": "used.test", "federated_bundle": pemCA}), nil)
		noFailures(t, bs)
		wantStatus(t, bs, "server holds the bundle as given", "pass")
		wantStatus(t, run(t, "spire.federated_bundle_set", with(M{"federated_trust_domain": "partner.test", "federated_bundle": pemCA}), nil), "federation relationship", "info")

		wantStatus(t, run(t, "spire.federated_bundle_delete", with(M{"federated_trust_domains": "used.test"}), nil), "bundle of used.test deleted", "fail")
		noFailures(t, run(t, "spire.federated_bundle_delete", with(M{"federated_trust_domains": "used.test", "mode": "dissociate"}), nil))

		fd := run(t, "spire.federation_delete", with(M{"federated_trust_domains": "partner.test,nobody.test"}), nil)
		wantStatus(t, fd, "relationship with partner.test deleted", "pass")
		wantStatus(t, fd, "relationship with nobody.test deleted", "fail")
	})
}
