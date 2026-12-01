package main

import (
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	agentv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/agent/v1"
	bundlev1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/bundle/v1"
	localauthorityv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/localauthority/v1"
	trustdomainv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/trustdomain/v1"
	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// SPIRE server administration: banning and deleting agents, rotating the
// server's X.509 and JWT authorities, and managing federation. Each
// operation reads the state before and after, and checks that the change
// took effect.

const spireRotationRef = "SPIRE CA rotation (LocalAuthority API)"

// ---- agents ----

func runSPIREAgentChange(ban bool) func(c *Ctx) (M, error) {
	return func(c *Ctx) (M, error) {
		id, err := spiffeIDProto(c.Str("id"))
		if err != nil {
			return nil, fmt.Errorf("id: %w", err)
		}
		if !strings.HasPrefix(id.Path, "/spire/agent/") {
			return nil, fmt.Errorf("id %s is not an agent ID (spiffe://<td>/spire/agent/...): see spire.agents", spiffeIDOf(id))
		}
		return withSPIRE(c, func(sc *spireClient, cs *Checks, out M) error {
			ac := agentv1.NewAgentClient(sc.conn)
			before, err := ac.GetAgent(sc.ctx, &agentv1.GetAgentRequest{Id: id})
			if err != nil {
				return sc.err("GetAgent", err)
			}
			out["agent"] = describeAgent(before)
			if ban {
				if before.Banned {
					cs.add("agent banned", "info", "it was banned already", spireRef)
					return nil
				}
				if _, err := ac.BanAgent(sc.ctx, &agentv1.BanAgentRequest{Id: id}); err != nil {
					return sc.err("BanAgent", err)
				}
				after, err := ac.GetAgent(sc.ctx, &agentv1.GetAgentRequest{Id: id})
				if err != nil {
					return sc.err("GetAgent", err)
				}
				out["agent"] = describeAgent(after)
				cs.ok(after.Banned, "agent banned", "it can no longer renew its SVID or fetch workload SVIDs; delete it to let it attest again", "SPIRE agent lifecycle")
				return nil
			}
			if _, err := ac.DeleteAgent(sc.ctx, &agentv1.DeleteAgentRequest{Id: id}); err != nil {
				return sc.err("DeleteAgent", err)
			}
			_, err = ac.GetAgent(sc.ctx, &agentv1.GetAgentRequest{Id: id})
			cs.ok(status.Code(err) == codes.NotFound, "agent deleted", "the server no longer knows it", spireRef)
			detail := "it must attest again to get an SVID"
			if before.AttestationType == "join_token" {
				detail = "a join token is single use: the agent needs a new token to attest again"
			} else if before.Banned {
				detail = "it was banned: deleting it lets it attest again"
			}
			cs.add("re-attestation", "info", detail, "SPIRE agent lifecycle")
			return nil
		})
	}
}

// ---- local authorities (CA rotation) ----

type authorityState struct {
	active, prepared, old *localauthorityv1.AuthorityState
}

func (sc *spireClient) authorities(kind string) (authorityState, error) {
	la := localauthorityv1.NewLocalAuthorityClient(sc.conn)
	if kind == "jwt" {
		r, err := la.GetJWTAuthorityState(sc.ctx, &localauthorityv1.GetJWTAuthorityStateRequest{})
		if err != nil {
			return authorityState{}, sc.err("GetJWTAuthorityState", err)
		}
		return authorityState{r.Active, r.Prepared, r.Old}, nil
	}
	r, err := la.GetX509AuthorityState(sc.ctx, &localauthorityv1.GetX509AuthorityStateRequest{})
	if err != nil {
		return authorityState{}, sc.err("GetX509AuthorityState", err)
	}
	return authorityState{r.Active, r.Prepared, r.Old}, nil
}

func (s authorityState) describe() M { return authorityStates(s.active, s.prepared, s.old) }

func authorityID(s *localauthorityv1.AuthorityState) string {
	if s == nil {
		return ""
	}
	return s.AuthorityId
}

// bundleAuthority finds an authority in a bundle: an X.509 authority by
// its subject key ID (SPIRE's authority ID), a JWT authority by key ID.
func bundleAuthority(b *types.Bundle, kind, id string) (found, tainted bool) {
	if kind == "jwt" {
		for _, k := range b.JwtAuthorities {
			if k.KeyId == id {
				return true, k.Tainted
			}
		}
		return false, false
	}
	for _, a := range b.X509Authorities {
		if cert, err := x509.ParseCertificate(a.Asn1); err == nil && strings.EqualFold(hex.EncodeToString(cert.SubjectKeyId), id) {
			return true, a.Tainted
		}
	}
	return false, false
}

func runSPIREAuthority(c *Ctx) (M, error) {
	kind, action, id := c.Str("kind"), c.Str("action"), c.Str("authority_id")
	upstream := strings.HasSuffix(action, "_upstream")
	if upstream && kind != "x509" {
		return nil, errors.New("upstream authorities are X.509 only")
	}
	if upstream && c.Str("subject_key_id") == "" {
		return nil, fmt.Errorf("%s needs subject_key_id: the upstream authority's subject key ID (see spire.info)", action)
	}
	return withSPIRE(c, func(sc *spireClient, cs *Checks, out M) error {
		before, err := sc.authorities(kind)
		if err != nil {
			return err
		}
		out["before"] = before.describe()
		// The authority each step acts on, so a wrong ID is refused before
		// the server changes anything.
		want := map[string]*localauthorityv1.AuthorityState{"activate": before.prepared, "taint": before.old, "revoke": before.old}[action]
		if !upstream && action != "prepare" {
			slot := map[string]string{"activate": "prepared", "taint": "old", "revoke": "old"}[action]
			if want == nil {
				return fmt.Errorf("%s: there is no %s %s authority (state: %v)", action, slot, kind, before.describe())
			}
			if id == "" {
				return fmt.Errorf("%s needs authority_id: the %s %s authority is %s", action, slot, kind, want.AuthorityId)
			}
			if id != want.AuthorityId {
				return fmt.Errorf("authority_id %s is not the %s %s authority (%s)", id, slot, kind, want.AuthorityId)
			}
		}
		la := localauthorityv1.NewLocalAuthorityClient(sc.conn)
		var changed *localauthorityv1.AuthorityState
		var callErr error
		call := strings.ToUpper(action[:1]) + action[1:]
		switch kind + "/" + action {
		case "x509/prepare":
			var r *localauthorityv1.PrepareX509AuthorityResponse
			if r, callErr = la.PrepareX509Authority(sc.ctx, &localauthorityv1.PrepareX509AuthorityRequest{}); callErr == nil {
				changed = r.PreparedAuthority
			}
		case "x509/activate":
			var r *localauthorityv1.ActivateX509AuthorityResponse
			if r, callErr = la.ActivateX509Authority(sc.ctx, &localauthorityv1.ActivateX509AuthorityRequest{AuthorityId: id}); callErr == nil {
				changed = r.ActivatedAuthority
			}
		case "x509/taint":
			var r *localauthorityv1.TaintX509AuthorityResponse
			if r, callErr = la.TaintX509Authority(sc.ctx, &localauthorityv1.TaintX509AuthorityRequest{AuthorityId: id}); callErr == nil {
				changed = r.TaintedAuthority
			}
		case "x509/revoke":
			var r *localauthorityv1.RevokeX509AuthorityResponse
			if r, callErr = la.RevokeX509Authority(sc.ctx, &localauthorityv1.RevokeX509AuthorityRequest{AuthorityId: id}); callErr == nil {
				changed = r.RevokedAuthority
			}
		case "x509/taint_upstream":
			var r *localauthorityv1.TaintX509UpstreamAuthorityResponse
			if r, callErr = la.TaintX509UpstreamAuthority(sc.ctx, &localauthorityv1.TaintX509UpstreamAuthorityRequest{SubjectKeyId: c.Str("subject_key_id")}); callErr == nil {
				out["upstream_authority_subject_key_id"] = r.UpstreamAuthoritySubjectKeyId
			}
		case "x509/revoke_upstream":
			var r *localauthorityv1.RevokeX509UpstreamAuthorityResponse
			if r, callErr = la.RevokeX509UpstreamAuthority(sc.ctx, &localauthorityv1.RevokeX509UpstreamAuthorityRequest{SubjectKeyId: c.Str("subject_key_id")}); callErr == nil {
				out["upstream_authority_subject_key_id"] = r.UpstreamAuthoritySubjectKeyId
			}
		case "jwt/prepare":
			var r *localauthorityv1.PrepareJWTAuthorityResponse
			if r, callErr = la.PrepareJWTAuthority(sc.ctx, &localauthorityv1.PrepareJWTAuthorityRequest{}); callErr == nil {
				changed = r.PreparedAuthority
			}
		case "jwt/activate":
			var r *localauthorityv1.ActivateJWTAuthorityResponse
			if r, callErr = la.ActivateJWTAuthority(sc.ctx, &localauthorityv1.ActivateJWTAuthorityRequest{AuthorityId: id}); callErr == nil {
				changed = r.ActivatedAuthority
			}
		case "jwt/taint":
			var r *localauthorityv1.TaintJWTAuthorityResponse
			if r, callErr = la.TaintJWTAuthority(sc.ctx, &localauthorityv1.TaintJWTAuthorityRequest{AuthorityId: id}); callErr == nil {
				changed = r.TaintedAuthority
			}
		case "jwt/revoke":
			var r *localauthorityv1.RevokeJWTAuthorityResponse
			if r, callErr = la.RevokeJWTAuthority(sc.ctx, &localauthorityv1.RevokeJWTAuthorityRequest{AuthorityId: id}); callErr == nil {
				changed = r.RevokedAuthority
			}
		default:
			return fmt.Errorf("action %s is not available for %s authorities", action, kind)
		}
		if callErr != nil {
			return sc.err(call+strings.ToUpper(kind[:1])+kind[1:]+"Authority", callErr)
		}
		if changed != nil {
			out["authority"] = M{"authority_id": changed.AuthorityId, "expires_at": unixTime(changed.ExpiresAt)}
			id = changed.AuthorityId
		}
		after, err := sc.authorities(kind)
		if err != nil {
			return err
		}
		out["after"] = after.describe()
		b, err := sc.bundle()
		if err != nil {
			return err
		}
		inBundle, tainted := bundleAuthority(b, kind, id)
		switch action {
		case "prepare":
			cs.ok(after.prepared != nil && authorityID(after.prepared) == id, "authority prepared", id, spireRotationRef)
			cs.ok(inBundle, "prepared authority is in the bundle", "workloads learn it before it signs anything", spireRotationRef)
			cs.add("next", "info", "wait until the new bundle has reached every workload and federated domain, then activate "+id, spireRotationRef)
		case "activate":
			cs.ok(authorityID(after.active) == id, "authority active", id, spireRotationRef)
			cs.ok(authorityID(after.old) == authorityID(before.active), "previous authority is now old", authorityID(after.old), spireRotationRef)
			cs.add("next", "info", "new SVIDs are signed by "+id+"; to force workloads off the old authority, taint "+authorityID(after.old), spireRotationRef)
		case "taint":
			cs.ok(inBundle && tainted, "authority tainted in the bundle", "agents and workloads replace the SVIDs it signed", spireRotationRef)
			cs.add("next", "info", "once every SVID it signed has been replaced, revoke "+id+" to remove it from the bundle", spireRotationRef)
		case "revoke":
			cs.ok(!inBundle, "authority removed from the bundle", "SVIDs it signed no longer verify", spireRotationRef)
		case "taint_upstream", "revoke_upstream":
			cs.add(strings.Replace(action, "_", "ed ", 1)+" authority", "pass", c.Str("subject_key_id"), spireRotationRef)
		}
		return nil
	})
}

// ---- federation ----

// typesBundle turns a SPIFFE bundle or PEM certificates into the API's form.
func typesBundle(td spiffeid.TrustDomain, s string) (*types.Bundle, error) {
	sb, err := parseSPIFFEBundle(td, s)
	if err != nil {
		return nil, err
	}
	b := &types.Bundle{TrustDomain: td.Name()}
	for _, cert := range sb.X509 {
		b.X509Authorities = append(b.X509Authorities, &types.X509Certificate{Asn1: cert.Raw})
	}
	for kid, pub := range sb.JWT {
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return nil, fmt.Errorf("JWT authority %s: %w", kid, err)
		}
		b.JwtAuthorities = append(b.JwtAuthorities, &types.JWTKey{KeyId: kid, PublicKey: der})
	}
	if seq, ok := sb.Sequence.(float64); ok {
		b.SequenceNumber = uint64(seq)
	}
	if len(b.X509Authorities)+len(b.JwtAuthorities) == 0 {
		return nil, errors.New("no X.509 or JWT authorities")
	}
	return b, nil
}

func federatedTD(c *Ctx, sc *spireClient, name string) (spiffeid.TrustDomain, error) {
	td, err := spiffeid.TrustDomainFromString(c.Str(name))
	if err != nil {
		return td, fmt.Errorf("%s: %w", name, err)
	}
	if sc.td.IsZero() {
		if _, err := sc.bundle(); err != nil {
			return td, err
		}
	}
	if td == sc.td {
		return td, fmt.Errorf("%s %s is the server's own trust domain", name, td.Name())
	}
	return td, nil
}

func describeRelationship(fr *types.FederationRelationship) M {
	m := M{"trust_domain": fr.TrustDomain, "bundle_endpoint_url": fr.BundleEndpointUrl}
	switch p := fr.BundleEndpointProfile.(type) {
	case *types.FederationRelationship_HttpsWeb:
		m["profile"] = "https_web"
	case *types.FederationRelationship_HttpsSpiffe:
		m["profile"], m["endpoint_spiffe_id"] = "https_spiffe", p.HttpsSpiffe.EndpointSpiffeId
	}
	return m
}

func runSPIREFederationSet(c *Ctx) (M, error) {
	return withSPIRE(c, func(sc *spireClient, cs *Checks, out M) error {
		td, err := federatedTD(c, sc, "federated_trust_domain")
		if err != nil {
			return err
		}
		u, err := url.Parse(c.Str("bundle_endpoint_url"))
		if err != nil || u.Host == "" {
			return fmt.Errorf("bundle_endpoint_url %q is not a URL", c.Str("bundle_endpoint_url"))
		}
		cs.ok(u.Scheme == "https", "bundle endpoint is https", u.String(), "SPIFFE Federation §5")
		fr := &types.FederationRelationship{TrustDomain: td.Name(), BundleEndpointUrl: u.String()}
		if c.Str("endpoint_profile") == "https_spiffe" {
			eid := c.Str("endpoint_spiffe_id")
			if eid == "" {
				eid = "spiffe://" + td.Name() + "/spire/server"
			}
			id, err := spiffeid.FromString(eid)
			if err != nil {
				return fmt.Errorf("endpoint_spiffe_id: %w", err)
			}
			cs.ok(id.TrustDomain() == td, "endpoint SPIFFE ID is in the federated trust domain", eid, "SPIFFE Federation §5.2.2")
			fr.BundleEndpointProfile = &types.FederationRelationship_HttpsSpiffe{HttpsSpiffe: &types.HTTPSSPIFFEProfile{EndpointSpiffeId: eid}}
		} else {
			if c.Str("endpoint_spiffe_id") != "" {
				return errors.New("endpoint_spiffe_id is for profile https_spiffe")
			}
			fr.BundleEndpointProfile = &types.FederationRelationship_HttpsWeb{HttpsWeb: &types.HTTPSWebProfile{}}
		}
		if s := c.Str("federated_bundle"); s != "" {
			if fr.TrustDomainBundle, err = typesBundle(td, s); err != nil {
				return fmt.Errorf("federated_bundle: %w", err)
			}
		}
		tc := trustdomainv1.NewTrustDomainClient(sc.conn)
		existing, err := tc.GetFederationRelationship(sc.ctx, &trustdomainv1.GetFederationRelationshipRequest{TrustDomain: td.Name()})
		switch {
		case status.Code(err) == codes.NotFound:
			if fr.TrustDomainBundle == nil && c.Str("endpoint_profile") == "https_spiffe" {
				if _, berr := bundlev1.NewBundleClient(sc.conn).GetFederatedBundle(sc.ctx, &bundlev1.GetFederatedBundleRequest{TrustDomain: td.Name()}); berr != nil {
					cs.add("bootstrap bundle", "warn", "https_spiffe authenticates the endpoint with the federated domain's own bundle, and the server holds none: pass federated_bundle", "SPIFFE Federation §5.2.2")
				}
			}
			r, err := tc.BatchCreateFederationRelationship(sc.ctx, &trustdomainv1.BatchCreateFederationRelationshipRequest{FederationRelationships: []*types.FederationRelationship{fr}})
			if err != nil {
				return sc.err("BatchCreateFederationRelationship", err)
			}
			if len(r.Results) != 1 {
				return fmt.Errorf("BatchCreateFederationRelationship: %d results for one relationship", len(r.Results))
			}
			res := r.Results[0]
			if code := codes.Code(res.Status.GetCode()); code != codes.OK {
				cs.add("federation relationship created", "fail", code.String()+": "+res.Status.GetMessage(), spireRef)
				return nil
			}
			out["relationship"] = describeRelationship(res.FederationRelationship)
			cs.add("federation relationship created", "pass", td.Name(), spireRef)
		case err != nil:
			return sc.err("GetFederationRelationship", err)
		default:
			out["previous"] = describeRelationship(existing)
			mask := &types.FederationRelationshipMask{BundleEndpointUrl: true, BundleEndpointProfile: true, TrustDomainBundle: fr.TrustDomainBundle != nil}
			r, err := tc.BatchUpdateFederationRelationship(sc.ctx, &trustdomainv1.BatchUpdateFederationRelationshipRequest{FederationRelationships: []*types.FederationRelationship{fr}, InputMask: mask})
			if err != nil {
				return sc.err("BatchUpdateFederationRelationship", err)
			}
			if len(r.Results) != 1 {
				return fmt.Errorf("BatchUpdateFederationRelationship: %d results for one relationship", len(r.Results))
			}
			res := r.Results[0]
			if code := codes.Code(res.Status.GetCode()); code != codes.OK {
				cs.add("federation relationship updated", "fail", code.String()+": "+res.Status.GetMessage(), spireRef)
				return nil
			}
			out["relationship"] = describeRelationship(res.FederationRelationship)
			cs.add("federation relationship updated", "pass", td.Name(), spireRef)
		}
		cs.add("next", "info", "entries get "+td.Name()+"'s bundle only with federates_with "+td.Name()+"; spire.federation_refresh fetches it now", "SPIFFE Federation §4")
		return nil
	})
}

func runSPIREFederationDelete(c *Ctx) (M, error) {
	tds := c.List("federated_trust_domains")
	if len(tds) == 0 {
		return nil, errors.New("federated_trust_domains: the trust domains to stop federating with")
	}
	return withSPIRE(c, func(sc *spireClient, cs *Checks, out M) error {
		r, err := trustdomainv1.NewTrustDomainClient(sc.conn).BatchDeleteFederationRelationship(sc.ctx, &trustdomainv1.BatchDeleteFederationRelationshipRequest{TrustDomains: tds})
		if err != nil {
			return sc.err("BatchDeleteFederationRelationship", err)
		}
		var deleted []string
		for _, res := range r.Results {
			if code := codes.Code(res.Status.GetCode()); code == codes.OK {
				deleted = append(deleted, res.TrustDomain)
				cs.add("relationship with "+res.TrustDomain+" deleted", "pass", "the server stops refreshing its bundle", spireRef)
			} else {
				cs.add("relationship with "+res.TrustDomain+" deleted", "fail", code.String()+": "+res.Status.GetMessage(), spireRef)
			}
		}
		out["deleted"] = deleted
		if len(deleted) > 0 {
			cs.add("federated bundles", "info", "the bundles the server holds for them are kept: delete them with spire.federated_bundle_delete", spireRef)
		}
		return nil
	})
}

func runSPIREFederationRefresh(c *Ctx) (M, error) {
	return withSPIRE(c, func(sc *spireClient, cs *Checks, out M) error {
		td, err := federatedTD(c, sc, "federated_trust_domain")
		if err != nil {
			return err
		}
		_, err = trustdomainv1.NewTrustDomainClient(sc.conn).RefreshBundle(sc.ctx, &trustdomainv1.RefreshBundleRequest{TrustDomain: td.Name()})
		if !cs.ok(err == nil, "server fetched the bundle from the bundle endpoint", detailOr(err, td.Name()), "SPIFFE Federation §5") {
			if status.Code(err) == codes.NotFound {
				return sc.err("RefreshBundle", err)
			}
			return nil
		}
		b, err := bundlev1.NewBundleClient(sc.conn).GetFederatedBundle(sc.ctx, &bundlev1.GetFederatedBundleRequest{TrustDomain: td.Name()})
		if err != nil {
			return sc.err("GetFederatedBundle", err)
		}
		out["bundle"], _ = describeBundle(cs, b, td.Name()+": ")
		return nil
	})
}

func runSPIREFederatedBundleSet(c *Ctx) (M, error) {
	return withSPIRE(c, func(sc *spireClient, cs *Checks, out M) error {
		td, err := federatedTD(c, sc, "federated_trust_domain")
		if err != nil {
			return err
		}
		b, err := typesBundle(td, c.Str("federated_bundle"))
		if err != nil {
			return fmt.Errorf("federated_bundle: %w", err)
		}
		r, err := bundlev1.NewBundleClient(sc.conn).BatchSetFederatedBundle(sc.ctx, &bundlev1.BatchSetFederatedBundleRequest{Bundle: []*types.Bundle{b}})
		if err != nil {
			return sc.err("BatchSetFederatedBundle", err)
		}
		if len(r.Results) != 1 {
			return fmt.Errorf("BatchSetFederatedBundle: %d results for one bundle", len(r.Results))
		}
		res := r.Results[0]
		if code := codes.Code(res.Status.GetCode()); code != codes.OK {
			cs.add("federated bundle set", "fail", code.String()+": "+res.Status.GetMessage(), spireRef)
			return nil
		}
		cs.add("federated bundle set", "pass", td.Name(), spireRef)
		got, err := bundlev1.NewBundleClient(sc.conn).GetFederatedBundle(sc.ctx, &bundlev1.GetFederatedBundleRequest{TrustDomain: td.Name()})
		if err != nil {
			return sc.err("GetFederatedBundle", err)
		}
		out["bundle"], _ = describeBundle(cs, got, td.Name()+": ")
		cs.ok(len(got.X509Authorities) == len(b.X509Authorities) && len(got.JwtAuthorities) == len(b.JwtAuthorities), "server holds the bundle as given",
			fmt.Sprintf("%d X.509, %d JWT", len(got.X509Authorities), len(got.JwtAuthorities)), spireRef)
		if _, err := trustdomainv1.NewTrustDomainClient(sc.conn).GetFederationRelationship(sc.ctx, &trustdomainv1.GetFederationRelationshipRequest{TrustDomain: td.Name()}); err == nil {
			cs.add("federation relationship", "info", "the server also refreshes this bundle from its endpoint, which replaces what was set here", "SPIFFE Federation §4")
		}
		return nil
	})
}

var spireBundleDeleteModes = map[string]bundlev1.BatchDeleteFederatedBundleRequest_Mode{
	"restrict":   bundlev1.BatchDeleteFederatedBundleRequest_RESTRICT,
	"delete":     bundlev1.BatchDeleteFederatedBundleRequest_DELETE,
	"dissociate": bundlev1.BatchDeleteFederatedBundleRequest_DISSOCIATE,
}

func runSPIREFederatedBundleDelete(c *Ctx) (M, error) {
	tds := c.List("federated_trust_domains")
	if len(tds) == 0 {
		return nil, errors.New("federated_trust_domains: whose bundles to delete")
	}
	return withSPIRE(c, func(sc *spireClient, cs *Checks, out M) error {
		r, err := bundlev1.NewBundleClient(sc.conn).BatchDeleteFederatedBundle(sc.ctx, &bundlev1.BatchDeleteFederatedBundleRequest{TrustDomains: tds, Mode: spireBundleDeleteModes[c.Str("mode")]})
		if err != nil {
			return sc.err("BatchDeleteFederatedBundle", err)
		}
		var deleted []string
		for _, res := range r.Results {
			code := codes.Code(res.Status.GetCode())
			switch {
			case code == codes.OK:
				deleted = append(deleted, res.TrustDomain)
				cs.add("bundle of "+res.TrustDomain+" deleted", "pass", "", spireRef)
			case code == codes.FailedPrecondition && c.Str("mode") == "restrict":
				cs.add("bundle of "+res.TrustDomain+" deleted", "fail", "entries federate with it (restrict mode): pass mode dissociate or delete. "+res.Status.GetMessage(), spireRef)
			default:
				cs.add("bundle of "+res.TrustDomain+" deleted", "fail", code.String()+": "+res.Status.GetMessage(), spireRef)
			}
		}
		out["deleted"] = deleted
		return nil
	})
}

func init() {
	conn := spireConn
	td := Param{Name: "federated_trust_domain", Type: "string", Required: true, Desc: "The other trust domain, e.g. partner.example"}
	tds := Param{Name: "federated_trust_domains", Type: "list", Required: true, Desc: "The other trust domains"}
	register(
		&Op{
			Name:     "spire.agent_ban",
			Mutating: true,
			Summary:  "Ban a SPIRE agent: it can no longer renew its SVID or get SVIDs for workloads, and cannot attest again until it is deleted. Checks the server reports it banned.",
			Params:   joinParams(conn, []Param{{Name: "id", Type: "string", Required: true, Desc: "The agent's SPIFFE ID (from spire.agents)"}}),
			Run:      runSPIREAgentChange(true),
		},
		&Op{
			Name:     "spire.agent_delete",
			Mutating: true,
			Summary:  "Delete a SPIRE agent: the server forgets it, so it must attest again (a banned agent may then come back). Checks the server no longer knows it.",
			Params:   joinParams(conn, []Param{{Name: "id", Type: "string", Required: true, Desc: "The agent's SPIFFE ID (from spire.agents)"}}),
			Run:      runSPIREAgentChange(false),
		},
		&Op{
			Name:     "spire.authority",
			Mutating: true,
			Summary:  "Rotate a SPIRE server's X.509 or JWT authority step by step: prepare a new one (published in the bundle), activate it, taint the old one (forcing SVIDs to be replaced) and revoke it (removing it from the bundle); or taint or revoke an upstream X.509 authority. Checks each step's effect on the authority state and the bundle.",
			Params: joinParams(conn, []Param{
				{Name: "kind", Type: "string", Default: "x509", Enum: []string{"x509", "jwt"}, Desc: "Which authority"},
				{Name: "action", Type: "string", Required: true, Enum: []string{"prepare", "activate", "taint", "revoke", "taint_upstream", "revoke_upstream"}, Desc: "The rotation step"},
				{Name: "authority_id", Type: "string", Desc: "For activate the prepared authority, for taint and revoke the old one (from spire.info)"},
				{Name: "subject_key_id", Type: "string", Desc: "For taint_upstream and revoke_upstream: the upstream authority's subject key ID"},
			}),
			Run: runSPIREAuthority,
		},
		&Op{
			Name:     "spire.federation_set",
			Mutating: true,
			Summary:  "Create or update a SPIRE federation relationship: where the server fetches another trust domain's bundle (https_web, or https_spiffe with the endpoint's SPIFFE ID), optionally with that bundle to start from.",
			Params: joinParams(conn, []Param{
				td,
				{Name: "bundle_endpoint_url", Type: "string", Required: true, Desc: "The other domain's bundle endpoint (https)"},
				{Name: "endpoint_profile", Type: "string", Default: "https_web", Enum: []string{"https_web", "https_spiffe"}, Desc: "How the endpoint is authenticated: Web PKI, or its SPIFFE ID and the other domain's bundle"},
				{Name: "endpoint_spiffe_id", Type: "string", Desc: "With https_spiffe: the endpoint's SPIFFE ID (default spiffe://<federated trust domain>/spire/server)"},
				{Name: "federated_bundle", Type: "string", Path: true, Desc: "The other domain's bundle to start from (SPIFFE bundle or PEM); needed for https_spiffe until the first refresh"},
			}),
			Run: runSPIREFederationSet,
		},
		&Op{
			Name:     "spire.federation_delete",
			Mutating: true,
			Summary:  "Delete SPIRE federation relationships; the server stops refreshing those bundles (it keeps the ones it holds).",
			Params:   joinParams(conn, []Param{tds}),
			Run:      runSPIREFederationDelete,
		},
		&Op{
			Name:     "spire.federation_refresh",
			Mutating: true, // the server fetches and stores a bundle
			Summary:  "Have the SPIRE server fetch a federated trust domain's bundle from its endpoint now, and check what it got.",
			Params:   joinParams(conn, []Param{td}),
			Run:      runSPIREFederationRefresh,
		},
		&Op{
			Name:     "spire.federated_bundle_set",
			Mutating: true,
			Summary:  "Set the bundle a SPIRE server holds for another trust domain (SPIFFE bundle or PEM certificates), and check it was stored as given.",
			Params: joinParams(conn, []Param{td,
				{Name: "federated_bundle", Type: "string", Path: true, Required: true, Desc: "The other domain's bundle (SPIFFE bundle or PEM)"}}),
			Run: runSPIREFederatedBundleSet,
		},
		&Op{
			Name:     "spire.federated_bundle_delete",
			Mutating: true,
			Summary:  "Delete the bundles a SPIRE server holds for other trust domains. Mode restrict refuses while entries federate with them, dissociate removes them from those entries, delete deletes those entries.",
			Params: joinParams(conn, []Param{tds,
				{Name: "mode", Type: "string", Default: "restrict", Enum: []string{"restrict", "dissociate", "delete"}, Desc: "What to do with entries that federate with them"}}),
			Run: runSPIREFederatedBundleDelete,
		},
	)
}
