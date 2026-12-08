package main

import "testing"

// TestTokenHash checks the examples of the OpenID Connect Token Hash
// Algorithm Implementer's Guide 1.0, §3 (Table 2).
func TestTokenHash(t *testing.T) {
	const at = "YmJiZTAwYmYtMzgyOC00NzhkLTkyOTItNjJjNDM3MGYzOWIy9sFhvH8K_x8UIHj1osisS57f5DduL"
	want := map[string]string{
		"RS256": "xsZZrUssMXjL3FBlzoSh2g", "PS256": "xsZZrUssMXjL3FBlzoSh2g", "ES256": "xsZZrUssMXjL3FBlzoSh2g",
		"ES256K": "xsZZrUssMXjL3FBlzoSh2g", "HS256": "xsZZrUssMXjL3FBlzoSh2g",
		"RS384": "adt46pcdiB-l6eTNifgoVM-5AIJAxq84", "ES384": "adt46pcdiB-l6eTNifgoVM-5AIJAxq84",
		"PS512": "p2LHG4H-8pYDc0hyVOo3iIHvZJUqe9tbj3jESOuXbkY", "ES512": "p2LHG4H-8pYDc0hyVOo3iIHvZJUqe9tbj3jESOuXbkY",
		"EdDSA":     "p2LHG4H-8pYDc0hyVOo3iIHvZJUqe9tbj3jESOuXbkY",
		"Ed25519":   "p2LHG4H-8pYDc0hyVOo3iIHvZJUqe9tbj3jESOuXbkY",
		"Ed448":     "sB_U72jyb0WgtX8TsVoqJnm6CD295W9gfSDRxkilB3LAL7REi9JYutRW_s1yE4lD8cOfMZf83gi4",
		"ML-DSA-44": "sB_U72jyb0WgtX8TsVoqJnm6CD295W9gfSDRxkilB3I", "ML-DSA-65": "sB_U72jyb0WgtX8TsVoqJnm6CD295W9gfSDRxkilB3I",
		"ML-DSA-87":          "sB_U72jyb0WgtX8TsVoqJnm6CD295W9gfSDRxkilB3I",
		"SLH-DSA-SHA2-128s":  "xsZZrUssMXjL3FBlzoSh2g",
		"SLH-DSA-SHAKE-128s": "sB_U72jyb0WgtX8TsVoqJnm6CD295W9gfSDRxkilB3I",
	}
	for alg, w := range want {
		if got, ok := tokenHash(alg, at); !ok || got != w {
			t.Errorf("%s: %q (ok %v), want %q", alg, got, ok, w)
		}
	}
	for _, alg := range []string{"none", "XYZ256", "ML-KEM-768"} {
		if h, ok := tokenHash(alg, at); ok {
			t.Errorf("%s: hash %q, want none defined", alg, h)
		}
	}
}
