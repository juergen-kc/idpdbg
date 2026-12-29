package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// Over MCP with a stored credential in use, the whole result is turned into
// plain JSON once before minted tokens are collected and secrets scrubbed:
// a token an operation keeps in a typed map or a struct is withheld like one
// in an M, and numbers keep their exact value.
func TestScrubWholeResultOnce(t *testing.T) {
	const minted1, minted2 = "minted-in-typed-map-0123", "minted-in-struct-4567"
	type grant struct {
		AccessToken string `json:"access_token"`
		Serial      int64  `json:"serial"`
	}
	op := &Op{Name: "test.typed", Params: []Param{{Name: "client_secret", Type: "string", Secret: true}},
		Run: func(c *Ctx) (M, error) {
			cs := Checks{}
			cs.add("ran", "pass", "", "")
			return M{
				"session": map[string]string{"access_token": minted1},
				"grant":   grant{AccessToken: minted2, Serial: 1<<60 + 1},
				"checks":  cs,
			}, nil
		}}
	sr3Profile(t, M{"client_secret": "stored-client-secret-xyz"})
	res, err := runOp(context.Background(), op, M{"profile": "p"}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(res)
	for _, tok := range []string{minted1, minted2} {
		if strings.Contains(string(b), tok) {
			t.Errorf("minted token %q reached the MCP caller: %s", tok, b)
		}
	}
	if !strings.Contains(string(b), `"serial":1152921504606846977`) {
		t.Errorf("int64 lost precision: %s", b)
	}
	cs, ok := res["checks"].(Checks)
	if !ok || len(cs) < 2 || cs[len(cs)-1].Name != "tokens" {
		t.Errorf("checks not kept typed, or no withheld note: %#v", res["checks"])
	}
	// From the CLI nothing is withheld or rewritten.
	cli, err := runOp(context.Background(), op, M{"profile": "p"}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(cli); !strings.Contains(string(b), minted1) {
		t.Errorf("CLI result changed: %s", b)
	}
}
