package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
)

// A minimal MCP server over stdio (newline-delimited JSON-RPC 2.0) exposing
// every registered operation as a tool.

type rpcMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

const mcpInstructions = `idpdbg is an identity protocol debugger. It plays the client / relying party / service provider against a real identity provider and returns each exchange decoded, with a "checks" list of spec-conformance findings (pass, fail, warn, info).
Tool names start with their protocol group: oidc_ and jwt_/jwks_ (OAuth 2.0, OpenID Connect), saml_, wsfed_/wstrust_, scim_, ldap_, krb_/spnego_ (Kerberos), pki_/tls_ (certificates, TLS), pqc_ (post-quantum readiness), webauthn_/fido_ (passkeys, security keys), card_ (smart cards), radius_, spiffe_/spire_ (workload identity), vci_/vp_/sdjwt_/mdoc_ (verifiable credentials), and more.
Set trace=true on any HTTP-based tool to see the raw requests and responses.
Secrets: prefer a named profile (the profile parameter) or IDPDBG_* environment variables over passing secrets as arguments.
oidc_login and saml_login open the person's browser and block until they finish signing in; tell them before calling. webauthn_register and webauthn_login with a security key wait for the person to touch it (on Windows, in Windows' own dialog); tell them before calling. card_openpgp_sign and card_openpgp_decrypt only use idpdbg's own test values here, and fido_credential_delete needs confirm and the key's PIN passed in the call. radius_access and radius_eap are sign-in attempts: they may count towards a lockout or start an MFA push to the person's phone, so confirm first. radius_accounting writes accounting records at the person's server, and radius_coa and radius_disconnect change or end a user's session at a NAS: confirm first. ssf_receive and ssf_transmit listen on localhost and block for up to wait seconds while the person's transmitter or receiver connects; say so before calling.
Tools marked as not read-only change data at the remote system; confirm with the person first.`

func toolSchema(op *Op) M {
	props := M{}
	required := []string{}
	for _, p := range op.allParams() {
		prop := M{"description": p.Desc}
		switch p.Type {
		case "string":
			prop["type"] = "string"
		case "bool":
			prop["type"] = "boolean"
		case "int":
			prop["type"] = "integer"
			if p.Max > 0 {
				prop["minimum"], prop["maximum"] = p.Min, p.Max
			}
		case "list":
			prop["type"] = "array"
			prop["items"] = M{"type": "string"}
		}
		if len(p.Enum) > 0 {
			prop["enum"] = p.Enum
		}
		if p.Default != nil {
			prop["default"] = p.Default
		}
		props[p.Name] = prop
		if p.Required && !p.Secret {
			required = append(required, p.Name)
		}
	}
	return M{"type": "object", "properties": props, "required": required}
}

func toolList() []M {
	tools := []M{}
	for _, op := range registry {
		tools = append(tools, M{
			"name":        op.tool(),
			"description": op.Summary,
			"inputSchema": toolSchema(op),
			"annotations": M{"readOnlyHint": !op.Mutating && !op.SideEffects, "destructiveHint": op.Mutating, "openWorldHint": true},
		})
	}
	return tools
}

func serveMCP(in io.Reader, out io.Writer) error {
	var wmu sync.Mutex
	send := func(v any) {
		b, _ := json.Marshal(v)
		wmu.Lock()
		defer wmu.Unlock()
		out.Write(append(b, '\n'))
	}
	reply := func(id json.RawMessage, result any) {
		send(M{"jsonrpc": "2.0", "id": id, "result": result})
	}
	fail := func(id json.RawMessage, code int, msg string) {
		send(M{"jsonrpc": "2.0", "id": id, "error": M{"code": code, "message": msg}})
	}

	var cmu sync.Mutex
	cancels := map[string]context.CancelFunc{}
	var wg sync.WaitGroup
	defer wg.Wait()
	// Once the client has gone (stdin closed or unreadable), nobody will
	// read a result: cancel what is still running (a sign-in loop, a
	// listener waiting for a browser) before waiting for it to stop.
	defer func() {
		cmu.Lock()
		for _, cancel := range cancels {
			cancel()
		}
		cmu.Unlock()
	}()

	rd := bufio.NewReaderSize(in, 1<<20)
	for {
		line, tooLong, err := readLineCapped(rd, mcpLineLimit)
		if tooLong {
			fail(nil, -32700, "parse error: message larger than 64 MiB")
		} else if len(strings.TrimSpace(string(line))) > 0 {
			var msg rpcMsg
			if jerr := json.Unmarshal(line, &msg); jerr != nil {
				fail(nil, -32700, "parse error")
			} else {
				switch msg.Method {
				case "initialize":
					var p struct {
						ProtocolVersion string `json:"protocolVersion"`
					}
					_ = json.Unmarshal(msg.Params, &p)
					if p.ProtocolVersion == "" {
						p.ProtocolVersion = "2025-06-18"
					}
					reply(msg.ID, M{
						"protocolVersion": p.ProtocolVersion,
						"capabilities":    M{"tools": M{}, "logging": M{}},
						"serverInfo":      M{"name": "idpdbg", "version": version},
						"instructions":    mcpInstructions,
					})
				case "ping":
					reply(msg.ID, M{})
				case "tools/list":
					reply(msg.ID, M{"tools": toolList()})
				case "logging/setLevel":
					reply(msg.ID, M{})
				case "notifications/cancelled":
					var p struct {
						RequestID json.RawMessage `json:"requestId"`
					}
					_ = json.Unmarshal(msg.Params, &p)
					cmu.Lock()
					if cancel := cancels[string(p.RequestID)]; cancel != nil {
						cancel()
					}
					cmu.Unlock()
				case "tools/call":
					var p struct {
						Name      string `json:"name"`
						Arguments M      `json:"arguments"`
					}
					if jerr := json.Unmarshal(msg.Params, &p); jerr != nil {
						fail(msg.ID, -32602, "invalid params")
						break
					}
					op := findOp(p.Name)
					if op == nil {
						fail(msg.ID, -32602, "unknown tool "+p.Name)
						break
					}
					ctx, cancel := context.WithCancel(context.Background())
					key := string(msg.ID)
					cmu.Lock()
					cancels[key] = cancel
					cmu.Unlock()
					wg.Add(1)
					go func(id json.RawMessage) {
						defer wg.Done()
						defer func() {
							cmu.Lock()
							delete(cancels, key)
							cmu.Unlock()
							cancel()
						}()
						log := func(format string, a ...any) {
							send(M{"jsonrpc": "2.0", "method": "notifications/message",
								"params": M{"level": "info", "logger": "idpdbg", "data": fmt.Sprintf(format, a...)}})
						}
						if p.Arguments == nil {
							p.Arguments = M{}
						}
						res, err := runOp(ctx, op, p.Arguments, false, log)
						if err != nil {
							text := "Error: " + err.Error()
							if res != nil {
								if b, berr := mcpResultJSON(res); berr == nil {
									text += "\n\nPartial result:\n" + string(b)
								} else {
									text += "\n\n(partial result not returned: " + berr.Error() + ")"
								}
							}
							reply(id, M{"content": []M{{"type": "text", "text": text}}, "isError": true})
							return
						}
						b, berr := mcpResultJSON(res)
						if berr != nil {
							reply(id, M{"content": []M{{"type": "text", "text": "Error: " + berr.Error()}}, "isError": true})
							return
						}
						reply(id, M{"content": []M{{"type": "text", "text": string(b)}}, "structuredContent": res, "isError": false})
					}(msg.ID)
				default:
					if len(msg.ID) > 0 {
						fail(msg.ID, -32601, "method not found: "+msg.Method)
					}
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

// maxMCPReply caps the JSON text of one tool result sent over MCP (the
// reply also carries it as structuredContent, at most as large again). No
// client can use more, and a result inflated by what a server or a file
// returned must not become a reply of hundreds of MiB.
var maxMCPReply = 8 << 20

// mcpResultJSON is a tool result as indented JSON, or an error when it is
// larger than maxMCPReply.
func mcpResultJSON(res M) ([]byte, error) {
	b, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("the result could not be encoded as JSON: %v", err)
	}
	if len(b) > maxMCPReply {
		return nil, fmt.Errorf("the result is %s of JSON, more than the %s idpdbg returns over MCP; narrow the call (a smaller limit, fewer attributes, trace off) or run it from the CLI", sizeText(int64(len(b))), sizeText(int64(maxMCPReply)))
	}
	return b, nil
}

// mcpLineLimit caps one JSON-RPC message.
const mcpLineLimit = 64 << 20

// readLineCapped reads up to and including '\n'. A longer line than max
// is read to its end and dropped, and reported as tooLong.
func readLineCapped(rd *bufio.Reader, max int) (line []byte, tooLong bool, err error) {
	for {
		frag, ferr := rd.ReadSlice('\n')
		if !tooLong {
			if len(line)+len(frag) > max {
				tooLong, line = true, nil
			} else {
				line = append(line, frag...)
			}
		}
		if ferr != bufio.ErrBufferFull {
			return line, tooLong, ferr
		}
	}
}
