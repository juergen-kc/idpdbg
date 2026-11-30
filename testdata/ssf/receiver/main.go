// Command receiver plays an SSF receiver against idpdbg's ssf transmit, with
// SSFgo's receiver held to the CAEP Interoperability Profile: it discovers
// the transmitter, creates a stream (poll or push), requests verification,
// takes delivery of the events, reads the stream status and deletes the
// stream, then prints what it handled as JSON. The interop test
// (interop_ssf_test.go) runs it.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	ssf "github.com/idfoundry/ssfgo"
	"github.com/idfoundry/ssfgo/caep"
	"github.com/idfoundry/ssfgo/caep/interop"
	"github.com/idfoundry/ssfgo/receiver"
	"github.com/idfoundry/ssfgo/risc"
	"github.com/idfoundry/ssfgo/storage/memstore"
)

type result struct {
	Handled  []string `json:"handled"`  // event types handled
	Rejected []string `json:"rejected"` // error codes of SETs refused
	StreamID string   `json:"stream_id"`
	Status   string   `json:"status"`
	Error    string   `json:"error,omitempty"`
}

func main() {
	issuer := flag.String("issuer", "", "transmitter issuer")
	caFile := flag.String("ca", "", "CA certificate (PEM) the transmitter's and push endpoint's certificates chain to")
	token := flag.String("token", "", "bearer token")
	audience := flag.String("audience", "", "the receiver's audience")
	mode := flag.String("mode", "poll", "poll or push")
	pushAddr := flag.String("push-addr", "127.0.0.1:18444", "push endpoint listen address")
	pushCert := flag.String("push-cert", "", "push endpoint certificate chain (PEM)")
	pushKey := flag.String("push-key", "", "push endpoint key (PEM)")
	expect := flag.Int("expect", 4, "SETs (verification included) to handle before stopping")
	flag.Parse()

	out := result{}
	defer func() {
		json.NewEncoder(os.Stdout).Encode(out)
	}()
	fail := func(err error) {
		out.Error = err.Error()
		log.Print(err)
	}

	ca, err := os.ReadFile(*caFile)
	if err != nil {
		fail(err)
		return
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}

	registry := ssf.NewRegistry()
	for _, register := range []func(*ssf.Registry) error{caep.Register, risc.Register} {
		if err := register(registry); err != nil {
			fail(err)
			return
		}
	}
	var mu sync.Mutex
	cfg := receiver.Config{
		Issuer: *issuer, Audience: *audience, Registry: registry, Algorithms: receiver.RecommendedAlgorithms(),
		TokenSource: receiver.StaticToken(*token), ReplayStore: memstore.NewReplayStore(), Assurance: ssf.AssuranceDevelopment,
		Limits: receiver.RecommendedLimits(), HTTPClient: client,
		Hooks: receiver.Hooks{SET: func(_ context.Context, info receiver.SETInfo) {
			mu.Lock()
			defer mu.Unlock()
			if info.Outcome == receiver.SETHandled {
				out.Handled = append(out.Handled, string(info.EventType))
			} else if info.ErrorCode != "" {
				out.Rejected = append(out.Rejected, info.ErrorCode)
			}
		}},
	}
	if err := interop.ApplyReceiver(&cfg); err != nil {
		fail(err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	rx, err := receiver.New(ctx, cfg)
	if err != nil {
		fail(fmt.Errorf("receiver.New: %w", err))
		return
	}
	handled := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(out.Handled)
	}
	req := receiver.StreamRequest{EventsRequested: []ssf.EventType{caep.SessionRevokedEventType, caep.CredentialChangeEventType, caep.DeviceComplianceChangeEventType}}
	if *mode == "push" {
		cert, err := tls.LoadX509KeyPair(*pushCert, *pushKey)
		if err != nil {
			fail(err)
			return
		}
		secret := ssf.NewSecret("Bearer idpdbg-interop-push")
		l, err := net.Listen("tcp", *pushAddr)
		if err != nil {
			fail(err)
			return
		}
		srv := &http.Server{Handler: rx.PushHandler(receiver.PushOptions{AuthorizationHeader: secret}), ReadHeaderTimeout: 5 * time.Second}
		go srv.Serve(tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{cert}}))
		defer srv.Close()
		req.Delivery = &ssf.Delivery{Method: ssf.DeliveryPush, EndpointURL: "https://localhost:" + portOf(*pushAddr) + "/events", AuthorizationHeader: secret}
	}
	stream, err := rx.CreateStream(ctx, req)
	if err != nil {
		fail(fmt.Errorf("create stream: %w", err))
		return
	}
	out.StreamID = stream.StreamID
	if _, err := rx.RequestVerification(ctx, stream.StreamID); err != nil {
		fail(fmt.Errorf("verification: %w", err))
		return
	}
	for handled() < *expect && ctx.Err() == nil {
		if *mode == "poll" {
			if _, err := rx.Poll(ctx, stream, receiver.PollOptions{MaxEvents: 10}); err != nil {
				fail(fmt.Errorf("poll: %w", err))
				return
			}
			continue
		}
		time.Sleep(200 * time.Millisecond)
	}
	if *mode == "poll" { // acknowledge the last SETs
		rx.Poll(ctx, stream, receiver.PollOptions{MaxEvents: 1})
	}
	if st, err := rx.Status(ctx, stream.StreamID); err == nil {
		out.Status = string(st.Status)
	}
	if err := rx.DeleteStream(ctx, stream.StreamID); err != nil {
		fail(fmt.Errorf("delete: %w", err))
	}
}

func portOf(addr string) string {
	_, p, _ := net.SplitHostPort(addr)
	return p
}
