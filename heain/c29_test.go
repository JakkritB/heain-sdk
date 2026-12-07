package heain

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/heainframework/heain-sdk/core"
	"github.com/heainframework/heain-sdk/internal/testpki"
)

const withP5 = good + `p5_actions:
  - {type: refund.pay, category: THRESHOLD_BASED, kind: OPERATION, value_class: A, amount_param: amount}
`

// heain-core C29: the category comes from p5_actions, params go as they are,
// and a receipt is asked for with the same params.
func TestProposeParamsAndReceipt(t *testing.T) {
	p := testpki.New(t)
	_, _, srvPair := p.Issue(t, "core", "G")
	cert, key, _ := p.Issue(t, "app", "hello-app.a1")
	var proposed, asked map[string]json.RawMessage
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/app/info":
			_, _ = w.Write([]byte(`{"core_version":"1.3.0","api_versions":["v1"],"node_id":"G","mode":"normal"}`))
		case "/v1/app/register", "/v1/app/heartbeat":
			_, _ = w.Write([]byte(`{"registration_id":"hello-app.a1","status":"active","heartbeat_interval_s":60}`))
		case "/v1/app/deregister":
			_, _ = w.Write([]byte(`{}`))
		case "/v1/app/policy/propose":
			_ = json.NewDecoder(r.Body).Decode(&proposed)
			_, _ = w.Write([]byte(`{"action_id":"a-1","result":"WAITING_APPROVAL","value_class":"A","params_sha256":"6ca3","value":90000}`))
		case "/v1/app/policy/a-1/receipt":
			_ = json.NewDecoder(r.Body).Decode(&asked)
			_, _ = w.Write([]byte(`{"action_id":"a-1","receipt":"h.p.s","tenant":"shop","kid":"shop:1","valid_until":"2026-12-07T00:15:00Z","value_class":"A","route":"K_OF_N","k":2,"approved_by":["ceo","cfo"],"params_sha256":"6ca3","uses":1,"future_field":true}`))
		default:
			w.WriteHeader(404)
		}
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{srvPair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: p.Pool(), MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	cfg := core.Config{URL: srv.URL, NodeID: "G", CertFile: cert, KeyFile: key, CAFile: p.CAFile, Timeout: 5 * time.Second}
	app, err := Start(context.Background(), Options{ManifestPath: writeManifest(t, withP5), InstanceID: "a1", Core: cfg, Logf: t.Logf, ModePoll: -1})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close(context.Background())
	params := json.RawMessage(`{"amount":90000,"order":"o-1"}`)
	r, err := app.Propose(context.Background(), Proposal{Type: "refund.pay", Params: params, Data: map[string]any{"why": "late"}})
	if err != nil {
		t.Fatal(err)
	}
	if string(proposed["category"]) != `"THRESHOLD_BASED"` || string(proposed["params"]) != string(params) {
		t.Fatalf("sent category %s params %s", proposed["category"], proposed["params"])
	}
	if r.ValueClass != "A" || r.ParamsSHA256 != "6ca3" || r.Value == nil || *r.Value != 90000 || !r.Waiting() {
		t.Fatalf("result %+v", r)
	}
	if _, err := app.Propose(context.Background(), Proposal{Type: "not.declared"}); err == nil {
		t.Fatal("a type not in p5_actions and no category must be refused by the SDK")
	}
	rc, err := app.PolicyReceipt(context.Background(), "a-1", params, "shop")
	if err != nil {
		t.Fatal(err)
	}
	if string(asked["params"]) != string(params) || string(asked["tenant"]) != `"shop"` {
		t.Fatalf("receipt asked with %v", asked)
	}
	if rc.Receipt != "h.p.s" || rc.Route != "K_OF_N" || rc.K != 2 || len(rc.ApprovedBy) != 2 || rc.Kid != "shop:1" || rc.Uses != 1 {
		t.Fatalf("receipt %+v", rc)
	}
}
