package heain

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/heainframework/heain-sdk/core"
	"github.com/heainframework/heain-sdk/internal/testpki"
)

const withCount = good + `p5_actions:
  - {type: retention.delete, category: RETENTION_OVERRIDE, kind: OPERATION, value_class: B, reversible: false, count_param: count}
`

// heain-core C53 (case I15 findings F1-F3): a manifest with count_param starts, the count comes back in the
// proposal and the receipt, CheckCount refuses a larger set, and the result is reported once.
func TestCountAndResult(t *testing.T) {
	p := testpki.New(t)
	_, _, srvPair := p.Issue(t, "core", "G")
	cert, key, _ := p.Issue(t, "app", "hello-app.a1")
	var reported map[string]json.RawMessage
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
			_, _ = w.Write([]byte(`{"action_id":"d-1","result":"WAITING_APPROVAL","value_class":"B","params_sha256":"ab12","count":20}`))
		case "/v1/app/policy/d-1/receipt":
			_, _ = w.Write([]byte(`{"action_id":"d-1","receipt":"h.p.s","tenant":"shop","kid":"shop:1","valid_until":"2026-12-30T00:15:00Z","value_class":"B","route":"APPROVE","k":1,"approved_by":["qa"],"params_sha256":"ab12","uses":1,"count":20}`))
		case "/v1/app/policy/d-1/result":
			if r.Method != http.MethodPost {
				w.WriteHeader(405)
				return
			}
			_ = json.NewDecoder(r.Body).Decode(&reported)
			_, _ = w.Write([]byte(`{"action_id":"d-1","affected":320,"count":20,"result":"over_scope"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{srvPair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: p.Pool(), MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	cfg := core.Config{URL: srv.URL, NodeID: "G", CertFile: cert, KeyFile: key, CAFile: p.CAFile, Timeout: 5 * time.Second}
	app, err := Start(context.Background(), Options{ManifestPath: writeManifest(t, withCount), InstanceID: "a1", Core: cfg, Logf: t.Logf, ModePoll: -1})
	if err != nil {
		t.Fatalf("a manifest with count_param must start (I15-F1): %v", err)
	}
	defer app.Close(context.Background())
	params := json.RawMessage(`{"filter":{"state":"pending_delete"},"count":20}`)
	r, err := app.Propose(context.Background(), Proposal{Type: "retention.delete", Params: params})
	if err != nil {
		t.Fatal(err)
	}
	if r.Count == nil || *r.Count != 20 {
		t.Fatalf("proposal count %+v", r)
	}
	rc, err := app.PolicyReceipt(context.Background(), "d-1", params, "shop")
	if err != nil {
		t.Fatal(err)
	}
	if rc.Count == nil || *rc.Count != 20 {
		t.Fatalf("receipt count %+v", rc)
	}
	if err := CheckCount(rc, 20, true); err != nil {
		t.Fatalf("20 of 20: %v", err)
	}
	if err := CheckCount(rc, 320, true); !errors.Is(err, ErrReceiptCount) {
		t.Fatalf("320 on a receipt for 20 must be refused (I15-F2): %v", err)
	}
	if err := CheckCount(Receipt{}, 5, true); err == nil {
		t.Fatal("no count when one is required must be refused")
	}
	if err := CheckCount(Receipt{}, 5, false); err != nil {
		t.Fatalf("no count, not required: %v", err)
	}
	out, err := app.PolicyResult(context.Background(), "d-1", 320)
	if err != nil {
		t.Fatal(err)
	}
	if string(reported["affected"]) != "320" || out.Result != "over_scope" || out.Count == nil || *out.Count != 20 {
		t.Fatalf("result sent %v, answer %+v", reported, out)
	}
	if _, err := app.PolicyResult(context.Background(), "d-1", -1); err == nil {
		t.Fatal("a negative affected must be refused")
	}
}
