package heain

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// P5 results (spec 02 §6).
const (
	ResultAutoApproved      = "AUTO_APPROVED"
	ResultWaitingApproval   = "WAITING_APPROVAL"
	ResultEmergencyExecuted = "EMERGENCY_EXECUTED"
	ResultApproved          = "APPROVED"
	ResultDenied            = "DENIED"
)

// P5 categories an app may use (SYSTEM_SURVIVAL is core's only).
const (
	CategoryThreshold         = "THRESHOLD_BASED"
	CategoryAllowlist         = "ALLOWLIST_BASED"
	CategoryKnowledgeUpdate   = "KNOWLEDGE_UPDATE"
	CategoryRetentionOverride = "RETENTION_OVERRIDE"
)

// Proposal asks P5 for a decision on an app-defined action.
type Proposal struct {
	Type     string         `json:"type"`
	Category string         `json:"category"`
	Value    float64        `json:"value,omitempty"`
	ZoneID   string         `json:"zone_id,omitempty"`
	Data     map[string]any `json:"data,omitempty"`
	// Params (heain-core C29-b) are the parameters of the action, a JSON
	// object sent as is: core keeps them and their params_sha256 (canonical
	// JSON), and reads the value from params[amount_param] when the
	// manifest's p5_actions declares one (Value is then not used).
	Params json.RawMessage `json:"params,omitempty"`
}

// PolicyResult is a P5 action and its result. The C29 fields are set by
// heain-core when they apply.
type PolicyResult struct {
	ActionID     string   `json:"action_id"`
	Type         string   `json:"type,omitempty"`
	Result       string   `json:"result"`
	ValueClass   string   `json:"value_class,omitempty"`   // C29-c: from the manifest's p5_actions
	ParamsSHA256 string   `json:"params_sha256,omitempty"` // C29-b
	Value        *float64 `json:"value,omitempty"`         // C29-b: the value core read from params
	Count        *int64   `json:"count,omitempty"`         // C53-1: how many items, read from params[count_param]
	Reason       string   `json:"reason,omitempty"`
	ValidUntil   string   `json:"valid_until,omitempty"`
}

// Receipt is a signed P5 receipt (heain-core C29-a): a compact JWS (EdDSA,
// typ heain-receipt, kid <tenant>:<n>) in the form of steward-adapter-sdk,
// which a system outside the tree checks with the tenant's public keys
// (GET /t/<tenant>/keys.json on core's public listener).
type Receipt struct {
	ActionID     string   `json:"action_id"`
	Receipt      string   `json:"receipt"`
	Tenant       string   `json:"tenant"`
	Kid          string   `json:"kid"`
	ValidUntil   string   `json:"valid_until"`
	ValueClass   string   `json:"value_class"`
	Route        string   `json:"route"` // AUTO | APPROVE | K_OF_N
	K            int      `json:"k"`
	ApprovedBy   []string `json:"approved_by,omitempty"`
	ParamsSHA256 string   `json:"params_sha256"`
	Uses         int      `json:"uses"`
	MaxUses      int      `json:"max_uses,omitempty"`
	// Count (heain-core C53-1): how many items the approval covers, when the
	// manifest names a count_param. The app that carries out the action must
	// refuse when the set it would touch is larger (see CheckCount).
	Count *int64 `json:"count,omitempty"`
}

// PolicyOutcome is core's answer to a result report (heain-core C53-2).
type PolicyOutcome struct {
	ActionID string `json:"action_id"`
	Affected int64  `json:"affected"`
	Count    *int64 `json:"count,omitempty"`
	Result   string `json:"result"` // within | over_scope | no_count
}

// ErrReceiptCount is returned by CheckCount when the set to act on is larger
// than the count the receipt was approved for.
var ErrReceiptCount = fmt.Errorf("receipt_count: the set to act on is larger than the receipt's count")

// CheckCount (heain-core C53-1, case I15 finding F2) compares the number of
// items an action is about to touch with the count of its receipt: more than
// was approved is refused (ErrReceiptCount). A receipt without a count passes
// unless required (the manifest named no count_param, or core is older).
func CheckCount(r Receipt, matched int64, required bool) error {
	if r.Count == nil {
		if required {
			return fmt.Errorf("receipt_no_count: the receipt carries no count")
		}
		return nil
	}
	if matched > *r.Count {
		return fmt.Errorf("%w (%d > %d)", ErrReceiptCount, matched, *r.Count)
	}
	return nil
}

// PolicyResult reports what an approved action did (heain-core C53-2,
// POST /v1/app/policy/{id}/result, once per action): affected is how many
// items it touched. Core keeps it in the audit and raises p5_over_scope when
// it is more than the approved count; a receipt with a count that is used and
// never reported raises p5_result_missing. Core takes it as the app's word,
// not as evidence.
func (a *App) PolicyResult(ctx context.Context, actionID string, affected int64) (PolicyOutcome, error) {
	if affected < 0 {
		return PolicyOutcome{}, fmt.Errorf("heain-sdk: affected must be 0 or more")
	}
	var r PolicyOutcome
	_, err := a.Core.Do(ctx, http.MethodPost, "/v1/app/policy/"+url.PathEscape(actionID)+"/result", nil, map[string]any{"affected": affected}, &r)
	return r, err
}

// Waiting reports whether an Approver still has to decide.
func (r PolicyResult) Waiting() bool { return r.Result == ResultWaitingApproval }

// Allowed reports whether the action may go ahead.
func (r PolicyResult) Allowed() bool {
	return r.Result == ResultAutoApproved || r.Result == ResultApproved || r.Result == ResultEmergencyExecuted
}

// Propose sends p to the P5 gate. It is not retried automatically (each
// proposal is a new action); thresholds and categories are policy set by
// admins, never by the app.
//
// When the manifest declares p.Type in p5_actions (heain-core C29-c) and
// p.Category is empty, the declared category is sent.
func (a *App) Propose(ctx context.Context, p Proposal) (PolicyResult, error) {
	if p.Category == "" {
		if d, ok := a.Manifest.P5ActionFor(p.Type); ok {
			p.Category = d.Category
		}
	}
	if p.Type == "" || p.Category == "" {
		return PolicyResult{}, fmt.Errorf("heain-sdk: proposal type and category are required")
	}
	var r PolicyResult
	_, err := a.Core.Do(ctx, http.MethodPost, "/v1/app/policy/propose", nil, p, &r)
	return r, err
}

// PolicyReceipt asks for a signed receipt for one of this instance's
// approved proposals (heain-core C29-a, POST /v1/app/policy/{id}/receipt).
// params must be the parameters the proposal carried (core compares their
// hash); tenant may be empty when the app is in one tenant of
// receipts.tenants. Each receipt counts as one use of the approval.
func (a *App) PolicyReceipt(ctx context.Context, actionID string, params json.RawMessage, tenant string) (Receipt, error) {
	body := map[string]any{}
	if len(params) > 0 {
		body["params"] = params
	}
	if tenant != "" {
		body["tenant"] = tenant
	}
	var r Receipt
	_, err := a.Core.Do(ctx, http.MethodPost, "/v1/app/policy/"+url.PathEscape(actionID)+"/receipt", nil, body, &r)
	return r, err
}

// PolicyStatus reads the result of one of this instance's proposals.
func (a *App) PolicyStatus(ctx context.Context, actionID string) (PolicyResult, error) {
	var r PolicyResult
	_, err := a.Core.Do(ctx, http.MethodGet, "/v1/app/policy/"+url.PathEscape(actionID), nil, nil, &r)
	return r, err
}

// PolicyPoll is how often WaitPolicy asks.
var PolicyPoll = 2 * time.Second

// WaitPolicy polls until the action is decided or ctx ends.
func (a *App) WaitPolicy(ctx context.Context, actionID string) (PolicyResult, error) {
	for {
		r, err := a.PolicyStatus(ctx, actionID)
		if err == nil && !r.Waiting() {
			return r, nil
		}
		if err != nil && !retryable(err) {
			return r, err
		}
		select {
		case <-ctx.Done():
			return r, ctx.Err()
		case <-time.After(PolicyPoll):
		}
	}
}

// Broadcast proposes a P7 discovery (always through P5, KNOWLEDGE_UPDATE).
// Core sanitizes and validates an approved payload before fan-out.
func (a *App) Broadcast(ctx context.Context, discoveryID, originZone string, payload map[string]any) (PolicyResult, error) {
	var r PolicyResult
	_, err := a.Core.Do(ctx, http.MethodPost, "/v1/app/broadcast", nil,
		map[string]any{"discovery_id": discoveryID, "origin_zone_id": originZone, "payload": payload}, &r)
	return r, err
}
