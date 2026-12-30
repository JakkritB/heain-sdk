package manifest

import (
	"strings"
	"testing"
)

// heain-core C26, C29-c and C31 declarations: the same checks as core.
func TestCoreDeclarations(t *testing.T) {
	ok := base + `p5_actions:
  - {type: refund.pay, category: THRESHOLD_BASED, kind: OPERATION, value_class: A, reversible: false, amount_param: amount}
  - {type: costguard.throttle, category: ALLOWLIST_BASED, kind: PROTECTIVE, value_class: C, reversible: true}
alerts:
  - {kind: gpu_hot, max_severity: critical, description: GPU is hot}
config_reads: [p5.thresholds, "receipts.tenants:shop-"]
`
	if c := code(t, ok); c != "" {
		t.Fatalf("valid declarations refused: %s", c)
	}
	m, _ := Parse([]byte(ok), ".yaml")
	if d, found := m.P5ActionFor("refund.pay"); !found || d.Class() != "A" || d.AmountParam != "amount" {
		t.Fatalf("P5ActionFor: %+v %v", d, found)
	}
	if d, _ := m.P5ActionFor("costguard.throttle"); d.Category != "ALLOWLIST_BASED" {
		t.Fatalf("category %q", d.Category)
	}
	if (P5Action{Type: "x.y"}).Class() != "A" {
		t.Fatal("a class not given must be A")
	}
	for name, tail := range map[string]string{
		"protective not C":    "p5_actions:\n  - {type: a.b, category: ALLOWLIST_BASED, kind: PROTECTIVE, value_class: B}\n",
		"protective no class": "p5_actions:\n  - {type: a.b, category: ALLOWLIST_BASED, kind: PROTECTIVE}\n",
		"bad category":        "p5_actions:\n  - {type: a.b, category: SYSTEM_SURVIVAL, kind: OPERATION}\n",
		"bad kind":            "p5_actions:\n  - {type: a.b, category: ALLOWLIST_BASED, kind: MONEY}\n",
		"bad class":           "p5_actions:\n  - {type: a.b, category: ALLOWLIST_BASED, kind: OPERATION, value_class: D}\n",
		"bad type":            "p5_actions:\n  - {type: A.B, category: ALLOWLIST_BASED, kind: OPERATION}\n",
		"twice":               "p5_actions:\n  - {type: a.b, category: ALLOWLIST_BASED, kind: OPERATION}\n  - {type: a.b, category: ALLOWLIST_BASED, kind: OPERATION}\n",
		"bad amount_param":    "p5_actions:\n  - {type: a.b, category: THRESHOLD_BASED, kind: OPERATION, amount_param: \"x-y\"}\n",
		"bad count_param":     "p5_actions:\n  - {type: a.b, category: RETENTION_OVERRIDE, kind: OPERATION, count_param: \"x-y\"}\n",
		"bad alert kind":      "alerts:\n  - {kind: Gpu}\n",
		"bad severity":        "alerts:\n  - {kind: gpu_hot, max_severity: fatal}\n",
		"bad config read":     "config_reads: [\"P5\"]\n",
		"config read twice":   "config_reads: [p5.quota, p5.quota]\n",
		"unknown field":       "p5_actions:\n  - {type: a.b, category: ALLOWLIST_BASED, kind: OPERATION, thb: 5}\n",
	} {
		if c := code(t, base+tail); !strings.HasPrefix(c, CodeManifestInvalid) {
			t.Errorf("%s: want %s, got %q", name, CodeManifestInvalid, c)
		}
	}
}

// heain-core C53 (case I15 finding F1): count_param and allow_empty are known fields, as in core.
func TestC53Declarations(t *testing.T) {
	ok := base + `p5_actions:
  - {type: retention.delete, category: RETENTION_OVERRIDE, kind: OPERATION, value_class: B, reversible: false, count_param: count, allow_empty: [note]}
  - {type: a.b, category: ALLOWLIST_BASED, kind: OPERATION, value_class: C, reversible: true}
`
	if c := code(t, ok); c != "" {
		t.Fatalf("count_param and allow_empty refused: %s", c)
	}
	m, _ := Parse([]byte(ok), ".yaml")
	d, found := m.P5ActionFor("retention.delete")
	if !found || d.CountParam != "count" || len(d.AllowEmpty) != 1 || d.AllowEmpty[0] != "note" || !d.Irreversible() {
		t.Fatalf("retention.delete: %+v %v", d, found)
	}
	if d, _ := m.P5ActionFor("a.b"); d.Irreversible() || d.CountParam != "" {
		t.Fatalf("a.b: %+v", d)
	}
	if (P5Action{Type: "x.y"}).Irreversible() {
		t.Fatal("reversible not given is not irreversible (core: only reversible: false)")
	}
}
