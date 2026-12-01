//go:build browser

package browser

import (
	"testing"

	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
)

// The policy builder: a policy learned from a device, a rule added, what it
// would do in the window, and its export; the draft is kept in this browser.
func TestPolicyBuilder(t *testing.T) {
	dev := firstDevice(t)
	s := open(t, "/rules?"+window(), watchPage)
	s.waitFor("the builder", `!!document.querySelector("#policy-learn") && document.querySelectorAll("#policy-learn option").length > 1`)
	s.fill(`#policy-learn select[name=device]`, dev)
	s.submit(`#policy-learn`)
	s.waitFor("learned", `/From \d+ connections: \d+ rules/.test(document.querySelector("#policy-gaps").textContent)`)
	s.clickNow(`[data-rule-add]`)
	s.waitFor("a new rule", `[...document.querySelectorAll("tr[data-rule] input[data-r=name]")].some((i) => i.value === "new rule")`)
	s.waitFor("what it would do", `/blocked/.test(document.querySelector("#policy-impact").textContent)`)
	s.clickNow(`[data-policy-export]`)
	s.waitFor("an export", `(document.querySelector("#policy-config")?.value ?? "").length > 20`)
	s.run(chromedp.Reload())
	s.waitFor("the draft kept", `[...document.querySelectorAll("tr[data-rule] input[data-r=name]")].some((i) => i.value === "new rule")`)
	s.clickNow(`[data-policy-clear]`)
	s.waitFor("started over", `document.querySelectorAll("tr[data-rule]").length === 0`)
	s.noneBad()
}

// A saved ask rule, scanned over the window, gives decisions; "Always deny"
// adds a rule to the active policy; a delete asks first.
func TestDecisions(t *testing.T) {
	var pol struct {
		ID string `json:"id"`
	}
	postJSON(t, "/api/v1/policies", map[string]any{
		"version": 2, "name": "journey",
		"defaults": map[string]string{"egress": "allow", "ingress": "allow", "intra_zone": "allow", "dns": "allow"},
		"rules": []map[string]any{{"name": "ask example", "action": "ask", "direction": "out",
			"remote": map[string]any{"type": "domain", "values": []string{"example.com"}}}},
	}, &pol)
	postJSON(t, "/api/v1/policies/"+pol.ID+"/activate", nil, nil)

	s := open(t, "/rules/decisions?"+window(), watchPage)
	s.clickNow(`#manage-scan`)
	s.waitFor("a decision", `!!document.querySelector('[data-decision$=":rule:deny"]')`)
	s.clickNow(`[data-decision$=":rule:deny"]`)
	s.run(chromedp.Evaluate(`location.hash = "#/rules/saved"`, nil))
	s.waitFor("two rules in the policy", `[...document.querySelectorAll("#manage-body tr")].some((r) => r.textContent.includes("journey") && r.children[3]?.textContent === "2")`)
	s.clickNow(`#manage-body [data-policy-delete]`)
	s.waitFor("asked first", `document.querySelector("#input-dialog").open`)
	s.run(chromedp.KeyEvent(kb.Escape))
	s.waitFor("kept", `!document.querySelector("#input-dialog").open && document.querySelector("#manage-body").textContent.includes("journey")`)
	if n := s.dialogs.Load(); n != 0 {
		t.Errorf("%d native dialogs", n)
	}
	s.noneBad()
}
