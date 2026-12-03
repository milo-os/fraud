// SPDX-License-Identifier: AGPL-3.0-only
package maxmind

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"go.miloapis.com/fraud/internal/provider"
)

// Factors responses shaped like the ones production receives. MaxMind omits
// each anonymizer flag unless it is true.
const (
	cleanResponse = `{"risk_score": 0.4, "ip_address": {"risk": 0.01, "traits": {"user_type": "residential"}},
		"email": {"is_disposable": false, "is_free": true, "is_high_risk": false}}`

	weakResidentialResponse = `{"risk_score": 0.13, "ip_address": {"risk": 0.01,
		"anonymizer": {"residential": {"confidence": 1, "provider_name": "example"}},
		"traits": {"user_type": "residential"}}}`

	strongResidentialResponse = `{"risk_score": 3.5, "ip_address": {"risk": 73.44,
		"anonymizer": {"residential": {"confidence": 65, "provider_name": "example"}},
		"traits": {"user_type": "residential"}}}`

	hostingResponse = `{"risk_score": 0.29, "ip_address": {"risk": 22.5,
		"anonymizer": {"is_anonymous": true, "is_hosting_provider": true},
		"traits": {"is_anonymous": true, "is_hosting_provider": true, "user_type": "hosting"}}}`

	vpnResponse = `{"risk_score": 2, "ip_address": {
		"anonymizer": {"is_anonymous": true, "is_anonymous_vpn": true, "confidence": 99, "provider_name": "examplevpn"}}}`

	legacyTraitsOnlyResponse = `{"risk_score": 1, "ip_address": {
		"traits": {"is_anonymous": true, "is_tor_exit_node": true}}}`

	emailResponse = `{"risk_score": 5, "email": {"is_disposable": true, "is_high_risk": true}}`

	// A high VPN confidence alongside every other IP flag, including a
	// residential proxy flag with no residential object. Only AnonymousVPN
	// may carry the VPN confidence.
	mixedResponse = `{"risk_score": 1, "ip_address": {
		"anonymizer": {"confidence": 99, "is_anonymous": true, "is_anonymous_vpn": true,
			"is_hosting_provider": true, "is_public_proxy": true, "is_residential_proxy": true,
			"is_tor_exit_node": true}}}`

	scoreOnlyResponse = `{"risk_score": 12.5}`
)

func evaluateWith(t *testing.T, body string, rules []SignalRule) provider.Result {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	result := NewClient(srv.URL, "id", "key", WithSignalRules(rules)).Evaluate(context.Background(), provider.Input{
		EmailAddress: "user@example.com",
		IPAddress:    "192.0.2.1",
	})
	if result.Error != nil {
		t.Fatalf("Evaluate: %v", result.Error)
	}

	return result
}

func TestEvaluate_SignalsDetected(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body string
		want []string
	}{
		{"clean", cleanResponse, nil},
		{"weak residential proxy", weakResidentialResponse, []string{"ResidentialProxy (confidence 1)"}},
		{"strong residential proxy", strongResidentialResponse, []string{"ResidentialProxy (confidence 65)"}},
		{"hosting provider", hostingResponse, []string{"AnonymousIP", "HostingProvider"}},
		{"vpn", vpnResponse, []string{"AnonymousIP", "AnonymousVPN (confidence 99)"}},
		{"mixed", mixedResponse, []string{
			"AnonymousIP", "AnonymousVPN (confidence 99)", "HostingProvider", "PublicProxy",
			"TorExitNode", "ResidentialProxy",
		}},
		{"deprecated traits only", legacyTraitsOnlyResponse, []string{"AnonymousIP", "TorExitNode"}},
		{"email", emailResponse, []string{"DisposableEmail", "HighRiskEmail"}},
		{"score endpoint", scoreOnlyResponse, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := evaluateWith(t, tt.body, nil)
			if !reflect.DeepEqual(got.Signals, tt.want) {
				t.Errorf("signals = %q, want %q", got.Signals, tt.want)
			}
		})
	}
}

func TestEvaluate_SignalRules(t *testing.T) {
	t.Parallel()

	// The rules an operator might set against a policy that reviews at 10
	// and deactivates at 50.
	rules := []SignalRule{
		{Signal: "HostingProvider", Score: 10},
		{Signal: "AnonymousVPN", Score: 10},
		{Signal: "ResidentialProxy", Score: 10, MinConfidence: 50},
		{Signal: "TorExitNode", Score: 50},
		{Signal: "DisposableEmail", Score: 50},
	}

	tests := []struct {
		name      string
		body      string
		rules     []SignalRule
		wantScore float64
	}{
		{"no rules keeps the provider score", hostingResponse, nil, 0.29},
		{"clean response keeps the provider score", cleanResponse, rules, 0.4},
		{"hosting provider raises to review", hostingResponse, rules, 10},
		{"vpn raises to review", vpnResponse, rules, 10},
		{"residential proxy below min confidence is ignored", weakResidentialResponse, rules, 0.13},
		{"residential proxy at confidence raises to review", strongResidentialResponse, rules, 10},
		{"deprecated tor flag raises to deactivate", legacyTraitsOnlyResponse, rules, 50},
		{"disposable email raises to deactivate", emailResponse, rules, 50},
		{"higher provider score wins over a rule", scoreOnlyResponse, []SignalRule{{Signal: "HostingProvider", Score: 10}}, 12.5},
		{
			"highest of several fired rules wins",
			emailResponse,
			[]SignalRule{{Signal: "HighRiskEmail", Score: 20}, {Signal: "DisposableEmail", Score: 60}},
			60,
		},
		{
			"min confidence with no reported confidence doesn't count",
			hostingResponse,
			[]SignalRule{{Signal: "HostingProvider", Score: 10, MinConfidence: 30}},
			0.29,
		},
		{
			"rules can't push the score past 100",
			emailResponse,
			[]SignalRule{{Signal: "DisposableEmail", Score: 150}},
			100,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := evaluateWith(t, tt.body, tt.rules)
			if got.Score != tt.wantScore {
				t.Errorf("score = %v, want %v", got.Score, tt.wantScore)
			}
		})
	}
}

// A high VPN confidence must only satisfy minConfidence on the VPN signal.
// The other IP signals have no confidence of their own, so a rule that
// sets one never fires on them.
func TestEvaluate_VPNConfidenceOnlyAppliesToVPN(t *testing.T) {
	t.Parallel()

	for _, signal := range []string{"AnonymousIP", "HostingProvider", "PublicProxy", "TorExitNode", "ResidentialProxy"} {
		t.Run(signal, func(t *testing.T) {
			t.Parallel()

			got := evaluateWith(t, mixedResponse, []SignalRule{{Signal: signal, Score: 50, MinConfidence: 50}})
			if got.Score != 1 {
				t.Errorf("score = %v, want 1: the VPN confidence satisfied the %s rule", got.Score, signal)
			}

			got = evaluateWith(t, mixedResponse, []SignalRule{{Signal: signal, Score: 50}})
			if got.Score != 50 {
				t.Errorf("score = %v, want 50: the %s rule without minConfidence should fire", got.Score, signal)
			}
		})
	}

	t.Run("AnonymousVPN", func(t *testing.T) {
		t.Parallel()

		got := evaluateWith(t, mixedResponse, []SignalRule{{Signal: "AnonymousVPN", Score: 50, MinConfidence: 50}})
		if got.Score != 50 {
			t.Errorf("score = %v, want 50: the VPN rule should use the VPN confidence", got.Score)
		}
	})
}
