// SPDX-License-Identifier: AGPL-3.0-only
package recaptcha

import (
	"context"
	"reflect"
	"testing"

	"go.miloapis.com/fraud/internal/provider"
)

func score(v float64) *float64 { return &v }

func TestEvaluate(t *testing.T) {
	t.Parallel()

	// Review anything under 0.5 and deactivate anything under 0.3, against a
	// policy that reviews at 10 and deactivates at 50.
	bands := []Band{{Below: 50, Score: 10}, {Below: 30, Score: 50}}

	tests := []struct {
		name        string
		bands       []Band
		missing     float64
		input       *float64
		wantScore   float64
		wantSignals []string
		wantRaw     string
	}{
		{"human", bands, 0, score(0.9), 0, nil, `{"recaptcha_score":0.9}`},
		{"exactly at the cut-off is not below it", bands, 0, score(0.5), 0, nil, `{"recaptcha_score":0.5}`},
		{"under 0.5 is reviewed", bands, 0, score(0.4), 10, []string{"LowRecaptchaScore (0.4)"}, `{"recaptcha_score":0.4}`},
		{"0.3 is reviewed, not deactivated", bands, 0, score(0.3), 10, []string{"LowRecaptchaScore (0.3)"}, `{"recaptcha_score":0.3}`},
		{"under 0.3 takes the higher band", bands, 0, score(0.1), 50, []string{"LowRecaptchaScore (0.1)"}, `{"recaptcha_score":0.1}`},
		{"a failed token is recorded as 0", bands, 0, score(0), 50, []string{"LowRecaptchaScore (0)"}, `{"recaptcha_score":0}`},
		{"no bands scores nothing", nil, 0, score(0.1), 0, nil, `{"recaptcha_score":0.1}`},
		{"no score uses the missing score", bands, 0, nil, 0, []string{"NoRecaptchaScore"}, `{"recaptcha_score":null}`},
		{"missing score can be raised", bands, 5, nil, 5, []string{"NoRecaptchaScore"}, `{"recaptcha_score":null}`},
		{"band scores are clamped", []Band{{Below: 100, Score: 500}}, 0, score(0.9), 100, []string{"LowRecaptchaScore (0.9)"}, `{"recaptcha_score":0.9}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := New(tt.bands, tt.missing).Evaluate(context.Background(), provider.Input{RecaptchaScore: tt.input})
			if got.Error != nil {
				t.Fatalf("unexpected error: %v", got.Error)
			}
			if got.Score != tt.wantScore {
				t.Errorf("score = %v, want %v", got.Score, tt.wantScore)
			}
			if !reflect.DeepEqual(got.Signals, tt.wantSignals) {
				t.Errorf("signals = %q, want %q", got.Signals, tt.wantSignals)
			}
			if got.RawResponse != tt.wantRaw {
				t.Errorf("raw response = %s, want %s", got.RawResponse, tt.wantRaw)
			}
		})
	}
}

func TestName(t *testing.T) {
	t.Parallel()

	if got := New(nil, 0).Name(); got != "recaptcha" {
		t.Errorf("Name() = %q, want recaptcha", got)
	}
}
