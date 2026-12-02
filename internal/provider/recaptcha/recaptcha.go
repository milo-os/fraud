// SPDX-License-Identifier: AGPL-3.0-only

// Package recaptcha scores a user by the reCAPTCHA v3 score auth-ui verified
// when they signed up. It makes no calls of its own: auth-ui verifies the
// token with Google, and the score reaches the fraud service on the user's
// Session (see datasource.RecaptchaScoreAnnotation).
package recaptcha

import (
	"context"
	"encoding/json"
	"fmt"

	"go.miloapis.com/fraud/internal/provider"
)

// Band maps reCAPTCHA scores below a cut-off to a fraud score.
type Band struct {
	// Below is the reCAPTCHA score, times 100, under which the band applies:
	// 50 matches scores under 0.5.
	Below int
	// Score is the fraud score (0-100) the band reports.
	Score float64
}

// Provider turns a reCAPTCHA v3 score (0.0 bot to 1.0 human) into a fraud
// score (0 to 100 risk).
type Provider struct {
	bands        []Band
	missingScore float64
}

// New returns a Provider. missingScore is the fraud score reported when no
// reCAPTCHA score was recorded for the user.
func New(bands []Band, missingScore float64) *Provider {
	return &Provider{bands: bands, missingScore: missingScore}
}

// Name returns the provider name.
func (p *Provider) Name() string {
	return "recaptcha"
}

// Evaluate reports the highest score of the bands the user's reCAPTCHA
// score falls into, or zero when it falls into none.
func (p *Provider) Evaluate(_ context.Context, input provider.Input) provider.Result {
	raw, _ := json.Marshal(struct {
		RecaptchaScore *float64 `json:"recaptcha_score"`
	}{input.RecaptchaScore})

	if input.RecaptchaScore == nil {
		return provider.Result{
			Score:       clamp(p.missingScore),
			Signals:     []string{"NoRecaptchaScore"},
			RawResponse: string(raw),
		}
	}

	recaptcha := *input.RecaptchaScore
	// Compare in hundredths so 0.5 against a cut-off of 50 doesn't depend
	// on floating point rounding.
	hundredths := int(recaptcha*100 + 0.5)

	var score float64
	matched := false
	for _, band := range p.bands {
		if hundredths < band.Below {
			matched = true
			if band.Score > score {
				score = band.Score
			}
		}
	}

	result := provider.Result{Score: clamp(score), RawResponse: string(raw)}
	if matched {
		result.Signals = []string{fmt.Sprintf("LowRecaptchaScore (%g)", recaptcha)}
	}

	return result
}

func clamp(score float64) float64 {
	return min(max(score, 0), 100)
}

// Compile-time check that Provider implements provider.Provider.
var _ provider.Provider = (*Provider)(nil)
