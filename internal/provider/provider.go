// SPDX-License-Identifier: AGPL-3.0-only
package provider

import "context"

// Input holds the merged input data from all data sources.
type Input struct {
	EmailAddress   string
	EmailDomain    string
	FirstName      string
	LastName       string
	IPAddress      string
	UserAgent      string
	AcceptLanguage string
	// TrackingToken is the MaxMind minFraud device-tracking token captured by
	// the browser SDK and attached to the Zitadel session at signup. The
	// resolver reads it from the Session annotation written by
	// auth-provider-zitadel; providers forward it as device.tracking_token.
	TrackingToken string
	// RecaptchaScore is the reCAPTCHA v3 score (0.0 to 1.0, where higher is
	// more likely human) auth-ui verified when the user signed up, or nil
	// when none was recorded. A missing or invalid token is recorded as 0.
	RecaptchaScore *float64
}

// Result holds the output of a provider evaluation.
// Error is embedded in the struct (rather than returned separately) so that
// callers can inspect both the partial result and the error — this is required
// for FailOpen semantics where we log the error but continue with score=0.
type Result struct {
	// Score is the normalized fraud risk score (0-100).
	Score float64
	// Signals lists the risk signals that fired in the provider's response.
	Signals []string
	// RawResponse is the raw provider response for debugging.
	RawResponse string
	// Error is set if the provider call failed.
	Error error
}

// Provider is the interface that fraud detection providers implement.
type Provider interface {
	// Name returns the provider name (e.g. "maxmind").
	Name() string
	// Evaluate runs the fraud check with the given input and returns a result.
	Evaluate(ctx context.Context, input Input) Result
}
