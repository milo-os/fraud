// SPDX-License-Identifier: AGPL-3.0-only
package maxmind

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"go.miloapis.com/fraud/internal/provider"
)

const (
	defaultEndpoint = "https://minfraud.maxmind.com/minfraud/v2.0/score"
	defaultTimeout  = 10 * time.Second
)

// Client is a MaxMind minFraud API client.
type Client struct {
	httpClient *http.Client
	endpoint   string
	accountID  string
	licenseKey string
	rules      []SignalRule
}

// SignalRule raises the score the client reports to at least Score when
// Signal fires in the minFraud response. See the Signal constants in the
// fraud API for the response field each signal reads.
type SignalRule struct {
	Signal string
	Score  float64
	// MinConfidence, when above zero, is the lowest confidence (1-99) at
	// which the signal counts. A signal MaxMind reports without a
	// confidence doesn't count for a rule that sets one.
	MinConfidence int
}

// Option configures a Client.
type Option func(*Client)

// WithHTTPClient sets a custom http.Client, replacing the default.
func WithHTTPClient(c *http.Client) Option {
	return func(cl *Client) {
		cl.httpClient = c
	}
}

// WithSignalRules sets the rules that raise the score when risk signals fire.
func WithSignalRules(rules []SignalRule) Option {
	return func(cl *Client) {
		cl.rules = rules
	}
}

// WithTimeout sets the timeout on the default http.Client.
// Ignored if WithHTTPClient is also used (set the timeout on your client instead).
func WithTimeout(d time.Duration) Option {
	return func(cl *Client) {
		cl.httpClient.Timeout = d
	}
}

// NewClient creates a new MaxMind minFraud client. If endpoint is empty,
// the production minFraud Score endpoint is used.
func NewClient(endpoint, accountID, licenseKey string, opts ...Option) *Client {
	if endpoint == "" {
		endpoint = defaultEndpoint
	}

	c := &Client{
		httpClient: &http.Client{Timeout: defaultTimeout},
		endpoint:   endpoint,
		accountID:  accountID,
		licenseKey: licenseKey,
	}

	for _, o := range opts {
		o(c)
	}

	return c
}

// Name returns the provider name.
func (c *Client) Name() string {
	return "maxmind"
}

// minfraudRequest represents the minFraud API request body.
type minfraudRequest struct {
	Device *deviceField `json:"device,omitempty"`
	Email  *emailField  `json:"email,omitempty"`
}

type deviceField struct {
	IPAddress      string `json:"ip_address,omitempty"`
	UserAgent      string `json:"user_agent,omitempty"`
	AcceptLanguage string `json:"accept_language,omitempty"`
	// TrackingToken is the value returned by the device.js / trackDevice()
	// browser SDK. MaxMind documents this as `device.tracking_token` and uses
	// it for explicit device linking across sessions.
	TrackingToken string `json:"tracking_token,omitempty"`
}

type emailField struct {
	Address string `json:"address,omitempty"`
	Domain  string `json:"domain,omitempty"`
}

// minfraudResponse represents the relevant fields from a minFraud response.
// The ip_address and email objects are only returned by Insights and
// Factors, not by Score.
type minfraudResponse struct {
	RiskScore float64 `json:"risk_score"`
	IPAddress struct {
		Anonymizer anonymizerField `json:"anonymizer"`
		// Traits carries the same anonymizer flags, deprecated by MaxMind
		// in November 2025 but still returned. They're read only as a
		// fallback.
		Traits anonymizerFlags `json:"traits"`
	} `json:"ip_address"`
	Email struct {
		IsDisposable bool `json:"is_disposable"`
		IsHighRisk   bool `json:"is_high_risk"`
	} `json:"email"`
}

// anonymizerFlags are the anonymizer booleans. MaxMind omits each key
// unless it is true.
type anonymizerFlags struct {
	IsAnonymous        bool `json:"is_anonymous"`
	IsAnonymousVPN     bool `json:"is_anonymous_vpn"`
	IsHostingProvider  bool `json:"is_hosting_provider"`
	IsPublicProxy      bool `json:"is_public_proxy"`
	IsResidentialProxy bool `json:"is_residential_proxy"`
	IsTorExitNode      bool `json:"is_tor_exit_node"`
}

type anonymizerField struct {
	anonymizerFlags
	// Confidence is MaxMind's 1-99 confidence that the network is an
	// actively used VPN service.
	Confidence int `json:"confidence"`
	// Residential is present when the network is a suspected residential
	// proxy, even when none of the flags are set.
	Residential *struct {
		Confidence int `json:"confidence"`
	} `json:"residential"`
}

// Signal names, matching the fraud API's Signal values.
const (
	signalAnonymousIP      = "AnonymousIP"
	signalAnonymousVPN     = "AnonymousVPN"
	signalHostingProvider  = "HostingProvider"
	signalPublicProxy      = "PublicProxy"
	signalResidentialProxy = "ResidentialProxy"
	signalTorExitNode      = "TorExitNode"
	signalDisposableEmail  = "DisposableEmail"
	signalHighRiskEmail    = "HighRiskEmail"
)

// detectedSignal is a signal that fired, with MaxMind's confidence in it,
// or zero when MaxMind reports none.
type detectedSignal struct {
	name       string
	confidence int
}

// detectSignals lists the risk signals that fired in a response.
func detectSignals(resp minfraudResponse) []detectedSignal {
	anon := resp.IPAddress.Anonymizer
	flags := anon.anonymizerFlags
	legacy := resp.IPAddress.Traits

	var out []detectedSignal
	add := func(fired bool, name string, confidence int) {
		if fired {
			out = append(out, detectedSignal{name: name, confidence: confidence})
		}
	}

	// MaxMind's anonymizer.confidence is its confidence in an active VPN
	// service, so it only applies to AnonymousVPN. The residential object
	// carries its own confidence for ResidentialProxy. The other flags have
	// no confidence of their own and are reported without one, so a rule
	// that sets minConfidence never fires on them.
	add(flags.IsAnonymous || legacy.IsAnonymous, signalAnonymousIP, 0)
	add(flags.IsAnonymousVPN || legacy.IsAnonymousVPN, signalAnonymousVPN, anon.Confidence)
	add(flags.IsHostingProvider || legacy.IsHostingProvider, signalHostingProvider, 0)
	add(flags.IsPublicProxy || legacy.IsPublicProxy, signalPublicProxy, 0)
	add(flags.IsTorExitNode || legacy.IsTorExitNode, signalTorExitNode, 0)

	residentialConfidence := 0
	if anon.Residential != nil {
		residentialConfidence = anon.Residential.Confidence
	}
	add(flags.IsResidentialProxy || legacy.IsResidentialProxy || anon.Residential != nil,
		signalResidentialProxy, residentialConfidence)

	add(resp.Email.IsDisposable, signalDisposableEmail, 0)
	add(resp.Email.IsHighRisk, signalHighRiskEmail, 0)

	return out
}

// applyRules returns the highest of score and the score of every rule whose
// signal fired at sufficient confidence.
func applyRules(score float64, detected []detectedSignal, rules []SignalRule) float64 {
	for _, rule := range rules {
		for _, d := range detected {
			if d.name != rule.Signal {
				continue
			}
			if rule.MinConfidence > 0 && d.confidence < rule.MinConfidence {
				continue
			}
			if rule.Score > score {
				score = rule.Score
			}
		}
	}

	return score
}

// signalLabels describes the detected signals for a reviewer, e.g.
// "ResidentialProxy (confidence 65)".
func signalLabels(detected []detectedSignal) []string {
	if len(detected) == 0 {
		return nil
	}

	labels := make([]string, 0, len(detected))
	for _, d := range detected {
		if d.confidence > 0 {
			labels = append(labels, fmt.Sprintf("%s (confidence %d)", d.name, d.confidence))
		} else {
			labels = append(labels, d.name)
		}
	}

	return labels
}

// Evaluate runs the minFraud check with the given input and returns a result.
func (c *Client) Evaluate(ctx context.Context, input provider.Input) provider.Result {
	reqBody := buildRequest(input)

	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return provider.Result{Error: fmt.Errorf("maxmind: failed to marshal request: %w", err)}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return provider.Result{Error: fmt.Errorf("maxmind: failed to create request: %w", err)}
	}

	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth(c.accountID, c.licenseKey)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return provider.Result{Error: fmt.Errorf("maxmind: request failed: %w", err)}
	}
	defer resp.Body.Close() //nolint:errcheck

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return provider.Result{Error: fmt.Errorf("maxmind: failed to read response body: %w", err)}
	}

	rawResponse := string(respBody)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return provider.Result{
			RawResponse: rawResponse,
			Error:       fmt.Errorf("maxmind: unexpected status code %d: %s", resp.StatusCode, rawResponse),
		}
	}

	var mfResp minfraudResponse
	if err := json.Unmarshal(respBody, &mfResp); err != nil {
		return provider.Result{
			RawResponse: rawResponse,
			Error:       fmt.Errorf("maxmind: failed to parse response: %w", err),
		}
	}

	detected := detectSignals(mfResp)
	score := applyRules(mfResp.RiskScore, detected, c.rules)
	if score < 0 {
		score = 0
	}

	if score > 100 {
		score = 100
	}

	return provider.Result{
		Score:       score,
		Signals:     signalLabels(detected),
		RawResponse: rawResponse,
	}
}

// buildRequest constructs the minFraud request from the provider input,
// only including non-empty fields.
func buildRequest(input provider.Input) minfraudRequest {
	var req minfraudRequest

	// Build device field if any device-related input is provided.
	if input.IPAddress != "" || input.UserAgent != "" || input.AcceptLanguage != "" || input.TrackingToken != "" {
		req.Device = &deviceField{
			IPAddress:      input.IPAddress,
			UserAgent:      input.UserAgent,
			AcceptLanguage: input.AcceptLanguage,
			TrackingToken:  input.TrackingToken,
		}
	}

	// Build email field if any email-related input is provided.
	if input.EmailAddress != "" || input.EmailDomain != "" {
		req.Email = &emailField{
			Address: input.EmailAddress,
			Domain:  input.EmailDomain,
		}
	}

	return req
}

// Compile-time check that Client implements provider.Provider.
var _ provider.Provider = (*Client)(nil)
