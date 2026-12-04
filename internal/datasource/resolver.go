// SPDX-License-Identifier: AGPL-3.0-only
package datasource

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	identityv1alpha1 "go.miloapis.com/milo/pkg/apis/identity/v1alpha1"

	"go.miloapis.com/fraud/internal/provider"
)

// MaxMindTrackingTokenAnnotation is the milo Session annotation key that
// auth-provider-zitadel populates from Zitadel session metadata. The
// resolver reads it from the latest Session and forwards the value to
// MaxMind as device.tracking_token. Missing annotation is non-fatal —
// fraud evaluation continues with the other signals.
const MaxMindTrackingTokenAnnotation = "iam.miloapis.com/maxmind-tracking-token"

// RecaptchaScoreAnnotation is the milo Session annotation key that
// auth-provider-zitadel populates from the recaptcha/score Zitadel session
// metadata auth-ui writes at sign-up. It holds the verified reCAPTCHA v3
// score as a decimal string. A missing or malformed annotation is non-fatal.
const RecaptchaScoreAnnotation = "iam.miloapis.com/recaptcha-score"

// ErrNoSessions is returned by Resolve when the user has no Sessions yet. An
// email sign-up gets its first one only once the user follows the
// verification link.
var ErrNoSessions = errors.New("no sessions found")

// Resolver fetches data from the platform's User CRD and the identity Sessions
// API to build a provider.Input for the fraud evaluation pipeline.
type Resolver struct {
	client client.Client
}

// NewResolver creates a new data source resolver.
func NewResolver(c client.Client) *Resolver {
	return &Resolver{client: c}
}

// Resolve fetches the User resource and the most recent Session for the given
// user, returning a populated provider.Input.
//
// Missing data is handled gracefully — if the User or Session is unavailable,
// the corresponding fields are simply empty. Providers handle missing fields
// on their own.
func (r *Resolver) Resolve(ctx context.Context, userUID string) (provider.Input, error) {
	log := logf.FromContext(ctx)

	var input provider.Input

	if err := r.resolveUser(ctx, userUID, &input); err != nil {
		log.Info("failed to resolve user data, continuing with empty user fields", "user", userUID, "error", err)
	}

	var sessionErr error
	if err := r.resolveSession(ctx, userUID, &input); err != nil {
		log.Info("failed to resolve session data, continuing with empty session fields", "user", userUID, "error", err)
		sessionErr = err
	}

	log.Info("resolved provider input",
		"user", userUID,
		"email", input.EmailAddress,
		"emailDomain", input.EmailDomain,
		"ip", input.IPAddress,
		"userAgent", input.UserAgent,
		"hasTrackingToken", input.TrackingToken != "",
		"hasRecaptchaScore", input.RecaptchaScore != nil,
	)

	return input, sessionErr
}

// resolveUser fetches the User CR and populates email and name fields.
func (r *Resolver) resolveUser(ctx context.Context, userUID string, input *provider.Input) error {
	var user iamv1alpha1.User
	if err := r.client.Get(ctx, client.ObjectKey{Name: userUID}, &user); err != nil {
		return fmt.Errorf("failed to get User %q: %w", userUID, err)
	}

	input.EmailAddress = user.Spec.Email
	input.FirstName = user.Spec.GivenName
	input.LastName = user.Spec.FamilyName

	if parts := strings.SplitN(user.Spec.Email, "@", 2); len(parts) == 2 {
		input.EmailDomain = parts[1]
	}

	return nil
}

// resolveSession lists the user's Sessions from the identity API, picks the
// most recent one (LastUpdatedAt desc, then CreatedAt desc), and copies the
// IP and UserAgent into input.
//
// The sign-up annotations (tracking token, reCAPTCHA score) are only written
// on the session created at sign-up, so a later session, such as a passkey
// sign-in, can be the most recent one without them. Each is read from the
// most recent session that carries it.
//
// The Sessions API is an aggregated apiserver; the manager client is configured
// to bypass the cache for this type via Cache.DisableFor in main.go.
func (r *Resolver) resolveSession(ctx context.Context, userUID string, input *provider.Input) error {
	var sessions identityv1alpha1.SessionList
	if err := r.client.List(ctx, &sessions, client.MatchingFields{"status.userUID": userUID}); err != nil {
		return fmt.Errorf("failed to list Sessions for user %q: %w", userUID, err)
	}

	if len(sessions.Items) == 0 {
		return fmt.Errorf("%w for user %q", ErrNoSessions, userUID)
	}

	sort.Slice(sessions.Items, func(i, j int) bool {
		ai, aj := sessions.Items[i].Status, sessions.Items[j].Status
		ti := ai.CreatedAt.Time
		if ai.LastUpdatedAt != nil {
			ti = ai.LastUpdatedAt.Time
		}
		tj := aj.CreatedAt.Time
		if aj.LastUpdatedAt != nil {
			tj = aj.LastUpdatedAt.Time
		}
		return ti.After(tj)
	})

	latest := sessions.Items[0]
	input.IPAddress = latest.Status.IP
	input.UserAgent = latest.Status.UserAgent

	if token := newestAnnotation(sessions.Items, MaxMindTrackingTokenAnnotation); token != "" {
		input.TrackingToken = token
	}

	if raw := newestAnnotation(sessions.Items, RecaptchaScoreAnnotation); raw != "" {
		score, err := strconv.ParseFloat(raw, 64)
		// ParseFloat accepts "NaN", which fails both range checks.
		if err != nil || math.IsNaN(score) || score < 0 || score > 1 {
			logf.FromContext(ctx).Info("ignoring malformed reCAPTCHA score annotation", "user", userUID, "value", raw)
		} else {
			input.RecaptchaScore = &score
		}
	}

	return nil
}

// newestAnnotation returns the value of key on the first session that has a
// non-empty one. sessions must be sorted newest first.
func newestAnnotation(sessions []identityv1alpha1.Session, key string) string {
	for _, s := range sessions {
		if v := s.Annotations[key]; v != "" {
			return v
		}
	}

	return ""
}
