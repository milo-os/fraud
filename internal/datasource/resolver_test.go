// SPDX-License-Identifier: AGPL-3.0-only
package datasource

import (
	"context"
	"errors"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	identityv1alpha1 "go.miloapis.com/milo/pkg/apis/identity/v1alpha1"
)

var base = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func session(name string, createdMinutes int, ip string, annotations map[string]string) *identityv1alpha1.Session {
	return &identityv1alpha1.Session{
		ObjectMeta: metav1.ObjectMeta{Name: name, Annotations: annotations},
		Status: identityv1alpha1.SessionStatus{
			UserUID:   "user-1",
			IP:        ip,
			UserAgent: "agent-" + name,
			CreatedAt: metav1.NewTime(base.Add(time.Duration(createdMinutes) * time.Minute)),
		},
	}
}

func newResolver(t *testing.T, objs ...client.Object) *Resolver {
	t.Helper()

	scheme := runtime.NewScheme()
	if err := iamv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := identityv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	user := &iamv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{Name: "user-1"},
		Spec:       iamv1alpha1.UserSpec{Email: "jane@example.com", GivenName: "Jane", FamilyName: "Doe"},
	}

	c := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(append([]client.Object{user}, objs...)...).
		WithIndex(&identityv1alpha1.Session{}, "status.userUID", func(o client.Object) []string {
			return []string{o.(*identityv1alpha1.Session).Status.UserUID}
		}).
		Build()

	return NewResolver(c)
}

func TestResolve_SignUpSessionData(t *testing.T) {
	t.Parallel()

	signUp := session("signup", 0, "192.0.2.1", map[string]string{
		MaxMindTrackingTokenAnnotation: "tok-abc",
		RecaptchaScoreAnnotation:       "0.3",
	})
	// A later sign-in session carries no sign-up annotations.
	later := session("later", 5, "192.0.2.2", nil)

	input, err := newResolver(t, signUp, later).Resolve(context.Background(), "user-1")
	if err != nil {
		t.Fatal(err)
	}

	if input.EmailAddress != "jane@example.com" || input.EmailDomain != "example.com" {
		t.Errorf("user fields = %q %q", input.EmailAddress, input.EmailDomain)
	}
	if input.IPAddress != "192.0.2.2" || input.UserAgent != "agent-later" {
		t.Errorf("IP and user agent should come from the latest session, got %q %q", input.IPAddress, input.UserAgent)
	}
	if input.TrackingToken != "tok-abc" {
		t.Errorf("tracking token = %q, want it from the sign-up session", input.TrackingToken)
	}
	if input.RecaptchaScore == nil || *input.RecaptchaScore != 0.3 {
		t.Errorf("reCAPTCHA score = %v, want 0.3 from the sign-up session", input.RecaptchaScore)
	}
}

func TestResolve_NewestAnnotationWins(t *testing.T) {
	t.Parallel()

	older := session("older", 0, "192.0.2.1", map[string]string{RecaptchaScoreAnnotation: "0.1"})
	newer := session("newer", 5, "192.0.2.2", map[string]string{RecaptchaScoreAnnotation: "0.9"})

	input, err := newResolver(t, older, newer).Resolve(context.Background(), "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if input.RecaptchaScore == nil || *input.RecaptchaScore != 0.9 {
		t.Errorf("reCAPTCHA score = %v, want 0.9 from the newest session", input.RecaptchaScore)
	}
}

func TestResolve_RecaptchaScoreValues(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		value string
		want  *float64
	}{
		{"failed token recorded as zero", "0", ptr(0)},
		{"human", "0.9", ptr(0.9)},
		{"not a number", "high", nil},
		{"out of range", "1.5", nil},
		{"negative", "-0.1", nil},
		{"NaN, which ParseFloat accepts", "NaN", nil},
		{"infinity", "Inf", nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			s := session("s", 0, "192.0.2.1", map[string]string{RecaptchaScoreAnnotation: tt.value})
			input, err := newResolver(t, s).Resolve(context.Background(), "user-1")
			if err != nil {
				t.Fatal(err)
			}

			switch {
			case tt.want == nil && input.RecaptchaScore != nil:
				t.Errorf("reCAPTCHA score = %v, want none", *input.RecaptchaScore)
			case tt.want != nil && (input.RecaptchaScore == nil || *input.RecaptchaScore != *tt.want):
				t.Errorf("reCAPTCHA score = %v, want %v", input.RecaptchaScore, *tt.want)
			}
		})
	}
}

func TestResolve_NoSessions(t *testing.T) {
	t.Parallel()

	input, err := newResolver(t).Resolve(context.Background(), "user-1")
	if !errors.Is(err, ErrNoSessions) {
		t.Fatalf("error = %v, want ErrNoSessions", err)
	}
	if input.EmailAddress != "jane@example.com" {
		t.Errorf("user fields should still resolve, got %q", input.EmailAddress)
	}
	if input.RecaptchaScore != nil || input.TrackingToken != "" {
		t.Errorf("no session data expected, got score %v token %q", input.RecaptchaScore, input.TrackingToken)
	}
}

func ptr(v float64) *float64 { return &v }
