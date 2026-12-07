// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"context"
	"errors"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	resourcemanagerv1alpha1 "go.miloapis.com/milo/pkg/apis/resourcemanager/v1alpha1"

	fraudv1alpha1 "go.miloapis.com/fraud/api/v1alpha1"
	"go.miloapis.com/fraud/internal/knowndomain"
	"go.miloapis.com/fraud/internal/provider"
)

const newUser = "new-user"

type domainUser struct {
	name, email string
	access      iamv1alpha1.PlatformAccessState
	verified    bool
	inactive    bool
	deleting    bool
}

func (u domainUser) object() *iamv1alpha1.User {
	user := &iamv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{Name: u.name},
		Spec:       iamv1alpha1.UserSpec{Email: u.email},
		Status:     iamv1alpha1.UserStatus{PlatformAccess: u.access, State: iamv1alpha1.UserStateActive},
	}
	if u.verified {
		user.Status.EmailVerification = iamv1alpha1.EmailVerificationStateVerified
	}
	if u.inactive {
		user.Status.State = iamv1alpha1.UserStateInactive
	}
	if u.deleting {
		now := metav1.Now()
		user.DeletionTimestamp = &now
		user.Finalizers = []string{"test"}
	}

	return user
}

func trusted(domain string) *fraudv1alpha1.TrustedDomain {
	return &fraudv1alpha1.TrustedDomain{
		ObjectMeta: metav1.ObjectMeta{Name: domain},
		Spec:       fraudv1alpha1.TrustedDomainSpec{Reason: "partner"},
	}
}

// joiningOrg is an organization offering membership to people at domains,
// with its EmailDomainsVerified condition set to verified for the current
// generation.
func joiningOrg(name string, verified bool, domains ...string) *resourcemanagerv1alpha1.Organization {
	status := metav1.ConditionFalse
	if verified {
		status = metav1.ConditionTrue
	}

	return &resourcemanagerv1alpha1.Organization{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Generation:  2,
			Annotations: map[string]string{"kubernetes.io/display-name": "Unikraft"},
		},
		Spec: resourcemanagerv1alpha1.OrganizationSpec{
			EmailDomainJoining: &resourcemanagerv1alpha1.OrganizationEmailDomainJoining{Domains: domains},
		},
		Status: resourcemanagerv1alpha1.OrganizationStatus{Conditions: []metav1.Condition{{
			Type:               resourcemanagerv1alpha1.OrganizationConditionEmailDomainsVerified,
			Status:             status,
			Reason:             "Test",
			ObservedGeneration: 2,
		}}},
	}
}

func approvedAt(name, email string) domainUser {
	return domainUser{name: name, email: email, access: iamv1alpha1.PlatformAccessStateApproved, verified: true}
}

func newKnownDomainScheme(t *testing.T) *runtime.Scheme {
	t.Helper()

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		iamv1alpha1.AddToScheme, resourcemanagerv1alpha1.AddToScheme, fraudv1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	return scheme
}

func newKnownDomainClient(t *testing.T, funcs *interceptor.Funcs, objs ...client.Object) client.WithWatch {
	t.Helper()

	builder := fake.NewClientBuilder().
		WithScheme(newKnownDomainScheme(t)).
		WithObjects(objs...).
		WithStatusSubresource(&fraudv1alpha1.FraudEvaluation{}).
		WithIndex(&iamv1alpha1.User{}, knowndomain.UserEmailDomainField, knowndomain.IndexUserEmailDomain).
		WithIndex(&resourcemanagerv1alpha1.Organization{}, knowndomain.OrganizationEmailDomainField, knowndomain.IndexOrganizationEmailDomain)
	if funcs != nil {
		builder = builder.WithInterceptorFuncs(*funcs)
	}

	return builder.Build()
}

func TestCheckKnownDomain(t *testing.T) {
	t.Parallel()

	newAt := func(email string) domainUser {
		return domainUser{name: newUser, email: email, verified: true}
	}

	tests := []struct {
		name         string
		cfg          *fraudv1alpha1.KnownDomainsConfig
		user         domainUser
		others       []domainUser
		trusted      []string
		decision     string
		orgs         []client.Object
		listFails    bool
		wantNil      bool
		wantApproved int
		wantTrusted  bool
		wantVerified string
		wantLowered  string
		wantMessage  string
	}{
		{
			name:     "no check in the policy",
			user:     newAt("abdallah@unikraft.com"),
			others:   []domainUser{approvedAt("u1", "alex@unikraft.com")},
			decision: fraudv1alpha1.DecisionReview,
			wantNil:  true,
		},
		{
			name:         "colleague of an approved user skips review",
			cfg:          &fraudv1alpha1.KnownDomainsConfig{},
			user:         newAt("abdallah@unikraft.com"),
			others:       []domainUser{approvedAt("u1", "alex@unikraft.com"), approvedAt("u2", "Sam@Unikraft.com")},
			decision:     fraudv1alpha1.DecisionReview,
			wantApproved: 2,
			wantLowered:  fraudv1alpha1.DecisionReview,
			wantMessage:  "Approved without review: 2 other approved users have unikraft.com.",
		},
		{
			name:         "deactivate still stands",
			cfg:          &fraudv1alpha1.KnownDomainsConfig{},
			user:         newAt("abdallah@unikraft.com"),
			others:       []domainUser{approvedAt("u1", "alex@unikraft.com")},
			decision:     fraudv1alpha1.DecisionDeactivate,
			wantApproved: 1,
			wantMessage:  "1 other approved user has unikraft.com.",
		},
		{
			name: "only approved, verified, active users vouch",
			cfg:  &fraudv1alpha1.KnownDomainsConfig{},
			user: newAt("abdallah@unikraft.com"),
			others: []domainUser{
				{name: "pending", email: "a@unikraft.com", access: iamv1alpha1.PlatformAccessStatePending, verified: true},
				{name: "rejected", email: "b@unikraft.com", access: iamv1alpha1.PlatformAccessStateRejected, verified: true},
				{name: "unverified", email: "c@unikraft.com", access: iamv1alpha1.PlatformAccessStateApproved},
				{name: "inactive", email: "d@unikraft.com", access: iamv1alpha1.PlatformAccessStateApproved, verified: true, inactive: true},
				approvedAt("elsewhere", "e@example-corp.com"),
			},
			decision:    fraudv1alpha1.DecisionReview,
			wantMessage: "No other approved users have unikraft.com; the policy needs 1.",
		},
		{
			name: "a user being deleted doesn't vouch",
			cfg:  &fraudv1alpha1.KnownDomainsConfig{MinApprovedUsers: 1},
			user: newAt("abdallah@unikraft.com"),
			others: []domainUser{
				{name: "leaving", email: "alex@unikraft.com", access: iamv1alpha1.PlatformAccessStateApproved, verified: true, deleting: true},
			},
			decision:     fraudv1alpha1.DecisionReview,
			wantApproved: 0,
			wantMessage:  "No other approved users have unikraft.com; the policy needs 1.",
		},
		{
			name:         "the user doesn't vouch for themselves",
			cfg:          &fraudv1alpha1.KnownDomainsConfig{},
			user:         domainUser{name: newUser, email: "abdallah@unikraft.com", access: iamv1alpha1.PlatformAccessStateApproved, verified: true},
			decision:     fraudv1alpha1.DecisionReview,
			wantApproved: 0,
			wantMessage:  "No other approved users have unikraft.com; the policy needs 1.",
		},
		{
			name:         "fewer approved users than the policy needs",
			cfg:          &fraudv1alpha1.KnownDomainsConfig{MinApprovedUsers: 3},
			user:         newAt("abdallah@unikraft.com"),
			others:       []domainUser{approvedAt("u1", "alex@unikraft.com"), approvedAt("u2", "sam@unikraft.com")},
			decision:     fraudv1alpha1.DecisionReview,
			wantApproved: 2,
			wantMessage:  "2 other approved users have unikraft.com; the policy needs 3.",
		},
		{
			name:         "the user's own email isn't verified",
			cfg:          &fraudv1alpha1.KnownDomainsConfig{},
			user:         domainUser{name: newUser, email: "abdallah@unikraft.com"},
			others:       []domainUser{approvedAt("u1", "alex@unikraft.com")},
			decision:     fraudv1alpha1.DecisionReview,
			wantApproved: 1,
			wantMessage:  "1 other approved user has unikraft.com, but this user's email address isn't verified.",
		},
		{
			name:        "free email provider",
			cfg:         &fraudv1alpha1.KnownDomainsConfig{},
			user:        newAt("someone@gmail.com"),
			others:      []domainUser{approvedAt("u1", "alex@gmail.com")},
			decision:    fraudv1alpha1.DecisionReview,
			wantMessage: "gmail.com is a shared email domain, so it is never trusted or known.",
		},
		{
			name:        "excluded domain",
			cfg:         &fraudv1alpha1.KnownDomainsConfig{ExcludedDomains: []string{"Students.Example.edu"}},
			user:        newAt("someone@students.example.edu"),
			others:      []domainUser{approvedAt("u1", "alex@students.example.edu")},
			decision:    fraudv1alpha1.DecisionReview,
			wantMessage: "students.example.edu is a shared email domain, so it is never trusted or known.",
		},
		{
			name:        "trusted domain skips review without a policy check",
			user:        newAt("abdallah@unikraft.com"),
			trusted:     []string{"unikraft.com"},
			decision:    fraudv1alpha1.DecisionReview,
			wantTrusted: true,
			wantLowered: fraudv1alpha1.DecisionReview,
			wantMessage: "Approved without review: unikraft.com is a trusted domain (partner).",
		},
		{
			name:        "trusted domain needs no approved users",
			cfg:         &fraudv1alpha1.KnownDomainsConfig{MinApprovedUsers: 5},
			user:        newAt("Abdallah@Unikraft.com"),
			trusted:     []string{"unikraft.com"},
			decision:    fraudv1alpha1.DecisionReview,
			wantTrusted: true,
			wantLowered: fraudv1alpha1.DecisionReview,
			wantMessage: "Approved without review: unikraft.com is a trusted domain (partner).",
		},
		{
			name:        "trusted domain holds deactivate for review",
			user:        newAt("abdallah@unikraft.com"),
			trusted:     []string{"unikraft.com"},
			decision:    fraudv1alpha1.DecisionDeactivate,
			wantTrusted: true,
			wantLowered: fraudv1alpha1.DecisionDeactivate,
			wantMessage: "Held for review instead of deactivated: unikraft.com is a trusted domain (partner).",
		},
		{
			name:        "trusted domain with an unverified email doesn't lower deactivate",
			user:        domainUser{name: newUser, email: "abdallah@unikraft.com"},
			trusted:     []string{"unikraft.com"},
			decision:    fraudv1alpha1.DecisionDeactivate,
			wantTrusted: true,
			wantMessage: "unikraft.com is a trusted domain (partner), but this user's email address isn't verified.",
		},
		{
			name:        "trusted domain leaves accepted alone",
			user:        newAt("abdallah@unikraft.com"),
			trusted:     []string{"unikraft.com"},
			decision:    fraudv1alpha1.DecisionAccepted,
			wantTrusted: true,
			wantMessage: "unikraft.com is a trusted domain (partner).",
		},
		{
			name:        "trusted domain still needs a verified email",
			user:        domainUser{name: newUser, email: "abdallah@unikraft.com"},
			trusted:     []string{"unikraft.com"},
			decision:    fraudv1alpha1.DecisionReview,
			wantTrusted: true,
			wantMessage: "unikraft.com is a trusted domain (partner), but this user's email address isn't verified.",
		},
		{
			name:        "trusting a free email provider does nothing",
			user:        newAt("someone@gmail.com"),
			trusted:     []string{"gmail.com"},
			decision:    fraudv1alpha1.DecisionReview,
			wantMessage: "gmail.com is a shared email domain, so it is never trusted or known.",
		},
		{
			name:        "trusting a policy-excluded domain does nothing",
			cfg:         &fraudv1alpha1.KnownDomainsConfig{ExcludedDomains: []string{"hey.com"}},
			user:        newAt("someone@hey.com"),
			trusted:     []string{"hey.com"},
			decision:    fraudv1alpha1.DecisionReview,
			wantMessage: "hey.com is a shared email domain, so it is never trusted or known.",
		},
		{
			name:     "trust is exact, not for subdomains",
			user:     newAt("someone@eng.unikraft.com"),
			trusted:  []string{"unikraft.com"},
			decision: fraudv1alpha1.DecisionReview,
			wantNil:  true,
		},
		{
			name:        "trusted domain survives a failed user list",
			cfg:         &fraudv1alpha1.KnownDomainsConfig{},
			user:        newAt("abdallah@unikraft.com"),
			trusted:     []string{"unikraft.com"},
			decision:    fraudv1alpha1.DecisionReview,
			listFails:   true,
			wantTrusted: true,
			wantLowered: fraudv1alpha1.DecisionReview,
			wantMessage: "Approved without review: unikraft.com is a trusted domain (partner).",
		},
		{
			name:         "verified domain skips review without a policy check",
			user:         newAt("Abdallah@Unikraft.com"),
			orgs:         []client.Object{joiningOrg("unikraft-x7k2", true, "Unikraft.com", "unikraft.io")},
			decision:     fraudv1alpha1.DecisionReview,
			wantVerified: "unikraft-x7k2",
			wantLowered:  fraudv1alpha1.DecisionReview,
			wantMessage:  "Approved without review: unikraft.com is verified by organization Unikraft (unikraft-x7k2).",
		},
		{
			name:         "verified domain holds deactivate for review",
			cfg:          &fraudv1alpha1.KnownDomainsConfig{MinApprovedUsers: 3},
			user:         newAt("abdallah@unikraft.com"),
			orgs:         []client.Object{joiningOrg("unikraft-x7k2", true, "unikraft.com")},
			decision:     fraudv1alpha1.DecisionDeactivate,
			wantVerified: "unikraft-x7k2",
			wantLowered:  fraudv1alpha1.DecisionDeactivate,
			wantMessage:  "Held for review instead of deactivated: unikraft.com is verified by organization Unikraft (unikraft-x7k2).",
		},
		{
			name:         "verified domain still needs the user's email verified",
			user:         domainUser{name: newUser, email: "abdallah@unikraft.com"},
			orgs:         []client.Object{joiningOrg("unikraft-x7k2", true, "unikraft.com")},
			decision:     fraudv1alpha1.DecisionReview,
			wantVerified: "unikraft-x7k2",
			wantMessage:  "unikraft.com is verified by organization Unikraft (unikraft-x7k2), but this user's email address isn't verified.",
		},
		{
			name:         "the first verifying organization by name is reported",
			user:         newAt("abdallah@unikraft.com"),
			orgs:         []client.Object{joiningOrg("unikraft-zz", true, "unikraft.com"), joiningOrg("unikraft-aa", true, "unikraft.com")},
			decision:     fraudv1alpha1.DecisionReview,
			wantVerified: "unikraft-aa",
			wantLowered:  fraudv1alpha1.DecisionReview,
			wantMessage:  "Approved without review: unikraft.com is verified by organization Unikraft (unikraft-aa).",
		},
		{
			name:         "trusted and verified reports the trust",
			user:         newAt("abdallah@unikraft.com"),
			trusted:      []string{"unikraft.com"},
			orgs:         []client.Object{joiningOrg("unikraft-x7k2", true, "unikraft.com")},
			decision:     fraudv1alpha1.DecisionReview,
			wantTrusted:  true,
			wantVerified: "unikraft-x7k2",
			wantLowered:  fraudv1alpha1.DecisionReview,
			wantMessage:  "Approved without review: unikraft.com is a trusted domain (partner).",
		},
		{
			name:     "an unverified joining domain doesn't count",
			user:     newAt("abdallah@unikraft.com"),
			orgs:     []client.Object{joiningOrg("unikraft-x7k2", false, "unikraft.com")},
			decision: fraudv1alpha1.DecisionReview,
			wantNil:  true,
		},
		{
			name: "a verification from an older spec doesn't count",
			user: newAt("abdallah@unikraft.com"),
			orgs: []client.Object{func() client.Object {
				org := joiningOrg("unikraft-x7k2", true, "unikraft.com")
				org.Generation = 3
				return org
			}()},
			decision: fraudv1alpha1.DecisionReview,
			wantNil:  true,
		},
		{
			name: "an organization being deleted doesn't count",
			user: newAt("abdallah@unikraft.com"),
			orgs: []client.Object{func() client.Object {
				org := joiningOrg("unikraft-x7k2", true, "unikraft.com")
				now := metav1.Now()
				org.DeletionTimestamp = &now
				org.Finalizers = []string{"test"}
				return org
			}()},
			decision: fraudv1alpha1.DecisionReview,
			wantNil:  true,
		},
		{
			name:     "verification is exact, not for subdomains",
			user:     newAt("abdallah@eng.unikraft.com"),
			orgs:     []client.Object{joiningOrg("unikraft-x7k2", true, "unikraft.com")},
			decision: fraudv1alpha1.DecisionReview,
			wantNil:  true,
		},
		{
			name:        "listing users fails",
			cfg:         &fraudv1alpha1.KnownDomainsConfig{},
			user:        newAt("abdallah@unikraft.com"),
			others:      []domainUser{approvedAt("u1", "alex@unikraft.com")},
			decision:    fraudv1alpha1.DecisionReview,
			listFails:   true,
			wantMessage: "Couldn't look up other users with unikraft.com: cache unavailable",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			objs := []client.Object{tt.user.object()}
			for _, o := range tt.others {
				objs = append(objs, o.object())
			}
			for _, d := range tt.trusted {
				objs = append(objs, trusted(d))
			}
			objs = append(objs, tt.orgs...)
			var funcs *interceptor.Funcs
			if tt.listFails {
				funcs = &interceptor.Funcs{
					List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
						return errors.New("cache unavailable")
					},
				}
			}
			r := &FraudEvaluationReconciler{Client: newKnownDomainClient(t, funcs, objs...)}

			got := r.checkKnownDomain(context.Background(), tt.cfg, newUser, tt.decision)

			if tt.wantNil {
				if got != nil {
					t.Fatalf("got %+v, want nil", got)
				}
				return
			}
			if got == nil {
				t.Fatal("got nil result")
			}
			if got.ApprovedUsers != tt.wantApproved {
				t.Errorf("approvedUsers = %d, want %d", got.ApprovedUsers, tt.wantApproved)
			}
			if got.Trusted != tt.wantTrusted {
				t.Errorf("trusted = %v, want %v", got.Trusted, tt.wantTrusted)
			}
			if got.VerifiedBy != tt.wantVerified {
				t.Errorf("verifiedBy = %q, want %q", got.VerifiedBy, tt.wantVerified)
			}
			if got.LoweredFrom != tt.wantLowered {
				t.Errorf("loweredFrom = %q, want %q", got.LoweredFrom, tt.wantLowered)
			}
			if got.Message != tt.wantMessage {
				t.Errorf("message = %q, want %q", got.Message, tt.wantMessage)
			}
		})
	}
}

func TestReconcile_KnownDomainLowersDecision(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		score           float64
		trustedOnly     bool
		verifiedOnly    bool
		voucherDeleting bool
		wantDecision    string
		wantState       iamv1alpha1.PlatformAccessState
		wantLowered     string
	}{
		{name: "known domain: review becomes accepted", score: 75, wantDecision: fraudv1alpha1.DecisionAccepted, wantState: iamv1alpha1.PlatformAccessStateApproved, wantLowered: fraudv1alpha1.DecisionReview},
		{name: "known domain: a departing colleague doesn't vouch", score: 75, voucherDeleting: true, wantDecision: fraudv1alpha1.DecisionReview, wantState: iamv1alpha1.PlatformAccessStatePending},
		{name: "known domain: deactivate stands", score: 95, wantDecision: fraudv1alpha1.DecisionDeactivate, wantState: iamv1alpha1.PlatformAccessStateSuspended},
		{name: "trusted domain: review becomes accepted", score: 75, trustedOnly: true, wantDecision: fraudv1alpha1.DecisionAccepted, wantState: iamv1alpha1.PlatformAccessStateApproved, wantLowered: fraudv1alpha1.DecisionReview},
		{name: "verified domain: deactivate becomes review", score: 95, verifiedOnly: true, wantDecision: fraudv1alpha1.DecisionReview, wantState: iamv1alpha1.PlatformAccessStatePending, wantLowered: fraudv1alpha1.DecisionDeactivate},
		{name: "trusted domain: deactivate becomes review", score: 95, trustedOnly: true, wantDecision: fraudv1alpha1.DecisionReview, wantState: iamv1alpha1.PlatformAccessStatePending, wantLowered: fraudv1alpha1.DecisionDeactivate},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.Background()
			// The domain is known through an approved colleague, or trusted
			// by a TrustedDomain or verified by an organization on a policy
			// without a knownDomains check.
			colleague := approvedAt("u1", "alex@unikraft.com")
			colleague.deleting = tt.voucherDeleting
			var voucher client.Object = colleague.object()
			check := &fraudv1alpha1.KnownDomainsConfig{MinApprovedUsers: 1}
			switch {
			case tt.trustedOnly:
				voucher = trusted("unikraft.com")
				check = nil
			case tt.verifiedOnly:
				voucher = joiningOrg("unikraft-x7k2", true, "unikraft.com")
				check = nil
			}
			c := newKnownDomainClient(t, nil, voucher,
				domainUser{name: newUser, email: "abdallah@unikraft.com", verified: true}.object(),
				&fraudv1alpha1.FraudProvider{
					ObjectMeta: metav1.ObjectMeta{Name: maxmindRef},
					Spec:       fraudv1alpha1.FraudProviderSpec{Type: "maxmind"},
				},
				&fraudv1alpha1.FraudPolicy{
					ObjectMeta: metav1.ObjectMeta{Name: "default"},
					Spec: fraudv1alpha1.FraudPolicySpec{
						Stages: []fraudv1alpha1.Stage{{
							Name:      "screen",
							Providers: []fraudv1alpha1.StageProvider{{ProviderRef: fraudv1alpha1.ProviderReference{Name: maxmindRef}}},
							Thresholds: []fraudv1alpha1.Threshold{
								{MinScore: 10, Action: fraudv1alpha1.DecisionReview},
								{MinScore: 90, Action: fraudv1alpha1.DecisionDeactivate},
							},
						}},
						Enforcement:  fraudv1alpha1.EnforcementConfig{Mode: fraudv1alpha1.EnforcementModeAuto},
						KnownDomains: check,
					},
				},
				&fraudv1alpha1.FraudEvaluation{
					ObjectMeta: metav1.ObjectMeta{Name: "eval"},
					Spec: fraudv1alpha1.FraudEvaluationSpec{
						UserRef:   fraudv1alpha1.UserReference{Name: newUser},
						PolicyRef: fraudv1alpha1.PolicyReference{Name: "default"},
					},
				},
			)

			registry := provider.NewRegistry()
			registry.Register(maxmindRef, &mockProvider{name: "maxmind", result: provider.Result{Score: tt.score}})
			r := &FraudEvaluationReconciler{
				Client:   c,
				Scheme:   c.Scheme(),
				Recorder: events.NewFakeRecorder(10),
				Registry: registry,
			}

			if _, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "eval"}}); err != nil {
				t.Fatal(err)
			}

			var eval fraudv1alpha1.FraudEvaluation
			if err := c.Get(ctx, types.NamespacedName{Name: "eval"}, &eval); err != nil {
				t.Fatal(err)
			}
			if eval.Status.Decision != tt.wantDecision {
				t.Errorf("decision = %q, want %q", eval.Status.Decision, tt.wantDecision)
			}
			if eval.Status.KnownDomain == nil || eval.Status.KnownDomain.LoweredFrom != tt.wantLowered {
				t.Errorf("knownDomain = %+v, want loweredFrom %q", eval.Status.KnownDomain, tt.wantLowered)
			}
			if got := eval.Status.History[0].Decision; got != tt.wantDecision {
				t.Errorf("history decision = %q, want %q", got, tt.wantDecision)
			}

			var access iamv1alpha1.PlatformAccess
			if err := c.Get(ctx, types.NamespacedName{Name: newUser}, &access); err != nil {
				t.Fatal(err)
			}
			if access.Spec.State != tt.wantState {
				t.Errorf("platform access = %q, want %q", access.Spec.State, tt.wantState)
			}
		})
	}
}

func TestLowerDecision(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		fraudv1alpha1.DecisionDeactivate: fraudv1alpha1.DecisionReview,
		fraudv1alpha1.DecisionReview:     fraudv1alpha1.DecisionAccepted,
		fraudv1alpha1.DecisionAccepted:   fraudv1alpha1.DecisionAccepted,
	}
	for in, want := range tests {
		if got := lowerDecision(in); got != want {
			t.Errorf("lowerDecision(%q) = %q, want %q", in, got, want)
		}
	}
}
