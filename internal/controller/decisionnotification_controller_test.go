// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	notificationv1alpha1 "go.miloapis.com/milo/pkg/apis/notification/v1alpha1"

	fraudv1alpha1 "go.miloapis.com/fraud/api/v1alpha1"
)

var reviewTestNow = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

// slackRecorder is a stub Slack webhook that records what was posted.
type slackRecorder struct {
	mu     sync.Mutex
	bodies []string
	status int
}

func (s *slackRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bodies = append(s.bodies, string(body))
	if s.status != 0 {
		w.WriteHeader(s.status)
	}
}

func (s *slackRecorder) posts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.bodies...)
}

func reviewTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		fraudv1alpha1.AddToScheme,
		iamv1alpha1.AddToScheme,
		notificationv1alpha1.AddToScheme,
	} {
		if err := add(s); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// reviewedEval is an evaluation whose REVIEW decision was enforced at
// evaluatedAt.
func reviewedEval(evaluatedAt time.Time) *fraudv1alpha1.FraudEvaluation {
	at := metav1.NewTime(evaluatedAt)
	eval := &fraudv1alpha1.FraudEvaluation{
		ObjectMeta: metav1.ObjectMeta{Name: "eval-alice", UID: "uid-1"},
		Spec: fraudv1alpha1.FraudEvaluationSpec{
			UserRef:   fraudv1alpha1.UserReference{Name: "alice"},
			PolicyRef: fraudv1alpha1.PolicyReference{Name: "default"},
		},
		Status: fraudv1alpha1.FraudEvaluationStatus{
			Phase:              fraudv1alpha1.PhaseCompleted,
			Decision:           fraudv1alpha1.DecisionReview,
			CompositeScore:     "72.50",
			LastEvaluationTime: &at,
		},
	}
	meta.SetStatusCondition(&eval.Status.Conditions, metav1.Condition{
		Type:   conditionEnforcementApplied,
		Status: metav1.ConditionTrue,
		Reason: "ReviewRequired",
	})
	return eval
}

// rejectedEval is an evaluation whose DEACTIVATE decision was enforced at
// evaluatedAt.
func rejectedEval(evaluatedAt time.Time) *fraudv1alpha1.FraudEvaluation {
	eval := reviewedEval(evaluatedAt)
	eval.Status.Decision = fraudv1alpha1.DecisionDeactivate
	eval.Status.CompositeScore = "95.00"
	meta.SetStatusCondition(&eval.Status.Conditions, metav1.Condition{
		Type:   conditionEnforcementApplied,
		Status: metav1.ConditionTrue,
		Reason: "DeactivationApplied",
	})
	return eval
}

func reviewUser() *iamv1alpha1.User {
	return &iamv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{Name: "alice"},
		Spec: iamv1alpha1.UserSpec{
			Email:      "alice@example.com",
			GivenName:  "Alice",
			FamilyName: "<!channel>",
		},
	}
}

func platformAccess(state iamv1alpha1.PlatformAccessState) *iamv1alpha1.PlatformAccess {
	return &iamv1alpha1.PlatformAccess{
		ObjectMeta: metav1.ObjectMeta{Name: "alice"},
		Spec: iamv1alpha1.PlatformAccessSpec{
			UserRef: iamv1alpha1.UserReference{Name: "alice"},
			State:   state,
		},
	}
}

func newReviewReconciler(t *testing.T, slackURL string, objs ...client.Object) (*DecisionNotificationReconciler, client.Client) {
	t.Helper()
	return newReviewReconcilerWithFuncs(t, slackURL, interceptor.Funcs{}, objs...)
}

func newReviewReconcilerWithFuncs(
	t *testing.T,
	slackURL string,
	funcs interceptor.Funcs,
	objs ...client.Object,
) (*DecisionNotificationReconciler, client.Client) {
	t.Helper()
	c := fake.NewClientBuilder().WithScheme(reviewTestScheme(t)).WithObjects(objs...).WithInterceptorFuncs(funcs).Build()
	return &DecisionNotificationReconciler{
		Client:                 c,
		EmailNamespace:         "milo-system",
		ReviewEmailTemplate:    "review-template",
		RejectionEmailTemplate: "rejection-template",
		SupportEmailAddress:    "support@example.com",
		SlackWebhookURL:        slackURL,
		StaffPortalURL:         "https://staff.example.com/",
		MaxEventAge:            24 * time.Hour,
		now:                    func() time.Time { return reviewTestNow },
	}, c
}

func reconcileEval(t *testing.T, r *DecisionNotificationReconciler) error {
	t.Helper()
	_, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Name: "eval-alice"}})
	return err
}

func listEmails(t *testing.T, c client.Client) []notificationv1alpha1.Email {
	t.Helper()
	var list notificationv1alpha1.EmailList
	if err := c.List(context.Background(), &list); err != nil {
		t.Fatal(err)
	}
	return list.Items
}

func TestDecisionNotification_ReviewNotifiesOnce(t *testing.T) {
	slack := &slackRecorder{}
	srv := httptest.NewServer(slack)
	defer srv.Close()

	r, c := newReviewReconciler(t, srv.URL,
		reviewedEval(reviewTestNow.Add(-time.Minute)), reviewUser(), platformAccess(iamv1alpha1.PlatformAccessStatePending))

	for range 3 {
		if err := reconcileEval(t, r); err != nil {
			t.Fatal(err)
		}
	}

	emails := listEmails(t, c)
	if len(emails) != 1 {
		t.Fatalf("got %d emails, want 1", len(emails))
	}
	email := emails[0]
	if email.Namespace != "milo-system" || email.Spec.TemplateRef.Name != "review-template" ||
		email.Spec.Recipient.EmailAddress != "support@example.com" {
		t.Errorf("unexpected email: %+v", email)
	}
	vars := map[string]string{}
	for _, v := range email.Spec.Variables {
		vars[v.Name] = v.Value
	}
	want := map[string]string{
		"UserName":  "Alice <!channel>",
		"UserEmail": "alice@example.com",
		"RiskScore": "72.50",
		"UserUrl":   "https://staff.example.com/customers/users/alice",
	}
	for k, v := range want {
		if vars[k] != v {
			t.Errorf("variable %s = %q, want %q", k, vars[k], v)
		}
	}

	posts := slack.posts()
	if len(posts) != 1 {
		t.Fatalf("got %d Slack posts, want 1", len(posts))
	}
	var msg slackMessage
	if err := json.Unmarshal([]byte(posts[0]), &msg); err != nil {
		t.Fatalf("Slack body is not a Slack message: %v: %s", err, posts[0])
	}

	// The fallback text shows in notifications and previews, so the user's
	// name must be escaped there as well as in the blocks.
	if want := "User held for review: Alice &lt;!channel&gt;"; msg.Text != want {
		t.Errorf("fallback text = %q, want %q", msg.Text, want)
	}

	texts := []string{msg.Text}
	for _, block := range msg.Blocks {
		texts = append(texts, block.Text.Text)
	}
	for _, attachment := range msg.Attachments {
		for _, block := range attachment.Blocks {
			texts = append(texts, block.Text.Text)
		}
	}
	for _, text := range texts {
		if strings.Contains(text, "<!channel>") {
			t.Errorf("Slack text did not escape the user's name: %q", text)
		}
	}

	details := strings.Join(texts, "\n")
	for _, want := range []string{
		"User held for review",
		"<https://staff.example.com/customers/users/alice|Alice &lt;!channel&gt;>",
		"alice@example.com",
		"Risk score: 72.50",
	} {
		if !strings.Contains(details, want) {
			t.Errorf("Slack message missing %q: %s", want, details)
		}
	}
}

func TestDecisionNotification_ReviewSkips(t *testing.T) {
	fresh := reviewTestNow.Add(-time.Minute)

	tests := []struct {
		name   string
		eval   func() *fraudv1alpha1.FraudEvaluation
		access *iamv1alpha1.PlatformAccess
	}{
		{
			name: "accepted decision",
			eval: func() *fraudv1alpha1.FraudEvaluation {
				e := reviewedEval(fresh)
				e.Status.Decision = fraudv1alpha1.DecisionAccepted
				return e
			},
			access: platformAccess(iamv1alpha1.PlatformAccessStateApproved),
		},
		{
			name: "observe mode approved the user",
			eval: func() *fraudv1alpha1.FraudEvaluation {
				e := reviewedEval(fresh)
				meta.SetStatusCondition(&e.Status.Conditions, metav1.Condition{
					Type: conditionEnforcementApplied, Status: metav1.ConditionTrue, Reason: "ObserveMode",
				})
				return e
			},
			access: platformAccess(iamv1alpha1.PlatformAccessStateApproved),
		},
		{
			name: "enforcement not applied yet",
			eval: func() *fraudv1alpha1.FraudEvaluation {
				e := reviewedEval(fresh)
				e.Status.Conditions = nil
				return e
			},
			access: platformAccess(iamv1alpha1.PlatformAccessStatePending),
		},
		{
			name:   "decision too old",
			eval:   func() *fraudv1alpha1.FraudEvaluation { return reviewedEval(reviewTestNow.Add(-48 * time.Hour)) },
			access: platformAccess(iamv1alpha1.PlatformAccessStatePending),
		},
		{
			name:   "already approved by staff",
			eval:   func() *fraudv1alpha1.FraudEvaluation { return reviewedEval(fresh) },
			access: platformAccess(iamv1alpha1.PlatformAccessStateApproved),
		},
		{
			name: "already notified",
			eval: func() *fraudv1alpha1.FraudEvaluation {
				e := reviewedEval(fresh)
				e.Annotations = map[string]string{decisionNotifiedAnnotation: fresh.UTC().Format(time.RFC3339)}
				return e
			},
			access: platformAccess(iamv1alpha1.PlatformAccessStatePending),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			slack := &slackRecorder{}
			srv := httptest.NewServer(slack)
			defer srv.Close()

			r, c := newReviewReconciler(t, srv.URL, tt.eval(), reviewUser(), tt.access)
			if err := reconcileEval(t, r); err != nil {
				t.Fatal(err)
			}
			if n := len(listEmails(t, c)); n != 0 {
				t.Errorf("got %d emails, want 0", n)
			}
			if n := len(slack.posts()); n != 0 {
				t.Errorf("got %d Slack posts, want 0", n)
			}
		})
	}
}

func TestDecisionNotification_ReviewRetriesSlackWithoutResendingEmail(t *testing.T) {
	slack := &slackRecorder{status: http.StatusInternalServerError}
	srv := httptest.NewServer(slack)
	defer srv.Close()

	r, c := newReviewReconciler(t, srv.URL,
		reviewedEval(reviewTestNow.Add(-time.Minute)), reviewUser(), platformAccess(iamv1alpha1.PlatformAccessStatePending))

	if err := reconcileEval(t, r); err == nil {
		t.Fatal("expected an error when Slack fails")
	}

	var eval fraudv1alpha1.FraudEvaluation
	if err := c.Get(context.Background(), types.NamespacedName{Name: "eval-alice"}, &eval); err != nil {
		t.Fatal(err)
	}
	if _, ok := eval.Annotations[decisionNotifiedAnnotation]; ok {
		t.Fatal("evaluation marked notified although Slack failed")
	}

	slack.mu.Lock()
	slack.status = http.StatusOK
	slack.mu.Unlock()

	if err := reconcileEval(t, r); err != nil {
		t.Fatal(err)
	}
	if n := len(listEmails(t, c)); n != 1 {
		t.Errorf("got %d emails, want 1", n)
	}
	if n := len(slack.posts()); n != 2 {
		t.Errorf("got %d Slack attempts, want 2", n)
	}
}

func TestDecisionNotification_ReviewSlackOnly(t *testing.T) {
	slack := &slackRecorder{}
	srv := httptest.NewServer(slack)
	defer srv.Close()

	r, c := newReviewReconciler(t, srv.URL,
		reviewedEval(reviewTestNow.Add(-time.Minute)), reviewUser(), platformAccess(iamv1alpha1.PlatformAccessStatePending))
	r.SupportEmailAddress = ""

	if err := reconcileEval(t, r); err != nil {
		t.Fatal(err)
	}
	if n := len(listEmails(t, c)); n != 0 {
		t.Errorf("got %d emails, want 0", n)
	}
	if n := len(slack.posts()); n != 1 {
		t.Errorf("got %d Slack posts, want 1", n)
	}
}

func TestDecisionNotification_Rejection(t *testing.T) {
	slack := &slackRecorder{}
	srv := httptest.NewServer(slack)
	defer srv.Close()

	r, c := newReviewReconciler(t, srv.URL,
		rejectedEval(reviewTestNow.Add(-time.Minute)), reviewUser(), platformAccess(iamv1alpha1.PlatformAccessStateSuspended))

	for range 2 {
		if err := reconcileEval(t, r); err != nil {
			t.Fatal(err)
		}
	}

	emails := listEmails(t, c)
	if len(emails) != 1 {
		t.Fatalf("got %d emails, want 1", len(emails))
	}
	if got := emails[0].Spec.TemplateRef.Name; got != "rejection-template" {
		t.Errorf("template = %q, want rejection-template", got)
	}
	if !strings.HasPrefix(emails[0].Name, "fraud-rejected-") {
		t.Errorf("email name = %q, want fraud-rejected- prefix", emails[0].Name)
	}

	posts := slack.posts()
	if len(posts) != 1 {
		t.Fatalf("got %d Slack posts, want 1", len(posts))
	}
	if !strings.Contains(posts[0], "User automatically rejected") || !strings.Contains(posts[0], "95.00") {
		t.Errorf("Slack post missing details: %s", posts[0])
	}
}

func TestDecisionNotification_RejectionSkippedOnceReactivated(t *testing.T) {
	slack := &slackRecorder{}
	srv := httptest.NewServer(slack)
	defer srv.Close()

	r, c := newReviewReconciler(t, srv.URL,
		rejectedEval(reviewTestNow.Add(-time.Minute)), reviewUser(), platformAccess(iamv1alpha1.PlatformAccessStateApproved))

	if err := reconcileEval(t, r); err != nil {
		t.Fatal(err)
	}
	if n := len(listEmails(t, c)); n != 0 {
		t.Errorf("got %d emails, want 0", n)
	}
	if n := len(slack.posts()); n != 0 {
		t.Errorf("got %d Slack posts, want 0", n)
	}
}

// secretWebhookPath stands in for the token part of a real Slack webhook
// URL, which must never appear in an error.
const secretWebhookPath = "/services/T0000/B0000/s3cr3tW3bh00kT0ken"

func TestDecisionNotification_SlackErrorsHideWebhookURL(t *testing.T) {
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL := closed.URL
	closed.Close()

	// The slow handler holds the request until the test ends, then lets
	// Close finish.
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	defer close(release)

	failing := httptest.NewServer(&slackRecorder{status: http.StatusForbidden})
	defer failing.Close()

	tests := []struct {
		name     string
		url      string
		client   *http.Client
		wantText string
	}{
		{name: "connection refused", url: closedURL + secretWebhookPath, wantText: "calling Slack webhook"},
		{
			name:     "timeout",
			url:      slow.URL + secretWebhookPath,
			client:   &http.Client{Timeout: 50 * time.Millisecond},
			wantText: "timed out",
		},
		{name: "error status", url: failing.URL + secretWebhookPath, wantText: "403"},
		{name: "invalid URL", url: "https://hooks.example.com\x7f" + secretWebhookPath, wantText: "invalid webhook URL"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, _ := newReviewReconciler(t, tt.url,
				reviewedEval(reviewTestNow.Add(-time.Minute)), reviewUser(), platformAccess(iamv1alpha1.PlatformAccessStatePending))
			r.HTTPClient = tt.client

			err := reconcileEval(t, r)
			if err == nil {
				t.Fatal("expected an error")
			}
			if strings.Contains(err.Error(), "s3cr3tW3bh00kT0ken") || strings.Contains(err.Error(), secretWebhookPath) {
				t.Errorf("error exposes the webhook URL: %v", err)
			}
			if !strings.Contains(err.Error(), tt.wantText) {
				t.Errorf("error %q doesn't mention %q", err, tt.wantText)
			}
		})
	}
}

func TestDecisionNotification_SlackRepostsWhenRecordingFails(t *testing.T) {
	slack := &slackRecorder{}
	srv := httptest.NewServer(slack)
	defer srv.Close()

	failPatch := true
	funcs := interceptor.Funcs{
		Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
			if _, ok := obj.(*fraudv1alpha1.FraudEvaluation); ok && failPatch {
				failPatch = false
				return errors.New("apiserver unavailable")
			}
			return c.Patch(ctx, obj, patch, opts...)
		},
	}

	r, c := newReviewReconcilerWithFuncs(t, srv.URL, funcs,
		reviewedEval(reviewTestNow.Add(-time.Minute)), reviewUser(), platformAccess(iamv1alpha1.PlatformAccessStatePending))

	if err := reconcileEval(t, r); err == nil {
		t.Fatal("expected an error when recording the notification fails")
	}
	if n := len(slack.posts()); n != 1 {
		t.Fatalf("got %d Slack posts after the first attempt, want 1", n)
	}

	// The retry can't tell Slack already has the alert, so it posts again:
	// Slack is at least once. The Email is found by name and not resent.
	if err := reconcileEval(t, r); err != nil {
		t.Fatal(err)
	}
	if n := len(slack.posts()); n != 2 {
		t.Errorf("got %d Slack posts, want 2", n)
	}
	if n := len(listEmails(t, c)); n != 1 {
		t.Errorf("got %d emails, want 1", n)
	}

	var eval fraudv1alpha1.FraudEvaluation
	if err := c.Get(context.Background(), types.NamespacedName{Name: "eval-alice"}, &eval); err != nil {
		t.Fatal(err)
	}
	if eval.Annotations[decisionNotifiedAnnotation] == "" {
		t.Error("evaluation not marked notified after the retry")
	}

	// Once recorded, further reconciles stay quiet.
	if err := reconcileEval(t, r); err != nil {
		t.Fatal(err)
	}
	if n := len(slack.posts()); n != 2 {
		t.Errorf("got %d Slack posts after recording, want 2", n)
	}
}
