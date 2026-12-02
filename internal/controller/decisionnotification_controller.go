// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	notificationv1alpha1 "go.miloapis.com/milo/pkg/apis/notification/v1alpha1"

	fraudv1alpha1 "go.miloapis.com/fraud/api/v1alpha1"
)

// decisionNotifiedAnnotation records the evaluation time of the decision
// staff have already been told about, so each decision is announced once.
const decisionNotifiedAnnotation = "fraud.miloapis.com/decision-notified"

// notificationKind is a kind of decision staff are told about.
type notificationKind struct {
	// name goes in the Email's name: fraud-<name>-<uid>-<time>.
	name string
	// state is the PlatformAccess state the decision set. Staff aren't told
	// if the user has since moved out of it.
	state iamv1alpha1.PlatformAccessState
	// slackTitle and slackColor head the Slack message, and slackNext
	// says what happens now.
	slackTitle string
	slackColor string
	slackNext  string
}

var (
	reviewNotification = notificationKind{
		name:       "review",
		state:      iamv1alpha1.PlatformAccessStatePending,
		slackTitle: "User held for review",
		slackColor: "#e8833a",
		slackNext:  "They can't use Datum Cloud until someone approves them in the staff portal.",
	}
	rejectionNotification = notificationKind{
		name:       "rejected",
		slackTitle: "User automatically rejected",
		slackColor: "#d64545",
		slackNext:  "They can't use Datum Cloud. If this looks wrong, reactivate them in the staff portal.",
	}
)

// notificationFor returns the kind of notification an evaluation's enforced
// decision calls for, if any. It reads the EnforcementApplied condition the
// evaluation controller sets once the user's PlatformAccess is updated,
// which only reflects the decision in AUTO mode; in OBSERVE mode every user
// is approved and nothing is announced.
func notificationFor(eval *fraudv1alpha1.FraudEvaluation) (notificationKind, bool) {
	if eval.Status.Phase != fraudv1alpha1.PhaseCompleted || eval.Status.LastEvaluationTime == nil {
		return notificationKind{}, false
	}

	cond := meta.FindStatusCondition(eval.Status.Conditions, conditionEnforcementApplied)
	if cond == nil || cond.Status != metav1.ConditionTrue {
		return notificationKind{}, false
	}

	switch cond.Reason {
	case "ReviewRequired":
		return reviewNotification, true
	case "DeactivationApplied":
		kind := rejectionNotification
		kind.state = iamv1alpha1.PlatformAccessStateSuspended
		return kind, true
	case "RejectionApplied":
		kind := rejectionNotification
		kind.state = iamv1alpha1.PlatformAccessStateRejected
		return kind, true
	}

	return notificationKind{}, false
}

// DecisionNotificationReconciler tells staff when the fraud service keeps a
// new user out of Datum Cloud: a FraudEvaluation in AUTO mode either held
// them for manual review (REVIEW, PlatformAccess Pending) or rejected them
// (DEACTIVATE, PlatformAccess Suspended).
//
// It emails the support mailbox (a Milo notification Email, rendered from a
// template in datum-cloud/email-templates) and posts to a Slack incoming
// webhook. Either is skipped when it isn't configured.
//
// Delivery guarantees differ by channel:
//
//   - The Email is sent exactly once. It is named from the evaluation's UID
//     and evaluation time, so a retried reconcile finds it and doesn't create
//     another.
//   - The Slack post is sent at least once. Once it succeeds, an annotation on
//     the evaluation records it, and if saving that annotation fails, the
//     retry posts again. A duplicate alert is better than a missed one, which
//     would leave a user stuck with nobody looking.
//
// An annotation is used rather than a status condition because the
// evaluation controller owns status, and a merge patch of status from here
// could overwrite its conditions.
//
// Decisions older than MaxEventAge are skipped, so a first rollout, or
// catching up after an outage, doesn't announce users decided long ago.
// Users whose access has since changed (someone approved or reactivated
// them) are skipped too.
type DecisionNotificationReconciler struct {
	client.Client

	// EmailNamespace is where Email resources are created.
	EmailNamespace string
	// ReviewEmailTemplate is the EmailTemplate for users held for review.
	ReviewEmailTemplate string
	// RejectionEmailTemplate is the EmailTemplate for users rejected.
	RejectionEmailTemplate string
	// SupportEmailAddress receives the emails. Empty sends none.
	SupportEmailAddress string

	// SlackWebhookURL is the Slack incoming webhook to post to. Empty posts
	// nothing.
	SlackWebhookURL string
	// HTTPClient calls Slack. Nil uses a client with a 10 second timeout.
	HTTPClient *http.Client

	// StaffPortalURL is the staff portal's base URL, for links to the user.
	StaffPortalURL string

	// MaxEventAge is how long after a decision staff may still be told.
	MaxEventAge time.Duration

	// now is time.Now, overridden in tests.
	now func() time.Time
}

// +kubebuilder:rbac:groups=fraud.miloapis.com,resources=fraudevaluations,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=iam.miloapis.com,resources=users,verbs=get;list;watch
// +kubebuilder:rbac:groups=iam.miloapis.com,resources=platformaccesses,verbs=get;list;watch
// +kubebuilder:rbac:groups=notification.miloapis.com,resources=emails,verbs=get;create

// Reconcile notifies staff about an evaluation's enforced decision, once.
func (r *DecisionNotificationReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	var eval fraudv1alpha1.FraudEvaluation
	if err := r.Get(ctx, req.NamespacedName, &eval); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	kind, ok := notificationFor(&eval)
	if !ok {
		return ctrl.Result{}, nil
	}

	evaluatedAt := eval.Status.LastEvaluationTime.UTC()
	marker := evaluatedAt.Format(time.RFC3339)
	if eval.Annotations[decisionNotifiedAnnotation] == marker {
		return ctrl.Result{}, nil
	}
	if r.clock().Sub(evaluatedAt) > r.MaxEventAge {
		log.V(1).Info("decision is too old to announce", "decision", eval.Status.Decision, "evaluatedAt", marker)
		return ctrl.Result{}, nil
	}

	userName := eval.Spec.UserRef.Name

	var access iamv1alpha1.PlatformAccess
	switch err := r.Get(ctx, types.NamespacedName{Name: userName}, &access); {
	case apierrors.IsNotFound(err):
		return ctrl.Result{}, nil
	case err != nil:
		return ctrl.Result{}, fmt.Errorf("getting PlatformAccess for user %q: %w", userName, err)
	case access.Spec.State != kind.state:
		log.Info("user's access has changed since the decision, not announcing",
			"user", userName, "decision", eval.Status.Decision, "state", access.Spec.State)
		return ctrl.Result{}, nil
	}

	details, err := r.userDetails(ctx, &eval)
	if err != nil {
		return ctrl.Result{}, err
	}

	if r.SupportEmailAddress != "" {
		if err := r.ensureSupportEmail(ctx, &eval, kind, details); err != nil {
			return ctrl.Result{}, fmt.Errorf("sending %s email for user %q: %w", kind.name, userName, err)
		}
	}

	if r.SlackWebhookURL != "" {
		if err := r.postToSlack(ctx, kind, details); err != nil {
			return ctrl.Result{}, fmt.Errorf("posting %s to Slack for user %q: %w", kind.name, userName, err)
		}
	}

	base := eval.DeepCopy()
	if eval.Annotations == nil {
		eval.Annotations = map[string]string{}
	}
	eval.Annotations[decisionNotifiedAnnotation] = marker
	if err := r.Patch(ctx, &eval, client.MergeFrom(base)); err != nil {
		return ctrl.Result{}, fmt.Errorf("recording notification on %q: %w", eval.Name, err)
	}

	log.Info("staff notified of fraud decision",
		"user", userName, "decision", eval.Status.Decision, "score", eval.Status.CompositeScore)

	return ctrl.Result{}, nil
}

// userDetails are the values the email and the Slack message share.
type userDetails struct {
	displayName string
	email       string
	score       string
	userURL     string
}

func (r *DecisionNotificationReconciler) userDetails(ctx context.Context, eval *fraudv1alpha1.FraudEvaluation) (userDetails, error) {
	userName := eval.Spec.UserRef.Name
	details := userDetails{
		displayName: userName,
		score:       eval.Status.CompositeScore,
		userURL: fmt.Sprintf("%s/customers/users/%s",
			strings.TrimRight(r.StaffPortalURL, "/"), url.PathEscape(userName)),
	}

	var user iamv1alpha1.User
	switch err := r.Get(ctx, types.NamespacedName{Name: userName}, &user); {
	case apierrors.IsNotFound(err):
		return details, nil
	case err != nil:
		return details, fmt.Errorf("getting user %q: %w", userName, err)
	}

	details.email = user.Spec.Email
	if name := strings.TrimSpace(user.Spec.GivenName + " " + user.Spec.FamilyName); name != "" {
		details.displayName = name
	} else if user.Spec.Email != "" {
		details.displayName = user.Spec.Email
	}

	return details, nil
}

// ensureSupportEmail creates the support email unless an earlier reconcile
// already did.
func (r *DecisionNotificationReconciler) ensureSupportEmail(
	ctx context.Context,
	eval *fraudv1alpha1.FraudEvaluation,
	kind notificationKind,
	details userDetails,
) error {
	template := r.ReviewEmailTemplate
	if kind.name == rejectionNotification.name {
		template = r.RejectionEmailTemplate
	}

	// Email variables can't be empty, so blank values are sent as a dash.
	variable := func(name, value string) notificationv1alpha1.EmailVariable {
		if value == "" {
			value = "-"
		}
		return notificationv1alpha1.EmailVariable{Name: name, Value: value}
	}

	email := &notificationv1alpha1.Email{
		ObjectMeta: metav1.ObjectMeta{
			Name:      fmt.Sprintf("fraud-%s-%s-%d", kind.name, eval.UID, eval.Status.LastEvaluationTime.Unix()),
			Namespace: r.EmailNamespace,
		},
		Spec: notificationv1alpha1.EmailSpec{
			TemplateRef: notificationv1alpha1.TemplateReference{Name: template},
			Recipient:   notificationv1alpha1.EmailRecipient{EmailAddress: r.SupportEmailAddress},
			Priority:    notificationv1alpha1.EmailPriorityHigh,
			Variables: []notificationv1alpha1.EmailVariable{
				variable("UserName", details.displayName),
				variable("UserEmail", details.email),
				variable("RiskScore", details.score),
				variable("UserUrl", details.userURL),
			},
		},
	}

	var existing notificationv1alpha1.Email
	switch err := r.Get(ctx, client.ObjectKeyFromObject(email), &existing); {
	case err == nil:
		return nil
	case !apierrors.IsNotFound(err):
		return err
	}

	if err := r.Create(ctx, email); err != nil && !apierrors.IsAlreadyExists(err) {
		return err
	}

	return nil
}

// postToSlack posts the notice to the Slack incoming webhook.
func (r *DecisionNotificationReconciler) postToSlack(ctx context.Context, kind notificationKind, details userDetails) error {
	customer := fmt.Sprintf("<%s|%s>", details.userURL, slackEscape(details.displayName))
	if details.email != "" && details.email != details.displayName {
		customer += " - " + slackEscape(details.email)
	}

	payload := slackMessage{
		Text:   fmt.Sprintf("%s: %s", kind.slackTitle, slackEscape(details.displayName)),
		Blocks: []slackBlock{mrkdwnSection("*" + kind.slackTitle + "*")},
		Attachments: []slackAttachment{{
			Color: kind.slackColor,
			Blocks: []slackBlock{mrkdwnSection(fmt.Sprintf("Customer: %s\nRisk score: %s\n%s",
				customer, details.score, kind.slackNext))},
		}},
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshalling Slack payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.SlackWebhookURL, bytes.NewReader(body))
	if err != nil {
		// The parse error quotes the URL, which is the credential.
		return errors.New("building Slack request: invalid webhook URL")
	}
	req.Header.Set("Content-Type", "application/json")

	httpClient := r.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return r.slackRequestError(err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("slack webhook returned %s", resp.Status)
	}

	return nil
}

// slackRequestError describes a failed webhook call without the webhook URL.
// The URL is the credential, and the *url.Error net/http returns puts it in
// its message, which controller-runtime would then log with the reconcile
// error. The cause is kept (a timeout, a refused connection, an unknown
// host), with the URL redacted from it in case it appears there too.
func (r *DecisionNotificationReconciler) slackRequestError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		if urlErr.Timeout() {
			return errors.New("calling Slack webhook: request timed out")
		}
		err = urlErr.Err
	}

	msg := err.Error()
	if r.SlackWebhookURL != "" {
		msg = strings.ReplaceAll(msg, r.SlackWebhookURL, "[webhook URL]")
	}
	if u, perr := url.Parse(r.SlackWebhookURL); perr == nil && len(u.Path) > 1 {
		msg = strings.ReplaceAll(msg, u.Path, "/[redacted]")
	}

	return fmt.Errorf("calling Slack webhook: %s", msg)
}

// slackMessage is the body of a Slack incoming webhook request.
type slackMessage struct {
	// Text is the notification fallback, shown where blocks can't be.
	Text        string            `json:"text"`
	Blocks      []slackBlock      `json:"blocks"`
	Attachments []slackAttachment `json:"attachments,omitempty"`
}

type slackAttachment struct {
	Color  string       `json:"color"`
	Blocks []slackBlock `json:"blocks"`
}

type slackBlock struct {
	Type string     `json:"type"`
	Text *slackText `json:"text,omitempty"`
}

type slackText struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func mrkdwnSection(text string) slackBlock {
	return slackBlock{Type: "section", Text: &slackText{Type: "mrkdwn", Text: text}}
}

// slackEscape escapes the characters Slack's mrkdwn treats as control
// characters, so a user's chosen name can't inject links or mentions.
func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func (r *DecisionNotificationReconciler) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

// SetupWithManager sets up the controller with the Manager.
func (r *DecisionNotificationReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&fraudv1alpha1.FraudEvaluation{}).
		Named("decisionnotification").
		Complete(r)
}
