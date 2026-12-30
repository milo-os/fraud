// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	resourcemanagerv1alpha1 "go.miloapis.com/milo/pkg/apis/resourcemanager/v1alpha1"

	fraudv1alpha1 "go.miloapis.com/fraud/api/v1alpha1"
	"go.miloapis.com/fraud/internal/datasource"
	"go.miloapis.com/fraud/internal/knowndomain"
	fraudmetrics "go.miloapis.com/fraud/internal/metrics"
	"go.miloapis.com/fraud/internal/provider"
)

const (
	defaultMaxHistoryEntries = 50

	// conditionEnforcementApplied is set on a FraudEvaluation once IAM
	// enforcement resources have been successfully created in the Milo API server.
	conditionEnforcementApplied = "EnforcementApplied"

	// recentUserThreshold is the maximum age of a user for which the
	// reconciler will retry resolution of incomplete session data.
	recentUserThreshold = 2 * time.Minute

	// sessionDataRetryDelay is the requeue interval when waiting for
	// a session record to become available for a recent user.
	sessionDataRetryDelay = 5 * time.Second

	// firstSessionRetryDelay is the requeue interval when waiting, past
	// recentUserThreshold, for a user's first session to exist.
	firstSessionRetryDelay = time.Minute

	// DefaultFirstSessionWait is the default for
	// FraudEvaluationReconciler.FirstSessionWait.
	DefaultFirstSessionWait = 24 * time.Hour

	// controllerFieldOwner is the field manager name used for Server-Side Apply tracking.
	controllerFieldOwner = "fraudevaluation-controller"
)

// actionPriority maps decision strings to a numeric priority for comparison.
// Higher value means higher severity.
var actionPriority = map[string]int{
	fraudv1alpha1.DecisionAccepted:   0,
	fraudv1alpha1.DecisionReview:     1,
	fraudv1alpha1.DecisionDeactivate: 2,
}

// FraudEvaluationReconciler reconciles a FraudEvaluation object.
type FraudEvaluationReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Recorder events.EventRecorder
	Registry *provider.Registry
	Resolver *datasource.Resolver

	// FirstSessionWait is how long after creation a user with no sessions
	// is waited on before being scored without session data, when the
	// policy uses a reCAPTCHA provider. An email sign-up has no session
	// until the user follows the verification link, and that session
	// carries the reCAPTCHA score. Other policies keep the two-minute
	// window. Zero turns the wait off.
	FirstSessionWait time.Duration
}

// +kubebuilder:rbac:groups=fraud.miloapis.com,resources=fraudevaluations,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups=fraud.miloapis.com,resources=fraudevaluations/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=fraud.miloapis.com,resources=fraudevaluations/finalizers,verbs=update
// +kubebuilder:rbac:groups=fraud.miloapis.com,resources=fraudpolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=fraud.miloapis.com,resources=fraudproviders,verbs=get;list;watch
// +kubebuilder:rbac:groups=fraud.miloapis.com,resources=trusteddomains,verbs=get;list;watch
// +kubebuilder:rbac:groups=resourcemanager.miloapis.com,resources=organizations,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=iam.miloapis.com,resources=users,verbs=get;list;watch
// +kubebuilder:rbac:groups=iam.miloapis.com,resources=platformaccesses,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups=identity.miloapis.com,resources=sessions,verbs=list

// Reconcile runs the fraud evaluation pipeline for a FraudEvaluation resource.
func (r *FraudEvaluationReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	// 1. Fetch the FraudEvaluation. If deleted, nothing to do.
	var eval fraudv1alpha1.FraudEvaluation
	if err := r.Get(ctx, req.NamespacedName, &eval); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}

		return ctrl.Result{}, err
	}

	// 2. If already errored, do not re-process.
	if eval.Status.Phase == fraudv1alpha1.PhaseError {
		return ctrl.Result{}, nil
	}

	// 2a. If evaluation is already completed, skip the pipeline and apply
	// enforcement (which short-circuits if EnforcementApplied is already set).
	if eval.Status.Phase == fraudv1alpha1.PhaseCompleted {
		var policy fraudv1alpha1.FraudPolicy
		if err := r.Get(ctx, types.NamespacedName{Name: eval.Spec.PolicyRef.Name}, &policy); err != nil {
			return ctrl.Result{}, fmt.Errorf("failed to fetch FraudPolicy %q for enforcement: %w", eval.Spec.PolicyRef.Name, err)
		}

		return r.applyEnforcement(ctx, &eval, &policy)
	}

	// 3. Set phase to Running.
	if eval.Status.Phase != fraudv1alpha1.PhaseRunning {
		base := eval.DeepCopy()
		eval.Status.Phase = fraudv1alpha1.PhaseRunning
		if err := r.Status().Patch(ctx, &eval, client.MergeFrom(base)); err != nil {
			return ctrl.Result{}, fmt.Errorf("failed to set phase to Running: %w", err)
		}
	}

	// 4. Fetch the referenced FraudPolicy.
	var policy fraudv1alpha1.FraudPolicy
	policyKey := types.NamespacedName{Name: eval.Spec.PolicyRef.Name}

	if err := r.Get(ctx, policyKey, &policy); err != nil {
		return r.setErrorPhase(ctx, &eval, fmt.Sprintf("failed to fetch FraudPolicy %q: %v", eval.Spec.PolicyRef.Name, err))
	}

	// Stamp the policy resource version for audit.
	eval.Spec.PolicyRef.ResourceVersion = policy.ResourceVersion

	// Determine history retention limit.
	maxEntries := defaultMaxHistoryEntries
	if policy.Spec.HistoryRetention != nil && policy.Spec.HistoryRetention.MaxEntries > 0 {
		maxEntries = policy.Spec.HistoryRetention.MaxEntries
	}

	// 5. Resolve provider input from platform data sources.
	input, retry := r.resolveInput(ctx, &eval, r.policyUsesRecaptcha(ctx, &policy))
	if retry != nil {
		return *retry, nil
	}

	// 6. Execute stages and determine decision.
	stageResults, compositeScore, allMatchedActions, done, doneResult, doneErr := r.runStages(ctx, &eval, &policy, input)
	if done {
		return doneResult, doneErr
	}

	// 7. Determine decision: highest severity action from all matched thresholds.
	decision := r.highestAction(allMatchedActions)

	// 7a. A user from a trusted domain, or a company domain other approved
	// users already use, has the decision lowered: REVIEW becomes ACCEPTED,
	// and for a trusted domain DEACTIVATE becomes REVIEW, so staff look
	// before anyone is blocked.
	knownDomain := r.checkKnownDomain(ctx, policy.Spec.KnownDomains, eval.Spec.UserRef.Name, decision)
	if knownDomain != nil && knownDomain.LoweredFrom != "" {
		decision = lowerDecision(decision)

		if r.Recorder != nil {
			r.Recorder.Eventf(&eval, nil, corev1.EventTypeNormal, "DecisionLowered", "CheckKnownDomain", "%s", knownDomain.Message)
		}
	}

	// 8. Determine enforcement action based on policy mode.
	enforcementAction := r.determineEnforcement(policy.Spec.Enforcement.Mode, decision)

	// 9. Compute the new history entry (don't mutate eval yet).
	now := metav1.Now()
	compositeScoreStr := strconv.FormatFloat(compositeScore, 'f', 2, 64)
	historyEntry := fraudv1alpha1.HistoryEntry{
		Timestamp:      now,
		CompositeScore: compositeScoreStr,
		Decision:       decision,
		Trigger:        eval.Status.Trigger,
	}

	// 10. Snapshot the pre-mutation state, then apply all status mutations and
	// patch them atomically. The base must be captured before ANY status
	// modifications below, otherwise client.MergeFrom won't include the
	// pre-snapshot mutations in the diff and they'll silently be dropped.
	base := eval.DeepCopy()

	eval.Status.History = append([]fraudv1alpha1.HistoryEntry{historyEntry}, eval.Status.History...)
	if len(eval.Status.History) > maxEntries {
		eval.Status.History = eval.Status.History[:maxEntries]
	}
	eval.Status.Phase = fraudv1alpha1.PhaseCompleted
	eval.Status.CompositeScore = compositeScoreStr
	eval.Status.Decision = decision
	eval.Status.EnforcementAction = enforcementAction
	eval.Status.LastEvaluationTime = &now
	eval.Status.StageResults = stageResults
	eval.Status.KnownDomain = knownDomain

	meta.SetStatusCondition(&eval.Status.Conditions, metav1.Condition{
		Type:               "Available",
		Status:             metav1.ConditionTrue,
		Reason:             "EvaluationCompleted",
		Message:            fmt.Sprintf("Evaluation completed with score %.2f, decision %s", compositeScore, decision),
		ObservedGeneration: eval.Generation,
	})

	if err := r.Status().Patch(ctx, &eval, client.MergeFrom(base)); err != nil {
		return ctrl.Result{}, fmt.Errorf("failed to patch status to Completed: %w", err)
	}

	log.Info("evaluation completed",
		"compositeScore", compositeScore,
		"decision", decision,
		"enforcementAction", enforcementAction,
		"stages", len(stageResults))

	// 11. Apply enforcement based on policy mode and decision. Use the
	// in-memory eval — the patch above populated ResourceVersion in place,
	// so the patch in setEnforcementAppliedCondition will target the correct
	// revision. We deliberately do NOT re-Get from the cache here: the watch
	// event for the patch above may not have propagated yet, and a stale read
	// with decision="" would push applyEnforcement into the default branch
	// and permanently mark the eval EnforcementApplied=SkippedUnknownDecision,
	// blocking all future retries.
	return r.applyEnforcement(ctx, &eval, &policy)
}

// runStages executes each pipeline stage in order and returns the accumulated results.
// If a FailClosed provider error forces early termination, done is true and the caller
// should immediately return (doneResult, doneErr).
func (r *FraudEvaluationReconciler) runStages(
	ctx context.Context,
	eval *fraudv1alpha1.FraudEvaluation,
	policy *fraudv1alpha1.FraudPolicy,
	input provider.Input,
) (stageResults []fraudv1alpha1.StageResult, compositeScore float64, allMatchedActions []string, done bool, doneResult ctrl.Result, doneErr error) {
	log := logf.FromContext(ctx)
	stageResults = make([]fraudv1alpha1.StageResult, 0, len(policy.Spec.Stages))

	var shortCircuitActive bool

	for _, stage := range policy.Spec.Stages {
		sr := fraudv1alpha1.StageResult{Name: stage.Name}

		if shortCircuitActive && !stage.Required {
			sr.Skipped = true
			stageResults = append(stageResults, sr)
			log.V(1).Info("skipping stage due to short-circuit", "stage", stage.Name)

			continue
		}

		providerResults, maxStageScore, degraded, failClosedMsg := r.runProviders(ctx, stage, input)
		if failClosedMsg != "" {
			sr.ProviderResults = providerResults
			stageResults = append(stageResults, sr)
			eval.Status.StageResults = stageResults
			doneResult, doneErr = r.setErrorPhase(ctx, eval, failClosedMsg)

			return stageResults, 0, nil, true, doneResult, doneErr
		}

		sr.ProviderResults = providerResults
		stageResults = append(stageResults, sr)

		if maxStageScore > compositeScore {
			compositeScore = maxStageScore
		}

		matchedAction := r.evaluateThresholds(stage.Thresholds, int(maxStageScore))
		if matchedAction != "" {
			allMatchedActions = append(allMatchedActions, matchedAction)

			if r.Recorder != nil {
				r.Recorder.Eventf(eval, nil, corev1.EventTypeWarning, "ThresholdCrossed", "EvaluateThreshold",
					"Stage %q: score %.2f triggered %s threshold", stage.Name, maxStageScore, matchedAction)
			}
		}

		if stage.ShortCircuit != nil && int(maxStageScore) < stage.ShortCircuit.SkipWhenBelow {
			shortCircuitActive = true
			log.V(1).Info("short-circuit activated", "stage", stage.Name, "score", maxStageScore, "skipWhenBelow", stage.ShortCircuit.SkipWhenBelow)
		}

		if degraded {
			meta.SetStatusCondition(&eval.Status.Conditions, metav1.Condition{
				Type:               "Degraded",
				Status:             metav1.ConditionTrue,
				Reason:             "ProviderError",
				Message:            fmt.Sprintf("One or more providers in stage %q returned errors", stage.Name),
				ObservedGeneration: eval.Generation,
			})
		}
	}

	return stageResults, compositeScore, allMatchedActions, false, ctrl.Result{}, nil
}

// runProviders calls each provider in a stage and returns the results.
// If a FailClosed provider error occurs, failClosedMsg is non-empty and the caller
// should abort the evaluation pipeline.
func (r *FraudEvaluationReconciler) runProviders(
	ctx context.Context,
	stage fraudv1alpha1.Stage,
	input provider.Input,
) (results []fraudv1alpha1.ProviderResult, maxScore float64, degraded bool, failClosedMsg string) {
	log := logf.FromContext(ctx)

	for _, sp := range stage.Providers {
		var fp fraudv1alpha1.FraudProvider
		if err := r.Get(ctx, types.NamespacedName{Name: sp.ProviderRef.Name}, &fp); err != nil {
			return results, 0, false, fmt.Sprintf("failed to fetch FraudProvider %q: %v", sp.ProviderRef.Name, err)
		}

		impl, ok := r.Registry.Get(sp.ProviderRef.Name)
		if !ok {
			return results, 0, false, fmt.Sprintf("provider %q is not yet initialized (Available condition may be false)", sp.ProviderRef.Name)
		}

		start := time.Now()
		result := impl.Evaluate(ctx, input)
		elapsed := time.Since(start)

		pr := fraudv1alpha1.ProviderResult{
			Provider:    sp.ProviderRef.Name,
			Score:       strconv.FormatFloat(result.Score, 'f', 2, 64),
			Signals:     result.Signals,
			RawResponse: result.RawResponse,
			Duration:    elapsed.Round(time.Millisecond).String(),
		}

		if result.Error != nil {
			failurePolicy := fp.Spec.FailurePolicy
			if failurePolicy == "" {
				failurePolicy = "FailOpen"
			}

			pr.Error = result.Error.Error()
			pr.FailurePolicyApplied = failurePolicy
			fraudmetrics.ProviderCallDuration.WithLabelValues(sp.ProviderRef.Name, "failure").Observe(elapsed.Seconds())

			if failurePolicy == "FailClosed" {
				results = append(results, pr)
				return results, 0, false, fmt.Sprintf("provider %q failed with FailClosed policy: %v", sp.ProviderRef.Name, result.Error)
			}

			pr.Score = "0.00"
			degraded = true
			log.Info("provider error with FailOpen policy, continuing", "provider", sp.ProviderRef.Name, "error", result.Error)
		} else {
			fraudmetrics.ProviderCallDuration.WithLabelValues(sp.ProviderRef.Name, "success").Observe(elapsed.Seconds())
		}

		results = append(results, pr)

		if result.Score > maxScore {
			maxScore = result.Score
		}
	}

	return results, maxScore, degraded, ""
}

// policyUsesRecaptcha reports whether any stage of the policy calls a
// reCAPTCHA provider, whose score only exists once the user has a session.
// A provider that can't be fetched counts as not reCAPTCHA; runStages then
// reports the missing provider.
func (r *FraudEvaluationReconciler) policyUsesRecaptcha(ctx context.Context, policy *fraudv1alpha1.FraudPolicy) bool {
	for _, stage := range policy.Spec.Stages {
		for _, sp := range stage.Providers {
			var fp fraudv1alpha1.FraudProvider
			if err := r.Get(ctx, types.NamespacedName{Name: sp.ProviderRef.Name}, &fp); err != nil {
				continue
			}
			if fp.Spec.Type == providerTypeRecaptcha {
				return true
			}
		}
	}

	return false
}

// resolveInput resolves the provider input from platform data sources. If
// session data is missing it returns a requeue result while the user is under
// recentUserThreshold old, or, when waitForFirstSession is set, has no
// sessions at all and is under FirstSessionWait old. Otherwise it returns the
// (possibly partial) input.
func (r *FraudEvaluationReconciler) resolveInput(
	ctx context.Context,
	eval *fraudv1alpha1.FraudEvaluation,
	waitForFirstSession bool,
) (provider.Input, *ctrl.Result) {
	log := logf.FromContext(ctx)

	if r.Resolver == nil {
		return provider.Input{}, nil
	}

	input, err := r.Resolver.Resolve(ctx, eval.Spec.UserRef.Name)
	if err == nil {
		return input, nil
	}

	// Session data is incomplete. For recent users, requeue to allow the
	// first session to land before calling providers. When the policy
	// scores the reCAPTCHA result, a user with no sessions at all, such as
	// an email sign-up that hasn't followed the verification link yet, is
	// waited on for longer, since the score only arrives with that
	// session. A failed Sessions list isn't, so an API outage can't hold
	// every new user back.
	var user iamv1alpha1.User
	if userErr := r.Get(ctx, types.NamespacedName{Name: eval.Spec.UserRef.Name}, &user); userErr == nil {
		age := time.Since(user.CreationTimestamp.Time)

		switch {
		case age < recentUserThreshold:
			log.Info("session data incomplete for recent user, will retry",
				"user", eval.Spec.UserRef.Name,
				"userAge", age.Round(time.Second))

			return input, &ctrl.Result{RequeueAfter: sessionDataRetryDelay}
		case waitForFirstSession && errors.Is(err, datasource.ErrNoSessions) && age < r.FirstSessionWait:
			log.V(1).Info("user has no sessions yet, waiting for the first one",
				"user", eval.Spec.UserRef.Name,
				"userAge", age.Round(time.Second))

			return input, &ctrl.Result{RequeueAfter: firstSessionRetryDelay}
		}
	}

	log.V(1).Info("data source resolution had errors, continuing with partial input", "error", err)

	return input, nil
}

// checkKnownDomain decides whether the user's email domain is trusted, by a
// TrustedDomain staff created, or known, by the policy's knownDomains check.
// It returns nil when the domain is neither trusted nor checked, or the user
// has no email domain. LoweredFrom is set to decision when the domain lowers
// it: a trusted, verified or known domain lowers REVIEW, and a trusted or
// verified domain also lowers DEACTIVATE. See lowerDecision.
func (r *FraudEvaluationReconciler) checkKnownDomain(
	ctx context.Context,
	cfg *fraudv1alpha1.KnownDomainsConfig,
	userName string,
	decision string,
) *fraudv1alpha1.KnownDomainResult {
	log := logf.FromContext(ctx)

	var user iamv1alpha1.User
	if err := r.Get(ctx, types.NamespacedName{Name: userName}, &user); err != nil {
		log.Info("skipping known-domain check: failed to get user", "user", userName, "error", err)
		return nil
	}

	domain := knowndomain.Domain(user.Spec.Email)
	if domain == "" {
		return nil
	}

	// A failed lookup counts as untrusted: the user is held for review,
	// which is the safe side.
	var trustedDomain fraudv1alpha1.TrustedDomain
	trusted := false
	if err := r.Get(ctx, types.NamespacedName{Name: domain}, &trustedDomain); err == nil {
		trusted = trustedDomain.DeletionTimestamp == nil
	} else if !apierrors.IsNotFound(err) {
		log.Error(err, "failed to look up TrustedDomain", "domain", domain)
	}

	verifiedBy := r.verifyingOrganization(ctx, domain)
	vouched := trusted || verifiedBy != nil

	if cfg == nil && !vouched {
		return nil
	}

	result := &fraudv1alpha1.KnownDomainResult{Domain: domain}

	var excluded []string
	if cfg != nil {
		excluded = cfg.ExcludedDomains
	}
	if knowndomain.IsFreeEmail(domain) || slices.ContainsFunc(excluded, func(d string) bool {
		return knowndomain.Domain("@"+d) == domain
	}) {
		result.Message = fmt.Sprintf("%s is a shared email domain, so it is never trusted or known.", domain)
		return result
	}

	result.Trusted = trusted
	if verifiedBy != nil {
		result.VerifiedBy = verifiedBy.Name
	}

	minApproved := 0
	if cfg != nil {
		minApproved = max(cfg.MinApprovedUsers, 1)

		var users iamv1alpha1.UserList
		if err := r.List(ctx, &users, client.MatchingFields{knowndomain.UserEmailDomainField: domain}); err != nil {
			log.Error(err, "known-domain check failed to list users", "domain", domain)
			if !vouched {
				result.Message = fmt.Sprintf("Couldn't look up other users with %s: %v", domain, err)
				return result
			}
		}

		for i := range users.Items {
			if users.Items[i].Name != user.Name && knowndomain.Vouches(&users.Items[i]) {
				result.ApprovedUsers++
			}
		}
	}

	why := approvedUsersPhrase(result.ApprovedUsers, domain)
	switch {
	case trusted:
		why = fmt.Sprintf("%s is a trusted domain (%s)", domain, trustedDomain.Spec.Reason)
	case verifiedBy != nil:
		why = fmt.Sprintf("%s is verified by organization %s", domain, organizationLabel(verifiedBy))
	}

	switch {
	case user.Status.EmailVerification != iamv1alpha1.EmailVerificationStateVerified:
		result.Message = fmt.Sprintf("%s, but this user's email address isn't verified.", why)
	case !vouched && result.ApprovedUsers < minApproved:
		result.Message = fmt.Sprintf("%s; the policy needs %d.", why, minApproved)
	case decision == fraudv1alpha1.DecisionReview:
		result.LoweredFrom = decision
		result.Message = fmt.Sprintf("Approved without review: %s.", why)
	case decision == fraudv1alpha1.DecisionDeactivate && vouched:
		result.LoweredFrom = decision
		result.Message = fmt.Sprintf("Held for review instead of deactivated: %s.", why)
	default:
		result.Message = why + "."
	}

	return result
}

// verifyingOrganization returns the organization that has proved it owns
// domain, or nil. An organization proves it by verifying the domain with a DNS
// record or HTTP token, through a Domain in one of its projects, before it can
// offer membership to everyone with an email address there (Milo's email
// domain joining). It counts only while Milo reports every joining domain as
// verified for the organization's current spec. Several can match; the first
// by name is returned, so the result is stable between evaluations. A failed
// lookup counts as unverified, the safe side.
func (r *FraudEvaluationReconciler) verifyingOrganization(ctx context.Context, domain string) *resourcemanagerv1alpha1.Organization {
	var orgs resourcemanagerv1alpha1.OrganizationList
	if err := r.List(ctx, &orgs, client.MatchingFields{knowndomain.OrganizationEmailDomainField: domain}); err != nil {
		logf.FromContext(ctx).Error(err, "failed to look up organizations that verified the domain", "domain", domain)
		return nil
	}

	var match *resourcemanagerv1alpha1.Organization
	for i := range orgs.Items {
		org := &orgs.Items[i]
		verified := meta.FindStatusCondition(org.Status.Conditions, resourcemanagerv1alpha1.OrganizationConditionEmailDomainsVerified)
		if org.DeletionTimestamp != nil || verified == nil || verified.Status != metav1.ConditionTrue ||
			verified.ObservedGeneration != org.Generation {
			continue
		}
		if match == nil || org.Name < match.Name {
			match = org
		}
	}

	return match
}

// organizationLabel names org for a message, by its display name and name
// when it has one.
func organizationLabel(org *resourcemanagerv1alpha1.Organization) string {
	if name := org.Annotations["kubernetes.io/display-name"]; name != "" {
		return fmt.Sprintf("%s (%s)", name, org.Name)
	}

	return org.Name
}

// lowerDecision returns the decision one level less severe than decision:
// DEACTIVATE becomes REVIEW, and REVIEW becomes ACCEPTED.
func lowerDecision(decision string) string {
	switch decision {
	case fraudv1alpha1.DecisionDeactivate:
		return fraudv1alpha1.DecisionReview
	case fraudv1alpha1.DecisionReview:
		return fraudv1alpha1.DecisionAccepted
	default:
		return decision
	}
}

// approvedUsersPhrase says how many other approved users have domain, e.g.
// "1 other approved user has example.com".
func approvedUsersPhrase(n int, domain string) string {
	switch n {
	case 0:
		return "No other approved users have " + domain
	case 1:
		return "1 other approved user has " + domain
	default:
		return fmt.Sprintf("%d other approved users have %s", n, domain)
	}
}

// evaluateThresholds finds the highest matching threshold action for the given score.
// Thresholds are matched when the score >= threshold.MinScore. Among all matching
// thresholds, the one with the highest MinScore is selected.
func (r *FraudEvaluationReconciler) evaluateThresholds(thresholds []fraudv1alpha1.Threshold, score int) string {
	// Sort thresholds by MinScore descending to find the highest matching one first.
	sorted := make([]fraudv1alpha1.Threshold, len(thresholds))
	copy(sorted, thresholds)

	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].MinScore > sorted[j].MinScore
	})

	for _, t := range sorted {
		if score >= t.MinScore {
			return t.Action
		}
	}

	return ""
}

// highestAction returns the most severe action from a list of matched actions.
// Severity order: DEACTIVATE > REVIEW > ACCEPTED.
func (r *FraudEvaluationReconciler) highestAction(actions []string) string {
	if len(actions) == 0 {
		return fraudv1alpha1.DecisionAccepted
	}

	highest := fraudv1alpha1.DecisionAccepted

	for _, a := range actions {
		if actionPriority[a] > actionPriority[highest] {
			highest = a
		}
	}

	return highest
}

// determineEnforcement maps the decision to an enforcement action based on policy mode.
func (r *FraudEvaluationReconciler) determineEnforcement(mode, _ string) string {
	if mode == fraudv1alpha1.EnforcementModeObserve {
		return fraudv1alpha1.EnforcementActionObserved
	}
	return fraudv1alpha1.EnforcementActionEnforced
}

// setErrorPhase sets the evaluation to the Error phase with the given message
// and returns a terminal result.
func (r *FraudEvaluationReconciler) setErrorPhase(ctx context.Context, eval *fraudv1alpha1.FraudEvaluation, message string) (ctrl.Result, error) {
	log := logf.FromContext(ctx)
	log.Error(fmt.Errorf("%s", message), "evaluation failed")

	base := eval.DeepCopy()

	eval.Status.Phase = fraudv1alpha1.PhaseError

	meta.SetStatusCondition(&eval.Status.Conditions, metav1.Condition{
		Type:               "Available",
		Status:             metav1.ConditionFalse,
		Reason:             "EvaluationFailed",
		Message:            message,
		ObservedGeneration: eval.Generation,
	})

	if err := r.Status().Patch(ctx, eval, client.MergeFrom(base)); err != nil {
		return ctrl.Result{}, fmt.Errorf("failed to set Error phase: %w", err)
	}

	return ctrl.Result{}, nil
}

// applyEnforcement creates/patches the PlatformAccess resource for a completed evaluation.
// It is idempotent: if the EnforcementApplied condition is already True, it returns immediately.
// Enforcement is only applied in AUTO mode; OBSERVE mode skips resource creation.
func (r *FraudEvaluationReconciler) applyEnforcement(ctx context.Context, eval *fraudv1alpha1.FraudEvaluation, policy *fraudv1alpha1.FraudPolicy) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	// Short-circuit if enforcement has already been applied.
	if meta.IsStatusConditionTrue(eval.Status.Conditions, conditionEnforcementApplied) {
		return ctrl.Result{}, nil
	}

	userName := eval.Spec.UserRef.Name

	// Determine desired state, reason, and annotations based on mode and decision.
	var desiredState iamv1alpha1.PlatformAccessState
	var reason string
	var annotations map[string]string

	if policy.Spec.Enforcement.Mode == fraudv1alpha1.EnforcementModeObserve {
		log.Info("OBSERVE mode: approving user regardless of decision", "decision", eval.Status.Decision, "user", userName)
		desiredState = iamv1alpha1.PlatformAccessStateApproved
		reason = fmt.Sprintf("User approved (OBSERVE mode); observed decision was %s (score: %s)", eval.Status.Decision, eval.Status.CompositeScore)
		annotations = map[string]string{
			"fraud.miloapis.com/observe-mode":      "true",
			"fraud.miloapis.com/observed-decision": eval.Status.Decision,
			"fraud.miloapis.com/observed-score":    eval.Status.CompositeScore,
		}
	} else {
		switch eval.Status.Decision {
		case fraudv1alpha1.DecisionDeactivate:
			desiredState = iamv1alpha1.PlatformAccessStateSuspended
			reason = fmt.Sprintf("Automated deactivation from FraudEvaluation %q (score: %s)", eval.Name, eval.Status.CompositeScore)
		case fraudv1alpha1.DecisionReview:
			desiredState = iamv1alpha1.PlatformAccessStatePending
			reason = fmt.Sprintf("Evaluation requires manual review for user %q (score: %s)", userName, eval.Status.CompositeScore)
		case fraudv1alpha1.DecisionAccepted:
			desiredState = iamv1alpha1.PlatformAccessStateApproved
			reason = fmt.Sprintf("Automated approval from FraudEvaluation %q (score: %s)", eval.Name, eval.Status.CompositeScore)
		case "REJECT", "REJECTED":
			desiredState = iamv1alpha1.PlatformAccessStateRejected
			reason = fmt.Sprintf("Automated rejection from FraudEvaluation %q (score: %s)", eval.Name, eval.Status.CompositeScore)
		default:
			if eval.Status.Decision == "" {
				log.Info("decision not yet observed, requeueing for next reconcile", "eval", eval.Name)
				return ctrl.Result{RequeueAfter: time.Second}, nil
			}
			log.Info("skipping enforcement for unrecognised decision", "decision", eval.Status.Decision)
			return r.setEnforcementAppliedCondition(ctx, eval, "SkippedUnknownDecision", fmt.Sprintf("Enforcement skipped: unrecognised decision %q", eval.Status.Decision))
		}
	}

	// Create or patch PlatformAccess
	var existing iamv1alpha1.PlatformAccess
	err := r.Get(ctx, types.NamespacedName{Name: userName}, &existing)
	if apierrors.IsNotFound(err) {
		pa := &iamv1alpha1.PlatformAccess{
			ObjectMeta: metav1.ObjectMeta{
				Name:        userName,
				Annotations: annotations,
			},
			Spec: iamv1alpha1.PlatformAccessSpec{
				UserRef: iamv1alpha1.UserReference{Name: userName},
				State:   desiredState,
				Reason:  reason,
			},
		}
		if err := r.Create(ctx, pa, client.FieldOwner(controllerFieldOwner)); err != nil {
			return ctrl.Result{}, fmt.Errorf("failed to create PlatformAccess for user %q: %w", userName, err)
		}
		log.Info("PlatformAccess created", "user", userName, "state", desiredState)
	} else if err != nil {
		return ctrl.Result{}, fmt.Errorf("failed to get PlatformAccess for user %q: %w", userName, err)
	} else {
		basePA := existing.DeepCopy()
		existing.Spec.State = desiredState
		existing.Spec.Reason = reason
		if annotations != nil {
			if existing.Annotations == nil {
				existing.Annotations = make(map[string]string)
			}
			for k, v := range annotations {
				existing.Annotations[k] = v
			}
		}
		if err := r.Patch(ctx, &existing, client.MergeFrom(basePA), client.FieldOwner(controllerFieldOwner)); err != nil {
			return ctrl.Result{}, fmt.Errorf("failed to patch PlatformAccess for user %q: %w", userName, err)
		}
		log.Info("PlatformAccess updated", "user", userName, "state", desiredState)
	}

	var condReason string
	if policy.Spec.Enforcement.Mode == fraudv1alpha1.EnforcementModeObserve {
		condReason = "ObserveMode"
	} else {
		switch eval.Status.Decision {
		case fraudv1alpha1.DecisionDeactivate:
			condReason = "DeactivationApplied"
		case fraudv1alpha1.DecisionReview:
			condReason = "ReviewRequired"
		case fraudv1alpha1.DecisionAccepted:
			condReason = "EnforcementApplied"
		case "REJECT", "REJECTED":
			condReason = "RejectionApplied"
		}
	}

	return r.setEnforcementAppliedCondition(ctx, eval, condReason, reason)
}

// setEnforcementAppliedCondition patches the EnforcementApplied condition onto the evaluation status.
func (r *FraudEvaluationReconciler) setEnforcementAppliedCondition(ctx context.Context, eval *fraudv1alpha1.FraudEvaluation, reason, message string) (ctrl.Result, error) {
	base := eval.DeepCopy()

	meta.SetStatusCondition(&eval.Status.Conditions, metav1.Condition{
		Type:               conditionEnforcementApplied,
		Status:             metav1.ConditionTrue,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: eval.Generation,
	})

	if err := r.Status().Patch(ctx, eval, client.MergeFrom(base)); err != nil {
		return ctrl.Result{}, fmt.Errorf("failed to patch EnforcementApplied condition: %w", err)
	}

	return ctrl.Result{}, nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *FraudEvaluationReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := mgr.GetFieldIndexer().IndexField(
		context.Background(),
		&fraudv1alpha1.FraudEvaluation{},
		"spec.userRef.name",
		func(obj client.Object) []string {
			eval := obj.(*fraudv1alpha1.FraudEvaluation)
			return []string{eval.Spec.UserRef.Name}
		},
	); err != nil {
		return err
	}

	if err := mgr.GetFieldIndexer().IndexField(
		context.Background(),
		&iamv1alpha1.User{},
		knowndomain.UserEmailDomainField,
		knowndomain.IndexUserEmailDomain,
	); err != nil {
		return err
	}

	if err := mgr.GetFieldIndexer().IndexField(
		context.Background(),
		&resourcemanagerv1alpha1.Organization{},
		knowndomain.OrganizationEmailDomainField,
		knowndomain.IndexOrganizationEmailDomain,
	); err != nil {
		return err
	}

	return ctrl.NewControllerManagedBy(mgr).
		For(&fraudv1alpha1.FraudEvaluation{}).
		Named("fraudevaluation").
		Complete(r)
}
