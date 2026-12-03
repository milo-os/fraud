# Fraud Service

A Kubernetes operator for fraud detection and risk evaluation, built with [Kubebuilder](https://book.kubebuilder.io). It provides a pipeline-based approach to evaluating user fraud risk using pluggable providers (currently [MaxMind minFraud](https://www.maxmind.com/en/solutions/minfraud-services)).

## Architecture

The service is composed of three Custom Resource Definitions (CRDs) that work together:

```
FraudProvider          FraudPolicy              FraudEvaluation
┌──────────────┐      ┌───────────────────┐     ┌──────────────────────┐
│ Configures a │◄─────│ Defines pipeline  │◄────│ Evaluates a user     │
│ provider     │      │ stages, thresholds│     │ against the policy   │
│ (e.g.MaxMind)│      │ & enforcement mode│     │ and records results  │
└──────────────┘      └───────────────────┘     └──────────────────────┘
```

### CRDs

#### FraudProvider

Configures a fraud detection provider backend.

| Field | Description |
|-------|-------------|
| `spec.type` | Provider type: `maxmind` (MaxMind minFraud) or `recaptcha` (the reCAPTCHA score auth-ui verified at sign-up) |
| `spec.failurePolicy` | Behavior on provider failure — `FailOpen` (score 0) or `FailClosed` (high risk) |
| `spec.config.endpoint` | Optional API endpoint override |
| `spec.config.credentialsRef` | Reference to a Secret containing API credentials |
| `spec.config.signals[]` | Optional rules that raise the provider's score when a risk signal fires (see below) |

##### Signal rules

minFraud's `risk_score` barely moves for some signals that matter for sign-ups. A sign-up from a hosting provider or a residential proxy can score under 1. Signal rules raise the score when one of these fires, so the policy's thresholds act on it:

```yaml
spec:
  type: maxmind
  config:
    endpoint: https://minfraud.maxmind.com/minfraud/v2.0/factors
    signals:
      - signal: HostingProvider
        score: 10          # at or above the policy's REVIEW threshold
      - signal: ResidentialProxy
        score: 10
        minConfidence: 50  # ignore low-confidence residential proxy matches
      - signal: TorExitNode
        score: 50          # at or above the DEACTIVATE threshold
```

The provider's score is the highest of minFraud's `risk_score` and the score of every rule that fires. With no rules, `risk_score` is used unchanged.

| Signal | minFraud field |
|--------|----------------|
| `AnonymousIP` | `ip_address.anonymizer.is_anonymous` |
| `AnonymousVPN` | `ip_address.anonymizer.is_anonymous_vpn` |
| `HostingProvider` | `ip_address.anonymizer.is_hosting_provider` |
| `PublicProxy` | `ip_address.anonymizer.is_public_proxy` |
| `ResidentialProxy` | `ip_address.anonymizer.is_residential_proxy`, or the `ip_address.anonymizer.residential` object |
| `TorExitNode` | `ip_address.anonymizer.is_tor_exit_node` |
| `DisposableEmail` | `email.is_disposable` |
| `HighRiskEmail` | `email.is_high_risk` |

The IP signals also read the deprecated `ip_address.traits` flags. They need the Insights or Factors endpoint, because the Score endpoint returns no `ip_address` or `email` object.

- **`minConfidence`:** only two signals carry a confidence.
  - `AnonymousVPN` uses `ip_address.anonymizer.confidence`, MaxMind's confidence in an active VPN service.
  - `ResidentialProxy` uses `ip_address.anonymizer.residential.confidence`.

  Every other signal, and a residential-proxy flag with no `residential` object, is reported without a confidence. It never satisfies a rule that sets one; set no `minConfidence` to count it.
- **Recorded signals:** every signal that fires, whether or not a rule raised the score, is listed in the evaluation's `status.stageResults[].providerResults[].signals`, e.g. `ResidentialProxy (confidence 65)`.

##### reCAPTCHA provider

A `recaptcha` provider scores a user by the reCAPTCHA v3 score auth-ui verified when they signed up, including Google and GitHub sign-ups, where it is recorded but never blocks. It needs no credentials and makes no calls.

The score travels from sign-up to here like the MaxMind device token:
1. auth-ui writes it into the Zitadel session metadata as `recaptcha/score`.
2. auth-provider-zitadel exposes it on the milo Session as the `iam.miloapis.com/recaptcha-score` annotation.
3. The resolver reads it, along with the tracking token, from the newest session that carries it.

A missing or invalid token is recorded as `0`, and so is a Google or GitHub sign-up whose signed score was removed or altered on the way back from the IdP. No score is recorded when reCAPTCHA isn't configured or Google couldn't be reached.

An email sign-up gets its first session, which carries the score, the tracking token and the IP address, only when the user follows the verification link. When the policy uses a `recaptcha` provider, a user with no sessions is waited on for `--first-session-wait` after creation (24h by default; `0` turns it off), checking once a minute after the first two minutes. A user who never verifies is then scored without session data. Policies without a `recaptcha` provider don't wait past the first two minutes.

```yaml
spec:
  type: recaptcha
  config:
    recaptcha:
      bands:
        - below: 50   # reCAPTCHA score under 0.5
          score: 10   # at or above the policy's REVIEW threshold
      missingScore: 0 # fraud score when no reCAPTCHA score was recorded
```

The provider reports the highest score of every band the reCAPTCHA score falls into, or `missingScore` when there is none. It records `LowRecaptchaScore (0.1)` or `NoRecaptchaScore` in the evaluation's `signals`.

To use it, add it to a FraudPolicy stage next to `maxmind`. A stage's score is the highest of its providers' scores.

#### FraudPolicy

Defines the evaluation pipeline — stages, score thresholds, enforcement mode, and history retention. Typically a singleton per cluster.

| Field | Description |
|-------|-------------|
| `spec.stages[]` | Ordered evaluation pipeline stages |
| `spec.stages[].providers[]` | Provider references to invoke in this stage |
| `spec.stages[].thresholds[]` | Score thresholds that trigger actions (`REVIEW`, `DEACTIVATE`) |
| `spec.stages[].shortCircuit.skipWhenBelow` | Skip subsequent non-required stages if max score is below this value |
| `spec.enforcement.mode` | `OBSERVE` (log only) or `AUTO` (enforce actions) |
| `spec.historyRetention.maxEntries` | Max evaluation history entries to retain (default: 50) |

#### FraudEvaluation

Represents the fraud evaluation state for a specific user. Created to trigger an evaluation, then updated with results as the pipeline runs.

| Field | Description |
|-------|-------------|
| `spec.userRef.name` | User being evaluated |
| `spec.policyRef.name` | Policy to evaluate against |
| `status.phase` | `Pending` → `Running` → `Completed` or `Error` |
| `status.compositeScore` | Overall risk score (0–100, highest across all providers) |
| `status.decision` | `NONE`, `REVIEW`, or `DEACTIVATE` |
| `status.enforcementAction` | Action taken: `NONE`, `OBSERVED`, `REVIEW_FLAGGED`, `DEACTIVATED` |
| `status.stageResults[]` | Per-stage and per-provider detailed results |
| `status.history[]` | Previous evaluation results for audit |

### Controllers

- **FraudProviderReconciler** — Validates provider config, loads credentials, and registers providers in a shared in-memory registry.
- **FraudPolicyReconciler** — Validates that all referenced providers exist and are available, sets policy conditions accordingly.
- **FraudEvaluationReconciler** — Executes the evaluation pipeline: invokes providers, computes composite scores, applies thresholds, enforces decisions, and maintains evaluation history.

### IAM Enforcement Integration

When an evaluation completes under `AUTO` mode, the controller applies the decision directly to the user's access state by creating or patching a `PlatformAccess` resource (from the `iam.miloapis.com` API group) named exactly after the user:

- **DEACTIVATE**: Sets state to `Suspended`.
- **REVIEW**: Sets state to `Pending` (deferring enforcement to manual admin review).
- **ACCEPTED**: Sets state to `Approved`.
- **REJECT / REJECTED**: Sets state to `Rejected`.

If the policy is in `OBSERVE` mode, the controller sets/patches the `PlatformAccess` state to `Approved` regardless of the decision, and annotates the resource with `fraud.miloapis.com/observe-mode: "true"`, `fraud.miloapis.com/observed-decision`, and `fraud.miloapis.com/observed-score`.

### Decision Notifications

In `AUTO` mode, a `REVIEW` decision leaves the user's `PlatformAccess` `Pending` until staff approve them, and a `DEACTIVATE` decision sets it to `Suspended`. The **DecisionNotificationReconciler** tells staff about each user held for review or automatically rejected:

- **Email** to `--notification-support-email`: a Milo notification `Email` in `--email-namespace` (default `milo-system`), rendered from `--review-email-template` (default `emailtemplates.notification.miloapis.com-userfraudreviewemailtemplate`) or `--rejection-email-template` (default `emailtemplates.notification.miloapis.com-userfraudrejectedemailtemplate`). Both templates live in [datum-cloud/email-templates](https://github.com/datum-cloud/email-templates) and get the variables `UserName`, `UserEmail`, `RiskScore` and `UserUrl`.
- **Slack** to the incoming webhook in the `FRAUD_NOTIFICATION_SLACK_WEBHOOK_URL` environment variable.

Either is off when it isn't set, and the controller doesn't run when both are off. It skips decisions older than `--notification-max-age` (default `24h`), and users whose access has changed since the decision (for example, staff already approved them). Links go to the user's page under `--staff-portal-url` (default `https://staff.datum.net`).

The email is sent exactly once: it's named from the evaluation, so a retry finds it. Slack is at least once: after a successful post the evaluation is annotated `fraud.miloapis.com/decision-notified`, and if saving that fails, the retry posts again. Errors from the Slack call never include the webhook URL, which is the credential.

## Getting Started

### Prerequisites

- Go 1.24+
- Docker 17.03+
- kubectl v1.11.3+
- Access to a Kubernetes cluster

### Development

```sh
# Install CRDs into the cluster
make install

# Run the controller locally
make run

# Apply sample resources
kubectl apply -k config/samples/
```

### Deployment

```sh
# Build and push the controller image
make docker-build docker-push IMG=<registry>/fraud:tag

# Deploy to the cluster
make deploy IMG=<registry>/fraud:tag
```

### Testing

```sh
# Run unit tests
make test

# Run e2e tests (requires a running cluster)
make test-e2e
```

### Uninstall

```sh
kubectl delete -k config/samples/   # Remove sample CRs
make uninstall                       # Remove CRDs
make undeploy                        # Remove the controller
```

## Project Structure

```
├── api/v1alpha1/          # CRD type definitions
├── cmd/                   # Controller entrypoint
├── config/
│   ├── crd/               # Generated CRD manifests
│   ├── default/           # Default Kustomize deployment
│   ├── iam/               # IAM protected resources & roles
│   ├── manager/           # Controller manager deployment
│   ├── rbac/              # RBAC roles for CRD access
│   └── samples/           # Example CR manifests
├── internal/
│   ├── controller/        # Reconcilers for each CRD
│   ├── datasource/        # User data resolution
│   └── provider/          # Provider interface & implementations
│       └── maxmind/       # MaxMind minFraud provider
└── test/                  # E2E tests
```

## License

This project is licensed under the [GNU Affero General Public License v3.0](LICENSE).
