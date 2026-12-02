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
| `spec.type` | Provider type (`maxmind`) |
| `spec.failurePolicy` | Behavior on provider failure — `FailOpen` (score 0) or `FailClosed` (high risk) |
| `spec.config.endpoint` | Optional API endpoint override |
| `spec.config.credentialsRef` | Reference to a Secret containing API credentials |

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
