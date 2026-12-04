// SPDX-License-Identifier: AGPL-3.0-only
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// SecretReference contains the information needed to locate a Secret containing
// provider credentials.
type SecretReference struct {
	// name is the name of the Secret resource.
	// +required
	Name string `json:"name"`

	// namespace is the namespace of the Secret resource.
	// If omitted, defaults to the namespace of the FraudProvider (for namespaced
	// lookups) or the controller's configured namespace for cluster-scoped resources.
	// +optional
	Namespace string `json:"namespace,omitempty"`

	// accountIDKey is the key within the Secret data that contains the account ID.
	// +optional
	// +kubebuilder:default="accountID"
	AccountIDKey string `json:"accountIDKey,omitempty"`

	// licenseKeyKey is the key within the Secret data that contains the license key.
	// +optional
	// +kubebuilder:default="licenseKey"
	LicenseKeyKey string `json:"licenseKeyKey,omitempty"`
}

// FraudProviderConfig holds provider-specific configuration.
type FraudProviderConfig struct {
	// endpoint is an optional API endpoint URL override. Useful for testing
	// against mock servers or on-premise deployments.
	// +optional
	Endpoint string `json:"endpoint,omitempty"`

	// credentialsRef is a reference to a Secret containing the API credentials
	// required by the provider. Either credentialsRef or credentialsPath must
	// be specified.
	// +optional
	CredentialsRef SecretReference `json:"credentialsRef,omitempty"`

	// credentialsPath is the directory path where credential files are mounted.
	// The controller reads accountID and licenseKey files from this path.
	// Either credentialsRef or credentialsPath must be specified.
	// +optional
	CredentialsPath string `json:"credentialsPath,omitempty"`

	// signals raise the provider's score when specific risk signals in its
	// response fire, for signals the provider's own score underweights. The
	// provider's score becomes the highest of its own score and the score of
	// every signal rule that fires. With no rules, the provider's own score is
	// used unchanged.
	// +optional
	// +listType=map
	// +listMapKey=signal
	// +kubebuilder:validation:MaxItems=20
	Signals []SignalRule `json:"signals,omitempty"`

	// recaptcha configures a provider of type recaptcha.
	// +optional
	Recaptcha *RecaptchaConfig `json:"recaptcha,omitempty"`
}

// RecaptchaConfig sets how a recaptcha provider turns the reCAPTCHA v3 score
// auth-ui verified at sign-up (0.0 likely bot, 1.0 likely human) into a
// fraud score (0 to 100 risk). A missing or invalid token is recorded as a
// reCAPTCHA score of 0.
type RecaptchaConfig struct {
	// bands map low reCAPTCHA scores to fraud scores. The provider reports
	// the highest score of every band the user's reCAPTCHA score falls
	// into, or 0 when it falls into none.
	// +optional
	// +listType=atomic
	// +kubebuilder:validation:MaxItems=10
	Bands []RecaptchaBand `json:"bands,omitempty"`

	// missingScore is the fraud score reported when no reCAPTCHA score was
	// recorded for the user, for example when reCAPTCHA isn't configured or
	// Google couldn't be reached.
	// +optional
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=100
	MissingScore int `json:"missingScore,omitempty"`
}

// RecaptchaBand maps reCAPTCHA scores below a cut-off to a fraud score.
type RecaptchaBand struct {
	// below is the reCAPTCHA score, times 100, under which the band applies:
	// 50 matches scores under 0.5.
	// +required
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100
	Below int `json:"below"`

	// score is the fraud score the band reports. Pick it against the
	// FraudPolicy thresholds, as for signal rules.
	// +required
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=100
	Score int `json:"score"`
}

// Signal names a risk signal a provider can report.
//
// For maxmind, these read the minFraud Factors or Insights response:
//   - AnonymousIP: ip_address.anonymizer.is_anonymous
//   - AnonymousVPN: ip_address.anonymizer.is_anonymous_vpn
//   - HostingProvider: ip_address.anonymizer.is_hosting_provider
//   - PublicProxy: ip_address.anonymizer.is_public_proxy
//   - ResidentialProxy: ip_address.anonymizer.is_residential_proxy
//   - TorExitNode: ip_address.anonymizer.is_tor_exit_node
//   - DisposableEmail: email.is_disposable
//   - HighRiskEmail: email.is_high_risk
//
// +kubebuilder:validation:Enum=AnonymousIP;AnonymousVPN;HostingProvider;PublicProxy;ResidentialProxy;TorExitNode;DisposableEmail;HighRiskEmail
type Signal string

const (
	SignalAnonymousIP      Signal = "AnonymousIP"
	SignalAnonymousVPN     Signal = "AnonymousVPN"
	SignalHostingProvider  Signal = "HostingProvider"
	SignalPublicProxy      Signal = "PublicProxy"
	SignalResidentialProxy Signal = "ResidentialProxy"
	SignalTorExitNode      Signal = "TorExitNode"
	SignalDisposableEmail  Signal = "DisposableEmail"
	SignalHighRiskEmail    Signal = "HighRiskEmail"
)

// SignalRule sets the score a provider reports when a risk signal fires.
type SignalRule struct {
	// signal is the risk signal this rule applies to.
	// +required
	Signal Signal `json:"signal"`

	// score is the lowest score the provider reports when the signal fires.
	// Pick it against the FraudPolicy thresholds: a score at or above the
	// REVIEW threshold holds the user for review, and one at or above the
	// DEACTIVATE threshold rejects them.
	// +required
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=100
	Score int `json:"score"`

	// minConfidence is the lowest confidence, from 1 to 100, at which the
	// signal counts. For maxmind, only two signals carry a confidence:
	// AnonymousVPN (ip_address.anonymizer.confidence) and ResidentialProxy
	// (ip_address.anonymizer.residential.confidence). Any other signal, or a
	// ResidentialProxy flag without a residential object, has no confidence
	// and never satisfies a rule that sets this. Unset counts the signal at
	// any confidence.
	// +optional
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=100
	MinConfidence int `json:"minConfidence,omitempty"`
}

// FraudProviderSpec defines the desired state of FraudProvider.
type FraudProviderSpec struct {
	// type is the fraud detection provider type: "maxmind" for MaxMind
	// minFraud, or "recaptcha" for the reCAPTCHA score auth-ui verified at
	// sign-up.
	// +required
	// +kubebuilder:validation:Enum=maxmind;recaptcha
	Type string `json:"type"`

	// config holds provider-specific configuration such as endpoint and credentials.
	// +required
	Config FraudProviderConfig `json:"config"`

	// failurePolicy determines the behavior when the provider is unreachable or
	// returns an error. FailOpen allows the request to proceed without a score;
	// FailClosed treats the failure as a high-risk signal.
	// +optional
	// +kubebuilder:default="FailOpen"
	// +kubebuilder:validation:Enum=FailOpen;FailClosed
	FailurePolicy string `json:"failurePolicy,omitempty"`
}

// FraudProviderStatus defines the observed state of FraudProvider.
type FraudProviderStatus struct {
	// conditions represent the current state of the FraudProvider resource.
	//
	// Standard condition types include:
	// - "Available": the provider is reachable and returning valid responses
	// - "Degraded": the provider is experiencing errors or elevated latency
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// lastSuccessfulCall is the timestamp of the most recent successful API call
	// to this provider.
	// +optional
	LastSuccessfulCall *metav1.Time `json:"lastSuccessfulCall,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:metadata:annotations="discovery.miloapis.com/parent-contexts=Platform"

// FraudProvider is the Schema for the fraudproviders API.
// It represents a fraud detection provider backend (e.g. MaxMind minFraud).
type FraudProvider struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata.
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty,omitzero"`

	// spec defines the desired state of FraudProvider.
	// +required
	Spec FraudProviderSpec `json:"spec"`

	// status defines the observed state of FraudProvider.
	// +optional
	Status FraudProviderStatus `json:"status,omitempty,omitzero"`
}

// +kubebuilder:object:root=true

// FraudProviderList contains a list of FraudProvider.
type FraudProviderList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []FraudProvider `json:"items"`
}

func init() {
	registerTypes(&FraudProvider{}, &FraudProviderList{})
}
