// SPDX-License-Identifier: AGPL-3.0-only
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// TrustedDomainSpec defines the desired state of TrustedDomain.
type TrustedDomainSpec struct {
	// reason says why staff trust the domain, such as the customer or
	// partner it belongs to.
	// +required
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=1024
	Reason string `json:"reason"`

	// EditHistory records who created and last edited the TrustedDomain.
	EditHistory `json:",inline"`
}

// EditHistory records who created and last edited a TrustedDomain. The fraud
// service's admission webhook sets both fields from the authenticated request
// and ignores any value a client sends.
type EditHistory struct {
	// createdBy is who created the object.
	// +optional
	CreatedBy *Editor `json:"createdBy,omitempty"`

	// lastEditedBy is who last changed the reason. It is unset until the
	// first edit.
	// +optional
	LastEditedBy *Editor `json:"lastEditedBy,omitempty"`
}

// Editor records who made a change and when.
type Editor struct {
	// username is the authenticated username that made the change, such as
	// a staff member's email address, or a service account's name.
	// +required
	// +kubebuilder:validation:MaxLength=512
	Username string `json:"username"`

	// userRef names the Milo User that made the change. It is unset when the
	// change came from something other than a person, such as a service
	// account.
	// +optional
	UserRef *UserReference `json:"userRef,omitempty"`

	// time is when the change was made.
	// +required
	Time metav1.Time `json:"time"`
}

// +kubebuilder:object:root=true
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:metadata:annotations="discovery.miloapis.com/parent-contexts=Platform"
// +kubebuilder:validation:XValidation:rule="self.metadata.name.contains('.')",message="metadata.name must be an email domain, such as example.com"
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.spec.reason`
// +kubebuilder:printcolumn:name="Created By",type=string,JSONPath=`.spec.createdBy.username`
// +kubebuilder:printcolumn:name="Last Edited By",type=string,JSONPath=`.spec.lastEditedBy.username`,priority=1
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// TrustedDomain is the Schema for the trusteddomains API.
//
// It marks an email domain, named by metadata.name (for example
// "example.com"), whose users staff trust. A user with a verified email
// address at a trusted domain has the decision lowered one level: REVIEW
// becomes ACCEPTED, and DEACTIVATE becomes REVIEW, so staff look before a
// trusted user is deactivated. Matching is exact, so example.com doesn't
// cover eng.example.com. Free email providers, such as gmail.com, and a
// policy's knownDomains.excludedDomains are never trusted.
type TrustedDomain struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata. Its name is the trusted email
	// domain, in lowercase.
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty,omitzero"`

	// spec defines the desired state of TrustedDomain.
	// +required
	Spec TrustedDomainSpec `json:"spec"`
}

// +kubebuilder:object:root=true

// TrustedDomainList contains a list of TrustedDomain.
type TrustedDomainList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []TrustedDomain `json:"items"`
}

func init() {
	registerTypes(&TrustedDomain{}, &TrustedDomainList{})
}
