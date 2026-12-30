// SPDX-License-Identifier: AGPL-3.0-only
package v1alpha1

import (
	"context"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	fraudv1alpha1 "go.miloapis.com/fraud/api/v1alpha1"
	"go.miloapis.com/fraud/internal/knowndomain"
)

// +kubebuilder:webhook:path=/mutate-fraud-miloapis-com-v1alpha1-trusteddomain,mutating=true,failurePolicy=fail,sideEffects=None,groups=fraud.miloapis.com,resources=trusteddomains,verbs=create;update,versions=v1alpha1,name=mtrusteddomain.fraud.miloapis.com,admissionReviewVersions=v1,serviceName=fraud-webhook-service,serviceNamespace=fraud-system,servicePort=443

// +kubebuilder:webhook:path=/validate-fraud-miloapis-com-v1alpha1-trusteddomain,mutating=false,failurePolicy=fail,sideEffects=None,groups=fraud.miloapis.com,resources=trusteddomains,verbs=create,versions=v1alpha1,name=vtrusteddomain.fraud.miloapis.com,admissionReviewVersions=v1,serviceName=fraud-webhook-service,serviceNamespace=fraud-system,servicePort=443

// TrustedDomainValidator rejects a new TrustedDomain for a free email
// provider, such as gmail.com. The fraud check never trusts those domains, so
// the object would do nothing while looking like it trusts everyone at
// gmail.com.
type TrustedDomainValidator struct{}

var _ admission.Validator[*fraudv1alpha1.TrustedDomain] = TrustedDomainValidator{}

// ValidateCreate rejects free email domains.
func (TrustedDomainValidator) ValidateCreate(_ context.Context, td *fraudv1alpha1.TrustedDomain) (admission.Warnings, error) {
	if !knowndomain.IsFreeEmail(td.Name) {
		return nil, nil
	}

	return nil, apierrors.NewInvalid(
		fraudv1alpha1.GroupVersion.WithKind("TrustedDomain").GroupKind(),
		td.Name,
		field.ErrorList{field.Invalid(
			field.NewPath("metadata", "name"), td.Name,
			"is a free email provider, which anyone can sign up with, so it can't be trusted",
		)},
	)
}

// ValidateUpdate allows every update, so a TrustedDomain created before this
// check can still be edited or deleted.
func (TrustedDomainValidator) ValidateUpdate(context.Context, *fraudv1alpha1.TrustedDomain, *fraudv1alpha1.TrustedDomain) (admission.Warnings, error) {
	return nil, nil
}

// ValidateDelete allows every delete.
func (TrustedDomainValidator) ValidateDelete(context.Context, *fraudv1alpha1.TrustedDomain) (admission.Warnings, error) {
	return nil, nil
}
