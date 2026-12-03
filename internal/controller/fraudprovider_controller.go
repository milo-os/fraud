// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	fraudv1alpha1 "go.miloapis.com/fraud/api/v1alpha1"
	"go.miloapis.com/fraud/internal/provider"
	"go.miloapis.com/fraud/internal/provider/maxmind"
	"go.miloapis.com/fraud/internal/provider/recaptcha"
)

// providerTypeRecaptcha is the FraudProvider type for the reCAPTCHA score.
const providerTypeRecaptcha = "recaptcha"

// supportedProviderTypes lists the valid provider type values.
var supportedProviderTypes = map[string]bool{
	"maxmind":             true,
	providerTypeRecaptcha: true,
}

// FraudProviderReconciler reconciles a FraudProvider object.
type FraudProviderReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Registry *provider.Registry
}

// +kubebuilder:rbac:groups=fraud.miloapis.com,resources=fraudproviders,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=fraud.miloapis.com,resources=fraudproviders/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=fraud.miloapis.com,resources=fraudproviders/finalizers,verbs=update

// Reconcile validates the FraudProvider resource, bootstraps a provider client
// from its credentials, and registers it in the shared provider registry.
func (r *FraudProviderReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	var fp fraudv1alpha1.FraudProvider
	if err := r.Get(ctx, req.NamespacedName, &fp); err != nil {
		if apierrors.IsNotFound(err) {
			// CR deleted — remove from registry.
			r.Registry.Deregister(req.Name)
			log.Info("provider deregistered", "name", req.Name)

			return ctrl.Result{}, nil
		}

		return ctrl.Result{}, err
	}

	// Validate provider type.
	if !supportedProviderTypes[fp.Spec.Type] {
		return r.setProviderError(ctx, &fp, "UnsupportedType",
			fmt.Sprintf("provider type %q is not supported", fp.Spec.Type))
	}

	impl, reason, message := buildProvider(&fp)
	if reason != "" {
		return r.setProviderError(ctx, &fp, reason, message)
	}

	r.Registry.Register(fp.Name, impl)

	// All checks passed — set Available to true.
	meta.SetStatusCondition(&fp.Status.Conditions, metav1.Condition{
		Type:               "Available",
		Status:             metav1.ConditionTrue,
		Reason:             "ProviderReady",
		Message:            fmt.Sprintf("provider type %q is valid and client initialized", fp.Spec.Type),
		ObservedGeneration: fp.Generation,
	})

	if err := r.Status().Update(ctx, &fp); err != nil {
		return ctrl.Result{}, fmt.Errorf("failed to update status: %w", err)
	}

	log.Info("provider registered", "name", fp.Name, "type", fp.Spec.Type)

	return ctrl.Result{}, nil
}

// buildProvider creates the provider client for a FraudProvider. When it
// can't, it returns the condition reason and message to report instead.
func buildProvider(fp *fraudv1alpha1.FraudProvider) (impl provider.Provider, reason, message string) {
	switch fp.Spec.Type {
	case providerTypeRecaptcha:
		var bands []recaptcha.Band
		missing := 0
		if cfg := fp.Spec.Config.Recaptcha; cfg != nil {
			for _, band := range cfg.Bands {
				bands = append(bands, recaptcha.Band{Below: band.Below, Score: float64(band.Score)})
			}
			missing = cfg.MissingScore
		}

		return recaptcha.New(bands, float64(missing)), "", ""

	case "maxmind":
		accountID, licenseKey, reason, message := loadMaxMindCredentials(fp.Spec.Config.CredentialsPath)
		if reason != "" {
			return nil, reason, message
		}

		rules := make([]maxmind.SignalRule, 0, len(fp.Spec.Config.Signals))
		for _, rule := range fp.Spec.Config.Signals {
			rules = append(rules, maxmind.SignalRule{
				Signal:        string(rule.Signal),
				Score:         float64(rule.Score),
				MinConfidence: rule.MinConfidence,
			})
		}

		return maxmind.NewClient(fp.Spec.Config.Endpoint, accountID, licenseKey, maxmind.WithSignalRules(rules)), "", ""
	}

	// Already validated by the caller, but be defensive.
	return nil, "UnsupportedType", fmt.Sprintf("provider type %q is not supported", fp.Spec.Type)
}

// loadMaxMindCredentials reads the accountID and licenseKey files from the
// credentials directory declared in the FraudProvider spec.
func loadMaxMindCredentials(credPath string) (accountID, licenseKey, reason, message string) {
	if credPath == "" {
		return "", "", "CredentialsNotConfigured", "spec.config.credentialsPath is not set"
	}

	accountIDBytes, err := os.ReadFile(filepath.Join(credPath, "accountID"))
	if err != nil {
		return "", "", "CredentialsReadError", fmt.Sprintf("failed to read accountID from %s: %v", credPath, err)
	}

	licenseKeyBytes, err := os.ReadFile(filepath.Join(credPath, "licenseKey"))
	if err != nil {
		return "", "", "CredentialsReadError", fmt.Sprintf("failed to read licenseKey from %s: %v", credPath, err)
	}

	accountID = strings.TrimSpace(string(accountIDBytes))
	licenseKey = strings.TrimSpace(string(licenseKeyBytes))

	if accountID == "" || licenseKey == "" {
		return "", "", "InvalidCredentials", "credentials are missing accountID and/or licenseKey"
	}

	return accountID, licenseKey, "", ""
}

// setProviderError deregisters the provider and sets a failed condition.
func (r *FraudProviderReconciler) setProviderError(ctx context.Context, fp *fraudv1alpha1.FraudProvider, reason, message string) (ctrl.Result, error) {
	r.Registry.Deregister(fp.Name)

	meta.SetStatusCondition(&fp.Status.Conditions, metav1.Condition{
		Type:               "Available",
		Status:             metav1.ConditionFalse,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: fp.Generation,
	})

	if err := r.Status().Update(ctx, fp); err != nil {
		return ctrl.Result{}, fmt.Errorf("failed to update status: %w", err)
	}

	return ctrl.Result{}, nil
}

// SetupWithManager sets up the controller with the Manager.
func (r *FraudProviderReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&fraudv1alpha1.FraudProvider{}).
		Named("fraudprovider").
		Complete(r)
}
