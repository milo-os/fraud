// SPDX-License-Identifier: AGPL-3.0-only

// Package v1alpha1 holds the admission webhooks for fraud.miloapis.com/v1alpha1.
package v1alpha1

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	admissionv1 "k8s.io/api/admission/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"

	fraudv1alpha1 "go.miloapis.com/fraud/api/v1alpha1"
)

// Editors records who created and last edited a TrustedDomain, in
// spec.createdBy and spec.lastEditedBy, from the authenticated user on the
// admission request. Clients can't set or change
// either field themselves: on create both are overwritten, and on update both
// are kept from the stored object unless the reason changed, which stamps
// lastEditedBy.
type Editors struct {
	// Reader looks up the Milo User behind the request.
	Reader client.Reader

	// Now returns the current time. Nil uses time.Now.
	Now func() time.Time
}

// SetupWithManager registers the TrustedDomain webhooks with the manager's
// webhook server.
func (e *Editors) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewWebhookManagedBy(mgr, &fraudv1alpha1.TrustedDomain{}).
		WithDefaulter(e).
		WithValidator(TrustedDomainValidator{}).
		Complete()
}

var _ admission.Defaulter[*fraudv1alpha1.TrustedDomain] = &Editors{}

// Default stamps spec.createdBy and spec.lastEditedBy from the admission
// request in ctx.
func (e *Editors) Default(ctx context.Context, td *fraudv1alpha1.TrustedDomain) error {
	req, err := admission.RequestFromContext(ctx)
	if err != nil {
		return apierrors.NewInternalError(fmt.Errorf("failed to read the admission request: %w", err))
	}

	editor, err := e.editor(ctx, req.UserInfo)
	if err != nil {
		return err
	}

	switch req.Operation {
	case admissionv1.Create:
		td.Spec.EditHistory = fraudv1alpha1.EditHistory{CreatedBy: editor}
	case admissionv1.Update:
		var old fraudv1alpha1.TrustedDomain
		if err := json.Unmarshal(req.OldObject.Raw, &old); err != nil {
			return apierrors.NewBadRequest(fmt.Sprintf("failed to decode the stored TrustedDomain: %v", err))
		}

		td.Spec.EditHistory = old.Spec.EditHistory
		if td.Spec.Reason != old.Spec.Reason {
			td.Spec.LastEditedBy = editor
		}
	}

	return nil
}

// editor builds the Editor for the request's user. userRef is set only when
// the request's UID names a Milo User, which it does for people signed in to
// Datum; service accounts and system identities get just their username.
func (e *Editors) editor(ctx context.Context, info authenticationv1.UserInfo) (*fraudv1alpha1.Editor, error) {
	now := time.Now
	if e.Now != nil {
		now = e.Now
	}

	editor := &fraudv1alpha1.Editor{
		Username: info.Username,
		Time:     metav1.NewTime(now().UTC().Truncate(time.Second)),
	}

	if info.UID == "" {
		return editor, nil
	}

	var user iamv1alpha1.User
	switch err := e.Reader.Get(ctx, client.ObjectKey{Name: info.UID}, &user); {
	case err == nil:
		editor.UserRef = &fraudv1alpha1.UserReference{Name: user.Name}
	case apierrors.IsNotFound(err):
		logf.FromContext(ctx).V(1).Info("request isn't from a Milo user", "username", info.Username)
	default:
		return nil, apierrors.NewInternalError(fmt.Errorf("failed to look up user %q: %w", info.UID, err))
	}

	return editor, nil
}
