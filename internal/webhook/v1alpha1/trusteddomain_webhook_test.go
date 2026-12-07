// SPDX-License-Identifier: AGPL-3.0-only
package v1alpha1

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admission/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"

	fraudv1alpha1 "go.miloapis.com/fraud/api/v1alpha1"
)

var (
	created = time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	now     = time.Date(2026, 12, 5, 16, 30, 0, 0, time.UTC)

	alice = authenticationv1.UserInfo{Username: "alice@datum.net", UID: "user-alice"}
	flux  = authenticationv1.UserInfo{Username: "system:control@fraud.miloapis.com"}
)

func editorAt(username, userRef string, at time.Time) *fraudv1alpha1.Editor {
	e := &fraudv1alpha1.Editor{Username: username, Time: metav1.NewTime(at)}
	if userRef != "" {
		e.UserRef = &fraudv1alpha1.UserReference{Name: userRef}
	}

	return e
}

func domain(reason string, createdBy, lastEditedBy *fraudv1alpha1.Editor) *fraudv1alpha1.TrustedDomain {
	return &fraudv1alpha1.TrustedDomain{
		ObjectMeta: metav1.ObjectMeta{Name: "unikraft.com"},
		Spec: fraudv1alpha1.TrustedDomainSpec{
			Reason:      reason,
			EditHistory: fraudv1alpha1.EditHistory{CreatedBy: createdBy, LastEditedBy: lastEditedBy},
		},
	}
}

func newEditors(t *testing.T, getFails bool) *Editors {
	t.Helper()

	scheme := runtime.NewScheme()
	if err := iamv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	builder := fake.NewClientBuilder().WithScheme(scheme).WithObjects(
		&iamv1alpha1.User{ObjectMeta: metav1.ObjectMeta{Name: "user-alice"}},
	)
	if getFails {
		builder = builder.WithInterceptorFuncs(interceptor.Funcs{
			Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
				return errors.New("cache unavailable")
			},
		})
	}

	return &Editors{Reader: builder.Build(), Now: func() time.Time { return now }}
}

func TestTrustedDomainEditors(t *testing.T) {
	t.Parallel()

	byAlice := editorAt("alice@datum.net", "user-alice", now)
	original := editorAt("bob@datum.net", "user-bob", created)

	tests := []struct {
		name     string
		op       admissionv1.Operation
		user     authenticationv1.UserInfo
		old      *fraudv1alpha1.TrustedDomain
		incoming *fraudv1alpha1.TrustedDomain
		getFails bool
		want     *fraudv1alpha1.TrustedDomain
		wantErr  bool
	}{
		{
			name:     "create records the staff member",
			op:       admissionv1.Create,
			user:     alice,
			incoming: domain("Unikraft", nil, nil),
			want:     domain("Unikraft", byAlice, nil),
		},
		{
			name:     "create ignores editors the client sent",
			op:       admissionv1.Create,
			user:     alice,
			incoming: domain("Unikraft", editorAt("mallory@datum.net", "", created), editorAt("mallory@datum.net", "", created)),
			want:     domain("Unikraft", byAlice, nil),
		},
		{
			name:     "create by a system identity has no user ref",
			op:       admissionv1.Create,
			user:     flux,
			incoming: domain("Unikraft", nil, nil),
			want:     domain("Unikraft", editorAt("system:control@fraud.miloapis.com", "", now), nil),
		},
		{
			name:     "a UID that isn't a Milo user has no user ref",
			op:       admissionv1.Create,
			user:     authenticationv1.UserInfo{Username: "robot", UID: "not-a-user"},
			incoming: domain("Unikraft", nil, nil),
			want:     domain("Unikraft", editorAt("robot", "", now), nil),
		},
		{
			name:     "editing the reason records the editor and keeps the creator",
			op:       admissionv1.Update,
			user:     alice,
			old:      domain("Unikraft", original, nil),
			incoming: domain("Unikraft, design partner", original, nil),
			want:     domain("Unikraft, design partner", original, byAlice),
		},
		{
			name:     "an update that leaves the reason alone keeps both",
			op:       admissionv1.Update,
			user:     alice,
			old:      domain("Unikraft", original, editorAt("carol@datum.net", "user-carol", created)),
			incoming: domain("Unikraft", original, editorAt("carol@datum.net", "user-carol", created)),
			want:     domain("Unikraft", original, editorAt("carol@datum.net", "user-carol", created)),
		},
		{
			name:     "an update can't rewrite who created or edited it",
			op:       admissionv1.Update,
			user:     alice,
			old:      domain("Unikraft", original, nil),
			incoming: domain("Unikraft", byAlice, byAlice),
			want:     domain("Unikraft", original, nil),
		},
		{
			name:     "an update can't clear who created it",
			op:       admissionv1.Update,
			user:     alice,
			old:      domain("Unikraft", original, nil),
			incoming: domain("Unikraft, renamed", nil, nil),
			want:     domain("Unikraft, renamed", original, byAlice),
		},
		{
			name:     "editing a domain created before the webhook leaves the creator unknown",
			op:       admissionv1.Update,
			user:     alice,
			old:      domain("Unikraft", nil, nil),
			incoming: domain("Unikraft, design partner", nil, nil),
			want:     domain("Unikraft, design partner", nil, byAlice),
		},
		{
			name:     "a failed user lookup rejects the write",
			op:       admissionv1.Create,
			user:     alice,
			incoming: domain("Unikraft", nil, nil),
			getFails: true,
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			req := admission.Request{AdmissionRequest: admissionv1.AdmissionRequest{Operation: tt.op, UserInfo: tt.user}}
			if tt.old != nil {
				raw, err := json.Marshal(tt.old)
				if err != nil {
					t.Fatal(err)
				}
				req.OldObject = runtime.RawExtension{Raw: raw}
			}
			ctx := admission.NewContextWithRequest(context.Background(), req)

			got := tt.incoming.DeepCopy()
			err := newEditors(t, tt.getFails).Default(ctx, got)

			if tt.wantErr {
				if err == nil {
					t.Fatal("want an error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			gotJSON, _ := json.Marshal(got.Spec)
			wantJSON, _ := json.Marshal(tt.want.Spec)
			if string(gotJSON) != string(wantJSON) {
				t.Errorf("spec =\n  %s\nwant\n  %s", gotJSON, wantJSON)
			}
		})
	}
}

// TestTrustedDomainEditors_Handler runs a create through controller-runtime's
// admission handler, as Milo would send it, and checks the patch it returns.
func TestTrustedDomainEditors_Handler(t *testing.T) {
	t.Parallel()

	scheme := runtime.NewScheme()
	if err := fraudv1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}

	raw, err := json.Marshal(map[string]any{
		"apiVersion": "fraud.miloapis.com/v1alpha1",
		"kind":       "TrustedDomain",
		"metadata":   map[string]any{"name": "unikraft.com"},
		"spec": map[string]any{
			"reason":    "Unikraft",
			"createdBy": map[string]any{"username": "mallory@datum.net", "time": "2020-01-01T00:00:00Z"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	resp := admission.WithDefaulter(scheme, newEditors(t, false)).Handle(context.Background(), admission.Request{
		AdmissionRequest: admissionv1.AdmissionRequest{
			Operation: admissionv1.Create,
			UserInfo:  alice,
			Object:    runtime.RawExtension{Raw: raw},
		},
	})

	if !resp.Allowed {
		t.Fatalf("denied: %v", resp.Result)
	}

	patches := map[string]any{}
	for _, p := range resp.Patches {
		patches[p.Path] = p.Value
	}
	want := map[string]any{
		"/spec/createdBy/username": "alice@datum.net",
		"/spec/createdBy/time":     "2026-12-05T16:30:00Z",
		"/spec/createdBy/userRef":  map[string]any{"name": "user-alice"},
	}
	for path, value := range want {
		got, _ := json.Marshal(patches[path])
		wantJSON, _ := json.Marshal(value)
		if string(got) != string(wantJSON) {
			t.Errorf("patch %s = %s, want %s (all patches: %v)", path, got, wantJSON, resp.Patches)
		}
	}
}

func TestTrustedDomainValidator(t *testing.T) {
	t.Parallel()

	tests := []struct {
		domain  string
		wantErr bool
	}{
		{domain: "unikraft.com"},
		{domain: "gmail.com", wantErr: true},
		{domain: "proton.me", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.domain, func(t *testing.T) {
			t.Parallel()

			td := domain("Added to the newsletter group", nil, nil)
			td.Name = tt.domain

			_, err := TrustedDomainValidator{}.ValidateCreate(context.Background(), td)
			if tt.wantErr {
				if !apierrors.IsInvalid(err) {
					t.Fatalf("err = %v, want Invalid", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
		})
	}

	t.Run("existing free email domains can still be edited", func(t *testing.T) {
		t.Parallel()

		old := domain("legacy", nil, nil)
		old.Name = "gmail.com"
		updated := old.DeepCopy()
		updated.Spec.Reason = "legacy, to be removed"

		if _, err := (TrustedDomainValidator{}).ValidateUpdate(context.Background(), old, updated); err != nil {
			t.Fatal(err)
		}
	})
}
