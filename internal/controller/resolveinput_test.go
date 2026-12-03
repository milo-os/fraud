// SPDX-License-Identifier: AGPL-3.0-only
package controller

import (
	"context"
	"errors"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	identityv1alpha1 "go.miloapis.com/milo/pkg/apis/identity/v1alpha1"

	fraudv1alpha1 "go.miloapis.com/fraud/api/v1alpha1"
	"go.miloapis.com/fraud/internal/datasource"
)

const sessionIP = "192.0.2.1"

func TestResolveInput_WaitsForSessionData(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		userAge      time.Duration
		wait         time.Duration
		session      bool
		listFails    bool
		wantRequeue  time.Duration
		wantResolved bool
	}{
		{name: "new user with no sessions", userAge: time.Minute, wait: DefaultFirstSessionWait, wantRequeue: sessionDataRetryDelay},
		{name: "email sign-up that hasn't verified yet", userAge: 30 * time.Minute, wait: DefaultFirstSessionWait, wantRequeue: firstSessionRetryDelay},
		{name: "no sessions past the wait", userAge: 25 * time.Hour, wait: DefaultFirstSessionWait},
		{name: "wait turned off", userAge: 30 * time.Minute},
		{name: "sessions list fails past the recent window", userAge: 30 * time.Minute, wait: DefaultFirstSessionWait, listFails: true},
		{name: "first session landed", userAge: 30 * time.Minute, wait: DefaultFirstSessionWait, session: true, wantResolved: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r := newResolveInputReconciler(t, tt.userAge, tt.wait, tt.session, tt.listFails)
			eval := &fraudv1alpha1.FraudEvaluation{Spec: fraudv1alpha1.FraudEvaluationSpec{
				UserRef: fraudv1alpha1.UserReference{Name: "user-1"},
			}}

			input, requeue := r.resolveInput(context.Background(), eval)

			var gotRequeue time.Duration
			if requeue != nil {
				gotRequeue = requeue.RequeueAfter
			}
			if gotRequeue != tt.wantRequeue {
				t.Errorf("requeue after %v, want %v", gotRequeue, tt.wantRequeue)
			}
			if resolved := input.IPAddress == sessionIP; resolved != tt.wantResolved {
				t.Errorf("IP %q resolved = %v, want %v", input.IPAddress, resolved, tt.wantResolved)
			}
		})
	}
}

func newResolveInputReconciler(
	t *testing.T, userAge, wait time.Duration, withSession, listFails bool,
) *FraudEvaluationReconciler {
	t.Helper()

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		iamv1alpha1.AddToScheme, identityv1alpha1.AddToScheme, fraudv1alpha1.AddToScheme,
	} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}

	objs := []client.Object{&iamv1alpha1.User{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "user-1",
			CreationTimestamp: metav1.NewTime(time.Now().Add(-userAge)),
		},
		Spec: iamv1alpha1.UserSpec{Email: "jane@example.com"},
	}}
	if withSession {
		objs = append(objs, &identityv1alpha1.Session{
			ObjectMeta: metav1.ObjectMeta{Name: "s"},
			Status: identityv1alpha1.SessionStatus{
				UserUID:   "user-1",
				IP:        sessionIP,
				CreatedAt: metav1.Now(),
			},
		})
	}

	builder := fake.NewClientBuilder().
		WithScheme(scheme).
		WithObjects(objs...).
		WithIndex(&identityv1alpha1.Session{}, "status.userUID", func(o client.Object) []string {
			return []string{o.(*identityv1alpha1.Session).Status.UserUID}
		})
	if listFails {
		builder = builder.WithInterceptorFuncs(interceptor.Funcs{
			List: func(context.Context, client.WithWatch, client.ObjectList, ...client.ListOption) error {
				return errors.New("sessions API unavailable")
			},
		})
	}
	c := builder.Build()

	return &FraudEvaluationReconciler{
		Client:           c,
		Scheme:           scheme,
		Resolver:         datasource.NewResolver(c),
		FirstSessionWait: wait,
	}
}
