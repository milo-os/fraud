// SPDX-License-Identifier: AGPL-3.0-only
package knowndomain

import (
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	resourcemanagerv1alpha1 "go.miloapis.com/milo/pkg/apis/resourcemanager/v1alpha1"
)

func TestDomain(t *testing.T) {
	t.Parallel()

	for email, want := range map[string]string{
		"abdallah@unikraft.com":    "unikraft.com",
		"Abdallah@Unikraft.COM":    "unikraft.com",
		" a@unikraft.com. ":        "unikraft.com",
		"odd\"@\"name@example.com": "example.com",
		"no-at-sign":               "",
		"":                         "",
	} {
		if got := Domain(email); got != want {
			t.Errorf("Domain(%q) = %q, want %q", email, got, want)
		}
	}
}

func TestIsFreeEmail(t *testing.T) {
	t.Parallel()

	for _, d := range []string{"gmail.com", "outlook.com", "proton.me", "icloud.com", "qq.com", "gmx.de", "yandex.ru"} {
		if !IsFreeEmail(d) {
			t.Errorf("IsFreeEmail(%q) = false, want true", d)
		}
	}
	for _, d := range []string{"unikraft.com", "datum.net", ""} {
		if IsFreeEmail(d) {
			t.Errorf("IsFreeEmail(%q) = true, want false", d)
		}
	}
}

func TestIndexOrganizationEmailDomain(t *testing.T) {
	t.Parallel()

	org := &resourcemanagerv1alpha1.Organization{Spec: resourcemanagerv1alpha1.OrganizationSpec{
		EmailDomainJoining: &resourcemanagerv1alpha1.OrganizationEmailDomainJoining{Domains: []string{"Unikraft.com.", "unikraft.io", ""}},
	}}
	if got, want := IndexOrganizationEmailDomain(org), []string{"unikraft.com", "unikraft.io"}; !slices.Equal(got, want) {
		t.Errorf("IndexOrganizationEmailDomain() = %v, want %v", got, want)
	}
	if got := IndexOrganizationEmailDomain(&resourcemanagerv1alpha1.Organization{}); got != nil {
		t.Errorf("IndexOrganizationEmailDomain() without joining = %v, want nil", got)
	}
}

func TestVouches(t *testing.T) {
	t.Parallel()

	approved := func() *iamv1alpha1.User {
		return &iamv1alpha1.User{Status: iamv1alpha1.UserStatus{
			PlatformAccess:    iamv1alpha1.PlatformAccessStateApproved,
			EmailVerification: iamv1alpha1.EmailVerificationStateVerified,
			State:             iamv1alpha1.UserStateActive,
		}}
	}

	if !Vouches(approved()) {
		t.Error("an approved, verified, active user doesn't vouch")
	}

	deleting := approved()
	now := metav1.Now()
	deleting.DeletionTimestamp = &now
	if Vouches(deleting) {
		t.Error("a user being deleted vouches")
	}
}
