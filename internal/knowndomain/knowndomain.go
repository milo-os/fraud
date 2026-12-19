// SPDX-License-Identifier: AGPL-3.0-only

// Package knowndomain decides whether a user's email domain is a company
// domain other users already use on the platform.
package knowndomain

import (
	_ "embed"
	"strings"
	"sync"

	"sigs.k8s.io/controller-runtime/pkg/client"

	iamv1alpha1 "go.miloapis.com/milo/pkg/apis/iam/v1alpha1"
	resourcemanagerv1alpha1 "go.miloapis.com/milo/pkg/apis/resourcemanager/v1alpha1"
)

// UserEmailDomainField is the field index on Users that holds the lowercased
// domain of spec.email.
const UserEmailDomainField = "spec.emailDomain"

// OrganizationEmailDomainField is the field index on Organizations that holds
// the lowercased domains in spec.emailDomainJoining.domains.
const OrganizationEmailDomainField = "spec.emailDomainJoining.domains"

//go:embed free_email_domains.txt
var freeEmailDomainsFile string

var freeEmailDomains = sync.OnceValue(func() map[string]struct{} {
	domains := make(map[string]struct{}, 40000)
	for line := range strings.Lines(freeEmailDomainsFile) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		domains[line] = struct{}{}
	}

	return domains
})

// Domain returns the lowercased domain of an email address, or "" when it has
// none.
func Domain(email string) string {
	at := strings.LastIndex(email, "@")
	if at < 0 {
		return ""
	}

	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(email[at+1:])), ".")
}

// IsFreeEmail reports whether domain belongs to a free email provider, such as
// gmail.com, that anyone can sign up to.
func IsFreeEmail(domain string) bool {
	_, ok := freeEmailDomains()[domain]

	return ok
}

// IndexUserEmailDomain is the IndexerFunc for UserEmailDomainField.
func IndexUserEmailDomain(obj client.Object) []string {
	user, ok := obj.(*iamv1alpha1.User)
	if !ok {
		return nil
	}
	if d := Domain(user.Spec.Email); d != "" {
		return []string{d}
	}

	return nil
}

// IndexOrganizationEmailDomain is the IndexerFunc for
// OrganizationEmailDomainField.
func IndexOrganizationEmailDomain(obj client.Object) []string {
	org, ok := obj.(*resourcemanagerv1alpha1.Organization)
	if !ok || org.Spec.EmailDomainJoining == nil {
		return nil
	}

	var domains []string
	for _, d := range org.Spec.EmailDomainJoining.Domains {
		if d = Domain("@" + d); d != "" {
			domains = append(domains, d)
		}
	}

	return domains
}

// Vouches reports whether user counts towards their email domain being known:
// an active user with a verified email address and approved platform access,
// who isn't being deleted. A User being deleted can still have approved access
// and an active state until it's gone, so it must not count.
func Vouches(user *iamv1alpha1.User) bool {
	return user.DeletionTimestamp == nil &&
		user.Status.PlatformAccess == iamv1alpha1.PlatformAccessStateApproved &&
		user.Status.EmailVerification == iamv1alpha1.EmailVerificationStateVerified &&
		user.Status.State != iamv1alpha1.UserStateInactive
}
