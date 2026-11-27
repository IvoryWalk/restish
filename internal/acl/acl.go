// Package acl implements per-user command visibility and request enforcement
// for the Restish CLI using a role → permission-point model.
//
// The model has three layers:
//
//	command  → perm        (static, from the OpenAPI x-perm extension)
//	role     → perms       (shared policy catalog, TTL-refreshed)
//	subject  → roles       (per-user, fetched per invocation)
//
// The client joins them: a command is visible/executable iff its perm is in the
// union of the subject's roles' perms. This package is a leaf package: it
// imports only the stdlib and the config package, never the CLI.
package acl

import (
	"errors"
	"strings"
	"time"
)

// Fail modes for visibility and enforcement.
const (
	FailOpen   = "open"
	FailClosed = "closed"
	// UnmatchedURLsAllow keeps raw URLs that do not resolve to any registered
	// API callable. UnmatchedURLsDeny rejects them while the ACL is enabled.
	UnmatchedURLsAllow = "allow"
	UnmatchedURLsDeny  = "deny"
)

// Capability names understood by the management gate.
const (
	CapManageAPIs = "manage_apis"
	CapAdmin      = "admin"
)

// ErrUnavailable is returned when the ACL result cannot be obtained and no
// usable cached result exists.
var ErrUnavailable = errors.New("ACL result unavailable")

// Capabilities describes management privileges granted to a subject.
type Capabilities struct {
	ManageAPIs bool `json:"manage_apis"`
	Admin      bool `json:"admin"`
	Write      bool `json:"write"`
}

// Has reports whether the subject has the named capability.
func (c Capabilities) Has(name string) bool {
	switch name {
	case CapManageAPIs:
		return c.ManageAPIs
	case CapAdmin:
		return c.Admin
	default:
		return false
	}
}

// Policy is the shared role → permission-point catalog.
type Policy struct {
	Revision  string                     `json:"-"`
	RolePerms map[string]map[string]bool `json:"-"`
	FetchedAt time.Time                  `json:"-"`
	ExpiresAt time.Time                  `json:"-"`
}

// Subject is the per-user role membership returned by the roles RPC.
type Subject struct {
	Identity     string       `json:"-"`
	Roles        []string     `json:"-"`
	Capabilities Capabilities `json:"-"`
	FetchedAt    time.Time    `json:"-"`
	ExpiresAt    time.Time    `json:"-"`
}

// Resolution is the joined subject + policy with the permission set resolved.
type Resolution struct {
	Subject *Subject `json:"-"`
	Policy  *Policy  `json:"-"`

	// perms is the union of the subject's roles' exact permission points,
	// computed once when the resolution is built.
	perms map[string]bool
	// all is true when a role grants the "*" wildcard.
	all bool
	// prefixes holds wildcard prefixes ending in "*" (the trailing "*" removed),
	// e.g. "trade-cost:*" becomes "trade-cost:" and matches any perm under it.
	prefixes []string
}

// Perms returns the resolved exact permission-point set for the subject.
func (r *Resolution) Perms() map[string]bool {
	if r == nil {
		return nil
	}
	return r.perms
}

// AllowsPerm reports whether the subject is granted the permission point.
// An empty perm is never granted (deny-by-default). It supports "*" (all) and
// prefix wildcards such as "trade-cost:*".
func (r *Resolution) AllowsPerm(perm string) bool {
	if perm == "" || r == nil {
		return false
	}
	if r.all {
		return true
	}
	if r.perms[perm] {
		return true
	}
	for _, p := range r.prefixes {
		if strings.HasPrefix(perm, p) {
			return true
		}
	}
	return false
}

// BuildResolution joins a subject with a policy and resolves the perm set.
func BuildResolution(subject *Subject, policy *Policy) *Resolution {
	r := &Resolution{Subject: subject, Policy: policy}
	if subject != nil && policy != nil {
		r.perms = map[string]bool{}
		for _, role := range subject.Roles {
			for perm := range policy.RolePerms[role] {
				switch {
				case perm == "*":
					r.all = true
				case strings.HasSuffix(perm, "*"):
					r.prefixes = append(r.prefixes, strings.TrimSuffix(perm, "*"))
				default:
					r.perms[perm] = true
				}
			}
		}
	}
	return r
}
