// Package acl implements per-user API/operation visibility and request
// enforcement for the Restish CLI. It is a leaf package: it imports only the
// stdlib and the config package, never the CLI, so it stays unit-testable.
package acl

import (
	"errors"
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

// Visibility is the resolved per-user command/operation surface.
type Visibility struct {
	Identity     string                     `json:"-"`
	APIs         map[string]bool            `json:"-"`
	Operations   map[string]map[string]bool `json:"-"`
	Capabilities Capabilities               `json:"-"`
	Revision     string                     `json:"-"`
	ExpiresAt    time.Time                  `json:"-"`
	FetchedAt    time.Time                  `json:"-"`
}

// AllowsAPI reports whether the named API is visible to the subject.
func (v *Visibility) AllowsAPI(name string) bool {
	if v == nil {
		return true
	}
	if len(v.APIs) == 0 {
		return true
	}
	return v.APIs[name]
}

// AllowsOperation reports whether the operation is visible to the subject.
// An API that is not visible implies none of its operations are visible.
func (v *Visibility) AllowsOperation(api, op string) bool {
	if v == nil {
		return true
	}
	if len(v.APIs) > 0 && !v.APIs[api] {
		return false
	}
	ops := v.Operations[api]
	if len(ops) == 0 {
		return true
	}
	return ops[op]
}

// Empty reports whether the result carries no data at all.
func (v *Visibility) Empty() bool {
	return v == nil || (len(v.APIs) == 0 && len(v.Operations) == 0)
}
