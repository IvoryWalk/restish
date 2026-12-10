package acl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/rest-sh/restish/v2/config"
	"github.com/rest-sh/restish/v2/internal/fileutil"
)

const (
	aclCacheSchema = 1
	subjectKind    = "subject"
	policyKind     = "policy"
)

// Result is the outcome of a Load call.
type Result struct {
	// Res is the joined subject+policy resolution. It may be nil when Err is
	// non-nil.
	Res *Resolution
	// Stale reports that the result was served from at least one expired cache
	// entry.
	Stale bool
	// Err is non-nil only when no usable result (fresh or stale) exists.
	Err error
}

// Loader fetches and caches the per-user roles and the shared role→perm policy.
type Loader struct {
	cfg      config.ACLConfig
	lookup   Resolver
	client   *http.Client
	cacheDir string
	now      func() time.Time

	mu        sync.Mutex
	subjMem   map[string]*subjectCacheEntry
	policyMem *policyCacheEntry
}

type subjectCacheEntry struct {
	s         *Subject
	fetchedAt time.Time
	expiresAt time.Time
	negative  bool
}

type policyCacheEntry struct {
	p         *Policy
	fetchedAt time.Time
	expiresAt time.Time
	negative  bool
}

// NewLoader builds a Loader from an ACL config block. cacheDir is the directory
// used for the on-disk result cache; pass "" to disable disk caching.
func NewLoader(cfg config.ACLConfig, cacheDir string) (*Loader, error) {
	l := &Loader{
		cfg:      cfg,
		lookup:   os.LookupEnv,
		cacheDir: cacheDir,
		now:      time.Now,
		subjMem:  map[string]*subjectCacheEntry{},
	}
	l.client = &http.Client{Timeout: l.requestTimeout()}
	return l, nil
}

// SetLookup overrides the environment resolver (primarily for tests).
func (l *Loader) SetLookup(fn Resolver) { l.lookup = fn }

// SetNow overrides the clock (primarily for tests).
func (l *Loader) SetNow(fn func() time.Time) { l.now = fn }

// SetClient overrides the HTTP client (primarily for tests).
func (l *Loader) SetClient(c *http.Client) { l.client = c }

func (l *Loader) requestTimeout() time.Duration {
	return durationOrDefault(l.cfg.Request.Timeout, 2*time.Second)
}

func (l *Loader) ttl() time.Duration { return durationOrDefault(l.cfg.Cache.TTL, 2*time.Minute) }
func (l *Loader) policyTTL() time.Duration {
	return durationOrDefault(l.cfg.Cache.PolicyTTL, 5*time.Minute)
}
func (l *Loader) negativeTTL() time.Duration {
	return durationOrDefault(l.cfg.Cache.NegativeTTL, 30*time.Second)
}
func (l *Loader) maxStale() time.Duration {
	return durationOrDefault(l.cfg.Cache.MaxStale, 5*time.Minute)
}

// ResolveIdentity resolves the identity template against the environment.
func (l *Loader) ResolveIdentity() (string, error) {
	tmpl := strings.TrimSpace(l.cfg.Identity)
	if tmpl == "" {
		return "", nil
	}
	return Expand(tmpl, l.lookup, "", l.cfg.MissingEnv)
}

// Load returns the joined resolution for identity, consulting the in-memory and
// disk caches for both the subject roles and the shared policy before
// contacting the ACL endpoints.
func (l *Loader) Load(ctx context.Context, identity string) Result {
	subject, subjectStale, subjectErr := l.loadSubject(ctx, identity)
	policy, policyStale, policyErr := l.loadPolicy(ctx)

	if subjectErr != nil || policyErr != nil {
		if subjectErr != nil {
			return Result{Err: fmt.Errorf("%w: subject roles: %v", ErrUnavailable, subjectErr)}
		}
		return Result{Err: fmt.Errorf("%w: policy catalog: %v", ErrUnavailable, policyErr)}
	}

	res := BuildResolution(subject, policy)
	return Result{Res: res, Stale: subjectStale || policyStale}
}

// loadSubject fetches and caches the per-user role membership.
func (l *Loader) loadSubject(ctx context.Context, identity string) (*Subject, bool, error) {
	key := l.subjectCacheKey(identity)
	now := l.now()

	l.mu.Lock()
	mem := l.subjMem[key]
	l.mu.Unlock()
	if mem != nil && now.Before(mem.expiresAt) {
		return mem.s, false, nil
	}
	if l.cacheDir != "" {
		if e, ok := l.loadSubjectDisk(key); ok {
			if now.Before(e.expiresAt) {
				l.storeSubjectMem(key, e)
				return e.s, false, nil
			}
			if now.Before(e.expiresAt.Add(l.maxStale())) {
				l.storeSubjectMem(key, e)
				return e.s, true, nil
			}
		}
	}

	s, expiresAt, err := l.fetchSubject(ctx, identity)
	if err != nil {
		if mem != nil && now.Before(mem.expiresAt.Add(l.maxStale())) {
			return mem.s, true, nil
		}
		if l.cacheDir != "" {
			if e, ok := l.loadSubjectDisk(key); ok && now.Before(e.expiresAt.Add(l.maxStale())) {
				l.storeSubjectMem(key, e)
				return e.s, true, nil
			}
		}
		l.storeSubjectNegative(key, now)
		return nil, false, err
	}

	e := &subjectCacheEntry{s: s, fetchedAt: now, expiresAt: expiresAt}
	l.storeSubjectMem(key, e)
	l.saveSubjectDisk(key, e)
	return s, false, nil
}

// loadPolicy fetches and caches the shared role→perm catalog.
func (l *Loader) loadPolicy(ctx context.Context) (*Policy, bool, error) {
	key := l.policyCacheKey()
	now := l.now()

	if l.policyMem != nil && now.Before(l.policyMem.expiresAt) {
		return l.policyMem.p, false, nil
	}
	if l.cacheDir != "" {
		if e, ok := l.loadPolicyDisk(key); ok {
			if now.Before(e.expiresAt) {
				l.policyMem = e
				return e.p, false, nil
			}
			if now.Before(e.expiresAt.Add(l.maxStale())) {
				l.policyMem = e
				return e.p, true, nil
			}
		}
	}

	p, expiresAt, err := l.fetchPolicy(ctx)
	if err != nil {
		if l.policyMem != nil && now.Before(l.policyMem.expiresAt.Add(l.maxStale())) {
			return l.policyMem.p, true, nil
		}
		if l.cacheDir != "" {
			if e, ok := l.loadPolicyDisk(key); ok && now.Before(e.expiresAt.Add(l.maxStale())) {
				l.policyMem = e
				return e.p, true, nil
			}
		}
		l.policyMem = &policyCacheEntry{fetchedAt: now, expiresAt: now.Add(l.negativeTTL()), negative: true}
		return nil, false, err
	}

	e := &policyCacheEntry{p: p, fetchedAt: now, expiresAt: expiresAt}
	l.policyMem = e
	l.savePolicyDisk(key, e)
	return p, false, nil
}

func (l *Loader) storeSubjectMem(key string, e *subjectCacheEntry) {
	l.mu.Lock()
	l.subjMem[key] = e
	l.mu.Unlock()
}

func (l *Loader) storeSubjectNegative(key string, now time.Time) {
	l.storeSubjectMem(key, &subjectCacheEntry{fetchedAt: now, expiresAt: now.Add(l.negativeTTL()), negative: true})
}

func (l *Loader) cacheKeyBase(kind, endpoint, identity string) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%s|%s|%s|%s", l.cfg.Cache.KeyPrefix, aclCacheSchema, kind, endpoint, identity, l.cfg.Cache.KeySuffix)))
	return hex.EncodeToString(h[:])
}

func (l *Loader) subjectCacheKey(identity string) string {
	return l.cacheKeyBase(subjectKind, l.interpolatedURL(l.cfg.Request.URL, identity), identity)
}

func (l *Loader) policyCacheKey() string {
	return l.cacheKeyBase(policyKind, l.interpolatedURL(l.cfg.Policy.URL, ""), "")
}

// interpolatedURL resolves ${VAR} placeholders in an endpoint URL so the cache
// key reflects the effective (post-interpolation) endpoint rather than the raw
// template. This keeps caches isolated across environments when the endpoint
// is switched via environment variables.
func (l *Loader) interpolatedURL(raw, identity string) string {
	if !strings.Contains(raw, "${") {
		return raw
	}
	if expanded, err := Expand(raw, l.lookup, identity, l.cfg.MissingEnv); err == nil && expanded != "" {
		return expanded
	}
	return raw
}

func (l *Loader) diskPath(kind, key string) string {
	return filepath.Join(l.cacheDir, "acl", kind, key+".json")
}

// ---- subject disk cache ----

type subjectDiskEntry struct {
	Schema       int          `json:"schema"`
	Identity     string       `json:"identity,omitempty"`
	Roles        []string     `json:"roles,omitempty"`
	Capabilities Capabilities `json:"capabilities,omitempty"`
	FetchedAt    time.Time    `json:"fetched_at"`
	ExpiresAt    time.Time    `json:"expires_at"`
	Negative     bool         `json:"negative,omitempty"`
}

func (l *Loader) saveSubjectDisk(key string, e *subjectCacheEntry) {
	if l.cacheDir == "" {
		return
	}
	entry := subjectDiskEntry{Schema: aclCacheSchema, FetchedAt: e.fetchedAt, ExpiresAt: e.expiresAt, Negative: e.negative}
	if e.s != nil {
		entry.Identity = e.s.Identity
		entry.Roles = e.s.Roles
		entry.Capabilities = e.s.Capabilities
	}
	l.writeDisk(subjectKind, key, entry)
}

func (l *Loader) loadSubjectDisk(key string) (*subjectCacheEntry, bool) {
	var entry subjectDiskEntry
	if !l.readDisk(subjectKind, key, &entry) {
		return nil, false
	}
	if entry.Negative {
		return &subjectCacheEntry{fetchedAt: entry.FetchedAt, expiresAt: entry.ExpiresAt, negative: true}, true
	}
	s := &Subject{Identity: entry.Identity, Roles: entry.Roles, Capabilities: entry.Capabilities, FetchedAt: entry.FetchedAt, ExpiresAt: entry.ExpiresAt}
	return &subjectCacheEntry{s: s, fetchedAt: entry.FetchedAt, expiresAt: entry.ExpiresAt}, true
}

// ---- policy disk cache ----

type policyDiskEntry struct {
	Schema    int                 `json:"schema"`
	Revision  string              `json:"revision,omitempty"`
	RolePerms map[string][]string `json:"role_perms,omitempty"`
	FetchedAt time.Time           `json:"fetched_at"`
	ExpiresAt time.Time           `json:"expires_at"`
	Negative  bool                `json:"negative,omitempty"`
}

func (l *Loader) savePolicyDisk(key string, e *policyCacheEntry) {
	if l.cacheDir == "" {
		return
	}
	entry := policyDiskEntry{Schema: aclCacheSchema, FetchedAt: e.fetchedAt, ExpiresAt: e.expiresAt, Negative: e.negative}
	if e.p != nil {
		entry.Revision = e.p.Revision
		entry.RolePerms = make(map[string][]string, len(e.p.RolePerms))
		for role, perms := range e.p.RolePerms {
			entry.RolePerms[role] = sortedPerms(perms)
		}
	}
	l.writeDisk(policyKind, key, entry)
}

func (l *Loader) loadPolicyDisk(key string) (*policyCacheEntry, bool) {
	var entry policyDiskEntry
	if !l.readDisk(policyKind, key, &entry) {
		return nil, false
	}
	if entry.Negative {
		return &policyCacheEntry{fetchedAt: entry.FetchedAt, expiresAt: entry.ExpiresAt, negative: true}, true
	}
	p := &Policy{Revision: entry.Revision, RolePerms: make(map[string]map[string]bool, len(entry.RolePerms)), FetchedAt: entry.FetchedAt, ExpiresAt: entry.ExpiresAt}
	for role, perms := range entry.RolePerms {
		p.RolePerms[role] = setFromKeys(perms)
	}
	return &policyCacheEntry{p: p, fetchedAt: entry.FetchedAt, expiresAt: entry.ExpiresAt}, true
}

func (l *Loader) writeDisk(kind, key string, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		return
	}
	_ = fileutil.AtomicWriteFile(l.diskPath(kind, key), append(data, '\n'), fileutil.AtomicWriteOptions{
		FileMode: 0o600, DirMode: 0o700,
	})
}

func (l *Loader) readDisk(kind, key string, v any) bool {
	data, err := os.ReadFile(l.diskPath(kind, key))
	if err != nil {
		return false
	}
	if err := json.Unmarshal(data, v); err != nil {
		return false
	}
	return true
}

// ---- HTTP fetches ----

type subjectResponse struct {
	Subject      string       `json:"subject"`
	Roles        []string     `json:"roles"`
	Capabilities Capabilities `json:"capabilities"`
	ExpiresAt    string       `json:"expires_at"`
}

type policyResponse struct {
	Revision  string              `json:"revision"`
	Roles     map[string][]string `json:"roles"`
	ExpiresAt string              `json:"expires_at"`
}

func (l *Loader) fetchSubject(ctx context.Context, identity string) (*Subject, time.Time, error) {
	var resp subjectResponse
	expiresAt, err := l.doRequest(ctx, l.cfg.Request, identity, &resp, l.ttl())
	if err != nil {
		return nil, time.Time{}, err
	}
	now := l.now()
	s := &Subject{Identity: identity, Roles: resp.Roles, Capabilities: resp.Capabilities, FetchedAt: now, ExpiresAt: expiresAt}
	return s, expiresAt, nil
}

func (l *Loader) fetchPolicy(ctx context.Context) (*Policy, time.Time, error) {
	var resp policyResponse
	expiresAt, err := l.doRequest(ctx, l.cfg.Policy, "", &resp, l.policyTTL())
	if err != nil {
		return nil, time.Time{}, err
	}
	now := l.now()
	p := &Policy{Revision: resp.Revision, RolePerms: make(map[string]map[string]bool, len(resp.Roles)), FetchedAt: now, ExpiresAt: expiresAt}
	for role, perms := range resp.Roles {
		p.RolePerms[role] = setFromKeys(perms)
	}
	return p, expiresAt, nil
}

// signerInput is the JSON document passed to the signer command on stdin.
type signerInput struct {
	Method   string            `json:"method"`
	URL      string            `json:"url"`
	Path     string            `json:"path"`
	Headers  map[string]string `json:"headers"`
	Body     string            `json:"body"`
	Identity string            `json:"identity"`
}

// signerOutput is the JSON document read from the signer command on stdout.
// A nil header value removes that header from the outgoing request.
type signerOutput struct {
	Headers map[string]*string `json:"headers"`
}

// runSigner invokes the configured external command to compute dynamic headers.
// It returns a map of header name to value; a nil value means "delete this
// header". Errors are returned to the caller so fail-open/fail-closed can be
// decided by the visibility/enforcement policy.
func (l *Loader) runSigner(ctx context.Context, in signerInput) (map[string]*string, error) {
	sc := l.cfg.Signer
	if strings.TrimSpace(sc.Command) == "" {
		return nil, nil
	}
	input, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("signer: marshal input: %w", err)
	}
	signerCtx := ctx
	if d := durationOrDefault(sc.Timeout, 2*time.Second); d > 0 {
		var cancel context.CancelFunc
		signerCtx, cancel = context.WithTimeout(ctx, d)
		defer cancel()
	}
	cmd := exec.CommandContext(signerCtx, sc.Command, sc.Args...)
	cmd.Stdin = bytes.NewReader(input)
	// Inherit the process environment so the signer can read AK/SK from env.
	cmd.Env = os.Environ()
	for k, v := range sc.Env {
		ev, err := Expand(v, l.lookup, in.Identity, l.cfg.MissingEnv)
		if err != nil {
			return nil, fmt.Errorf("signer env %q: %w", k, err)
		}
		cmd.Env = append(cmd.Env, k+"="+ev)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("signer command %q: %w (%s)", sc.Command, err, strings.TrimSpace(stderr.String()))
	}
	var out signerOutput
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		return nil, fmt.Errorf("signer: decode output %q: %w", strings.TrimSpace(stdout.String()), err)
	}
	return out.Headers, nil
}

// doRequest builds and executes one ACL endpoint request, interpolating env
// placeholders, and decodes the JSON response into out.
func (l *Loader) doRequest(ctx context.Context, reqCfg config.ACLRequestConfig, identity string, out any, defaultTTL time.Duration) (time.Time, error) {
	rawURL, err := Expand(reqCfg.URL, l.lookup, identity, l.cfg.MissingEnv)
	if err != nil {
		return time.Time{}, err
	}
	method := strings.ToUpper(strings.TrimSpace(reqCfg.Method))
	if method == "" {
		method = defaultMethod(reqCfg)
	}
	bodyBytes, contentType, err := l.buildBody(reqCfg, identity)
	if err != nil {
		return time.Time{}, err
	}
	var bodyReader io.Reader
	if bodyBytes != nil {
		bodyReader = bytes.NewReader(bodyBytes)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return time.Time{}, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	// Common headers first, endpoint headers override by name.
	allHeaders := make(map[string]string, len(l.cfg.Headers)+len(reqCfg.Headers))
	for k, v := range l.cfg.Headers {
		allHeaders[k] = v
	}
	for k, v := range reqCfg.Headers {
		allHeaders[k] = v
	}
	for k, v := range allHeaders {
		ev, err := Expand(v, l.lookup, identity, l.cfg.MissingEnv)
		if err != nil {
			return time.Time{}, err
		}
		if ev == "" && l.cfg.ACLOmitEmpty() {
			continue
		}
		req.Header.Set(k, ev)
	}
	q := req.URL.Query()
	for k, v := range reqCfg.Query {
		ev, err := Expand(v, l.lookup, identity, l.cfg.MissingEnv)
		if err != nil {
			return time.Time{}, err
		}
		if ev == "" && l.cfg.ACLOmitEmpty() {
			continue
		}
		q.Set(k, ev)
	}
	req.URL.RawQuery = q.Encode()

	// Dynamic signer runs after all static headers/query are in place so it can
	// sign the exact outgoing request. It overrides common and endpoint headers.
	// A built-in algorithm (e.g. "aksk-zeta") takes precedence over an external
	// command, so the signature algorithm ships inside the binary and needs no
	// sidecar script in the sandbox.
	if strings.TrimSpace(l.cfg.Signer.Algorithm) != "" || strings.TrimSpace(l.cfg.Signer.Command) != "" {
		hdr := make(map[string]string, len(req.Header))
		for k := range req.Header {
			hdr[k] = req.Header.Get(k)
		}
		bodyStr := ""
		if bodyBytes != nil {
			bodyStr = string(bodyBytes)
		}
		in := signerInput{
			Method:   method,
			URL:      req.URL.String(),
			Path:     req.URL.Path,
			Headers:  hdr,
			Body:     bodyStr,
			Identity: identity,
		}
		var updates map[string]*string
		var err error
		if strings.TrimSpace(l.cfg.Signer.Algorithm) != "" {
			updates, err = l.runBuiltinSigner(in)
		} else {
			updates, err = l.runSigner(ctx, in)
		}
		if err != nil {
			return time.Time{}, err
		}
		for k, v := range updates {
			if v == nil {
				req.Header.Del(k)
			} else {
				req.Header.Set(k, *v)
			}
		}
	}

	resp, err := l.client.Do(req)
	if err != nil {
		return time.Time{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return time.Time{}, fmt.Errorf("ACL endpoint returned %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return time.Time{}, fmt.Errorf("decode ACL response: %w", err)
	}

	now := l.now()
	expiresAt := now.Add(defaultTTL)
	if raw := aclResponseExpiresAt(out); raw != "" {
		if t, err := time.Parse(time.RFC3339, raw); err == nil && t.After(now) {
			expiresAt = t
		}
	}
	return expiresAt, nil
}

func aclResponseExpiresAt(out any) string {
	switch v := out.(type) {
	case *subjectResponse:
		return v.ExpiresAt
	case *policyResponse:
		return v.ExpiresAt
	default:
		return ""
	}
}

func (l *Loader) buildBody(reqCfg config.ACLRequestConfig, identity string) ([]byte, string, error) {
	if len(reqCfg.Body) == 0 {
		return nil, "", nil
	}
	body, err := ExpandValue(reqCfg.Body, l.lookup, identity, l.cfg.MissingEnv)
	if err != nil {
		return nil, "", err
	}
	ct := reqCfg.ContentType
	if ct == "" {
		ct = "application/json"
	}
	data, err := json.Marshal(body)
	if err != nil {
		return nil, "", fmt.Errorf("marshal ACL body: %w", err)
	}
	return data, ct, nil
}

func defaultMethod(reqCfg config.ACLRequestConfig) string {
	if len(reqCfg.Body) > 0 {
		return "POST"
	}
	return "GET"
}

func durationOrDefault(raw string, def time.Duration) time.Duration {
	if strings.TrimSpace(raw) == "" {
		return def
	}
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil || d <= 0 {
		return def
	}
	return d
}

func setFromKeys(keys []string) map[string]bool {
	if len(keys) == 0 {
		return nil
	}
	out := make(map[string]bool, len(keys))
	for _, k := range keys {
		if k != "" {
			out[k] = true
		}
	}
	return out
}

func sortedPerms(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
