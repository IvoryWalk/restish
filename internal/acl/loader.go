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
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/rest-sh/restish/v2/config"
	"github.com/rest-sh/restish/v2/internal/fileutil"
)

const aclCacheSchema = 1

// Result is the outcome of a Load call.
type Result struct {
	// V is the visibility data. It may be nil when Err is non-nil.
	V *Visibility
	// Stale reports that V was served from an expired cache entry.
	Stale bool
	// Err is non-nil only when no usable result (fresh or stale) exists.
	Err error
}

// Loader fetches and caches per-user visibility results.
type Loader struct {
	cfg      config.ACLConfig
	lookup   Resolver
	client   *http.Client
	cacheDir string
	now      func() time.Time

	mu  sync.Mutex
	mem map[string]*cacheEntry
}

type cacheEntry struct {
	v         *Visibility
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
		mem:      map[string]*cacheEntry{},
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

func (l *Loader) ttl() time.Duration { return durationOrDefault(l.cfg.Cache.TTL, 60*time.Second) }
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

// Load returns the visibility for identity, consulting the in-memory and disk
// caches before contacting the ACL RPC endpoint.
func (l *Loader) Load(ctx context.Context, identity string) Result {
	key := l.cacheKey(identity)
	now := l.now()

	if e := l.mem[key]; e != nil {
		if now.Before(e.expiresAt) {
			return Result{V: e.v, Stale: false}
		}
		// Expired in-memory entry is still usable as stale.
	}

	if l.cacheDir != "" {
		if e, ok := l.loadDisk(key, identity); ok {
			if now.Before(e.expiresAt) {
				l.mem[key] = e
				return Result{V: e.v, Stale: false}
			}
			if now.Before(e.expiresAt.Add(l.maxStale())) {
				l.mem[key] = e
				return Result{V: e.v, Stale: true}
			}
		}
	}

	v, expiresAt, err := l.fetch(ctx, identity)
	if err != nil {
		if e := l.mem[key]; e != nil && now.Before(e.expiresAt.Add(l.maxStale())) {
			return Result{V: e.v, Stale: true}
		}
		if l.cacheDir != "" {
			if e, ok := l.loadDisk(key, identity); ok && now.Before(e.expiresAt.Add(l.maxStale())) {
				l.mem[key] = e
				return Result{V: e.v, Stale: true}
			}
		}
		l.storeNegative(key, identity, now)
		return Result{Err: fmt.Errorf("%w: %v", ErrUnavailable, err)}
	}

	e := &cacheEntry{v: v, fetchedAt: now, expiresAt: expiresAt}
	l.mem[key] = e
	l.saveDisk(key, identity, e, now)
	return Result{V: v, Stale: false}
}

func (l *Loader) storeNegative(key, identity string, now time.Time) {
	e := &cacheEntry{fetchedAt: now, expiresAt: now.Add(l.negativeTTL()), negative: true}
	l.mem[key] = e
	if l.cacheDir != "" {
		l.saveDisk(key, identity, e, now)
	}
}

func (l *Loader) cacheKey(identity string) string {
	endpoint := l.cfg.Request.URL
	h := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%s|%s|%s", l.cfg.Cache.KeyPrefix, aclCacheSchema, endpoint, identity, l.cfg.Cache.KeySuffix)))
	return hex.EncodeToString(h[:])
}

func (l *Loader) diskPath(key string) string {
	return filepath.Join(l.cacheDir, "acl", key+".json")
}

type diskEntry struct {
	Schema       int                 `json:"schema"`
	Identity     string              `json:"identity,omitempty"`
	Revision     string              `json:"revision,omitempty"`
	FetchedAt    time.Time           `json:"fetched_at"`
	ExpiresAt    time.Time           `json:"expires_at"`
	Negative     bool                `json:"negative,omitempty"`
	APIs         []string            `json:"apis,omitempty"`
	Operations   map[string][]string `json:"operations,omitempty"`
	Capabilities Capabilities        `json:"capabilities,omitempty"`
}

func (l *Loader) saveDisk(key, identity string, e *cacheEntry, now time.Time) {
	if l.cacheDir == "" {
		return
	}
	entry := diskEntry{
		Schema:    aclCacheSchema,
		Identity:  identity,
		Negative:  e.negative,
		FetchedAt: e.fetchedAt,
		ExpiresAt: e.expiresAt,
	}
	if e.v != nil {
		entry.Revision = e.v.Revision
		entry.APIs = sortedKeys(e.v.APIs)
		entry.Operations = make(map[string][]string, len(e.v.Operations))
		for api, ops := range e.v.Operations {
			entry.Operations[api] = sortedKeys(ops)
		}
		entry.Capabilities = e.v.Capabilities
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	_ = fileutil.AtomicWriteFile(l.diskPath(key), append(data, '\n'), fileutil.AtomicWriteOptions{
		FileMode: 0o600, DirMode: 0o700,
	})
}

func (l *Loader) loadDisk(key, identity string) (*cacheEntry, bool) {
	data, err := os.ReadFile(l.diskPath(key))
	if err != nil {
		return nil, false
	}
	var entry diskEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		return nil, false
	}
	if entry.Schema > aclCacheSchema {
		return nil, false
	}
	if entry.Negative {
		return &cacheEntry{fetchedAt: entry.FetchedAt, expiresAt: entry.ExpiresAt, negative: true}, true
	}
	v := &Visibility{
		Identity:     entry.Identity,
		APIs:         setFromKeys(entry.APIs),
		Operations:   make(map[string]map[string]bool, len(entry.Operations)),
		Capabilities: entry.Capabilities,
		Revision:     entry.Revision,
		FetchedAt:    entry.FetchedAt,
		ExpiresAt:    entry.ExpiresAt,
	}
	for api, ops := range entry.Operations {
		v.Operations[api] = setFromKeys(ops)
	}
	return &cacheEntry{v: v, fetchedAt: entry.FetchedAt, expiresAt: entry.ExpiresAt}, true
}

type rpcResponse struct {
	Subject      string              `json:"subject"`
	APIs         []string            `json:"apis"`
	Operations   map[string][]string `json:"operations"`
	Capabilities Capabilities        `json:"capabilities"`
	Revision     string              `json:"revision"`
	ExpiresAt    string              `json:"expires_at"`
}

func (l *Loader) fetch(ctx context.Context, identity string) (*Visibility, time.Time, error) {
	reqCfg := l.cfg.Request

	rawURL, err := Expand(reqCfg.URL, l.lookup, identity, l.cfg.MissingEnv)
	if err != nil {
		return nil, time.Time{}, err
	}
	method := strings.ToUpper(strings.TrimSpace(reqCfg.Method))
	if method == "" {
		method = defaultMethod(reqCfg)
	}

	bodyBytes, contentType, err := l.buildBody(reqCfg, identity)
	if err != nil {
		return nil, time.Time{}, err
	}

	var bodyReader io.Reader
	if bodyBytes != nil {
		bodyReader = bytes.NewReader(bodyBytes)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return nil, time.Time{}, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range reqCfg.Headers {
		ev, err := Expand(v, l.lookup, identity, l.cfg.MissingEnv)
		if err != nil {
			return nil, time.Time{}, err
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
			return nil, time.Time{}, err
		}
		if ev == "" && l.cfg.ACLOmitEmpty() {
			continue
		}
		q.Set(k, ev)
	}
	req.URL.RawQuery = q.Encode()

	resp, err := l.client.Do(req)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, time.Time{}, fmt.Errorf("ACL endpoint returned %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	var rpc rpcResponse
	if err := json.NewDecoder(resp.Body).Decode(&rpc); err != nil {
		return nil, time.Time{}, fmt.Errorf("decode ACL response: %w", err)
	}

	now := l.now()
	expiresAt := now.Add(l.ttl())
	if rpc.ExpiresAt != "" {
		if t, err := time.Parse(time.RFC3339, rpc.ExpiresAt); err == nil {
			if t.After(now) {
				expiresAt = t
			}
		}
	}

	v := &Visibility{
		Identity:     identity,
		APIs:         setFromKeys(rpc.APIs),
		Operations:   make(map[string]map[string]bool, len(rpc.Operations)),
		Capabilities: rpc.Capabilities,
		Revision:     rpc.Revision,
		FetchedAt:    now,
		ExpiresAt:    expiresAt,
	}
	for api, ops := range rpc.Operations {
		v.Operations[api] = setFromKeys(ops)
	}
	return v, expiresAt, nil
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

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sortStrings(out)
	return out
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
