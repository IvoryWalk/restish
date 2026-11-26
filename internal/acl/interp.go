package acl

import (
	"fmt"
	"strings"
)

// Resolver returns the value of a named environment variable.
type Resolver func(name string) (string, bool)

// identityVar is the reserved placeholder name that expands to the resolved
// user identity.
const identityVar = "identity"

// Expand substitutes template placeholders in s. Supported forms:
//
//	${VAR}          environment variable (or ${identity})
//	${VAR:-default} environment variable with a fallback
//	$${VAR}         literal "${VAR}"
//
// missingEnv controls what happens when a referenced variable is unset:
// "empty" substitutes an empty string, "fail" returns an error.
func Expand(s string, resolve Resolver, identity string, missingEnv string) (string, error) {
	if !strings.Contains(s, "$") {
		return s, nil
	}
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		c := s[i]
		if c != '$' {
			b.WriteByte(c)
			i++
			continue
		}
		// "$$" escape.
		if i+1 < len(s) && s[i+1] == '$' {
			b.WriteByte('$')
			i += 2
			continue
		}
		// "${...}"
		if i+1 < len(s) && s[i+1] == '{' {
			end := strings.IndexByte(s[i+2:], '}')
			if end < 0 {
				return "", fmt.Errorf("unterminated placeholder in %q", s)
			}
			body := s[i+2 : i+2+end]
			name, def, hasDefault := strings.Cut(body, ":-")
			val, ok := lookupTemplateVar(name, resolve, identity)
			if !ok {
				if hasDefault {
					val = def
				} else if missingEnv == "fail" {
					return "", fmt.Errorf("environment variable %q referenced by ACL config is not set", name)
				} else {
					val = ""
				}
			}
			b.WriteString(val)
			i += 2 + end + 1
			continue
		}
		// A bare "$" not followed by { or $ is literal.
		b.WriteByte(c)
		i++
	}
	return b.String(), nil
}

func lookupTemplateVar(name string, resolve Resolver, identity string) (string, bool) {
	if name == identityVar {
		return identity, identity != ""
	}
	if resolve == nil {
		return "", false
	}
	return resolve(name)
}

// ExpandValue walks an arbitrary value (string, map, slice) and expands every
// string leaf using the same placeholder rules as Expand.
func ExpandValue(v any, resolve Resolver, identity string, missingEnv string) (any, error) {
	switch x := v.(type) {
	case string:
		return Expand(x, resolve, identity, missingEnv)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			ev, err := ExpandValue(val, resolve, identity, missingEnv)
			if err != nil {
				return nil, err
			}
			out[k] = ev
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			ev, err := ExpandValue(val, resolve, identity, missingEnv)
			if err != nil {
				return nil, err
			}
			out[i] = ev
		}
		return out, nil
	default:
		return v, nil
	}
}

// ReferencedVars returns the set of variable names referenced by s, excluding
// the reserved identity placeholder.
func ReferencedVars(s string) []string {
	if !strings.Contains(s, "$") {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	i := 0
	for i < len(s) {
		if s[i] != '$' {
			i++
			continue
		}
		if i+1 < len(s) && s[i+1] == '$' {
			i += 2
			continue
		}
		if i+1 < len(s) && s[i+1] == '{' {
			end := strings.IndexByte(s[i+2:], '}')
			if end < 0 {
				break
			}
			body := s[i+2 : i+2+end]
			name, _, _ := strings.Cut(body, ":-")
			if name != "" && name != identityVar && !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
			i += 2 + end + 1
			continue
		}
		i++
	}
	return out
}
