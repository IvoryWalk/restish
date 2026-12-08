package spec

import "testing"

func TestSchemaHelpIntEnv(t *testing.T) {
	const name = "RSH_TEST_SCHEMA_HELP_INT"

	cases := []struct {
		label string
		set   bool
		value string
		def   int
		min   int
		max   int
		want  int
	}{
		{"unset falls back to default", false, "", 8, 1, 32, 8},
		{"valid value wins", true, "12", 8, 1, 32, 12},
		{"trimmed value parses", true, "  7  ", 8, 1, 32, 7},
		{"garbage falls back", true, "abc", 8, 1, 32, 8},
		{"below min clamps", true, "0", 8, 1, 32, 1},
		{"above max clamps", true, "999", 8, 1, 32, 32},
		{"negative clamps to min", true, "-5", 8, 1, 32, 1},
		{"zero allowed when min is zero", true, "0", 300, 0, 20000, 0},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			if tc.set {
				t.Setenv(name, tc.value)
			}
			if got := schemaHelpIntEnv(name, tc.def, tc.min, tc.max); got != tc.want {
				t.Fatalf("schemaHelpIntEnv(%q) = %d, want %d", tc.value, got, tc.want)
			}
		})
	}
}

func TestSchemaHelpDefaultsMeetRealSpecNeeds(t *testing.T) {
	// Guards the values chosen after analysing a real spec: the deepest chain
	// (ApiResponse -> data -> list[] -> VO -> array[] -> VO -> object -> prop)
	// needs 8 levels, and CustomerDetailVO has 43 properties.
	if schemaHelpMaxDepth < 8 {
		t.Fatalf("default depth %d cannot render the deepest real nesting", schemaHelpMaxDepth)
	}
	if schemaHelpMaxProperties < 43 {
		t.Fatalf("default props %d cannot render a 43-field VO", schemaHelpMaxProperties)
	}
}
