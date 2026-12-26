package ddm

import "testing"

func TestEvalPredicate(t *testing.T) {
	props := map[string]any{"shard": float64(25)}
	cases := []struct {
		pred string
		want bool
	}{
		{"", true},
		{"TRUEPREDICATE", true},
		{"FALSEPREDICATE", false},
		{"@property(shard) < 50", true},
		{"@property(shard) < 10", false},
		{"@property(shard) <= 25", true},
		{"@property(shard) == 25", true},
		{"@property(shard) != 25", false},
		{"@property(missing) < 50", false},
	}
	for _, tc := range cases {
		got, err := evalPredicate(tc.pred, props)
		if err != nil {
			t.Errorf("evalPredicate(%q) error: %v", tc.pred, err)
			continue
		}
		if got != tc.want {
			t.Errorf("evalPredicate(%q) = %v, want %v", tc.pred, got, tc.want)
		}
	}
}
