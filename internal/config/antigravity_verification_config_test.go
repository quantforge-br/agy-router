package config

import "testing"

func TestAntigravityRequireInferenceVerificationDefaultAndOverride(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want bool
	}{
		{
			name: "default_true_when_omitted",
			raw:  "config-version: 8\noauth:\n  providers:\n    antigravity: {}\n",
			want: true,
		},
		{
			name: "explicit_false",
			raw:  "config-version: 8\noauth:\n  providers:\n    antigravity:\n      require-inference-verification: false\n",
			want: false,
		},
		{
			name: "explicit_true",
			raw:  "config-version: 8\noauth:\n  providers:\n    antigravity:\n      require-inference-verification: true\n",
			want: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, errParse := ParseConfigBytes([]byte(tc.raw))
			if errParse != nil {
				t.Fatalf("ParseConfigBytes() error = %v", errParse)
			}
			got := cfg.Antigravity.RequireInferenceVerification
			if got == nil {
				t.Fatal("RequireInferenceVerification = nil, want explicit value")
			}
			if *got != tc.want {
				t.Fatalf("RequireInferenceVerification = %v, want %v", *got, tc.want)
			}
			cloned := cfg.CloneForRuntime()
			if cloned.Antigravity.RequireInferenceVerification == nil || *cloned.Antigravity.RequireInferenceVerification != tc.want {
				t.Fatalf("cloned RequireInferenceVerification = %v, want %v", cloned.Antigravity.RequireInferenceVerification, tc.want)
			}
		})
	}
}
