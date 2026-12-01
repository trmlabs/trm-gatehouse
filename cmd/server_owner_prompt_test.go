package cmd

import "testing"

func TestOwnerPromptAllowed(t *testing.T) {
	cases := []struct {
		name                            string
		passwordStdin, passwordEnv, tty bool
		want                            bool
	}{
		{"terminal with no password source", false, false, true, true},
		{"headless pod unlocked by KMS", false, false, false, false},
		{"password on stdin", true, false, true, false},
		{"password in env", false, true, true, false},
	}
	for _, tc := range cases {
		if got := ownerPromptAllowed(tc.passwordStdin, tc.passwordEnv, tc.tty); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
