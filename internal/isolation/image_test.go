package isolation

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func TestAssetsHash_Format(t *testing.T) {
	h, err := assetsHash()
	if err != nil {
		t.Fatalf("assetsHash: %v", err)
	}
	if !regexp.MustCompile(`^[0-9a-f]{12}$`).MatchString(h) {
		t.Errorf("hash = %q, want 12 lowercase hex chars", h)
	}
}

// TestAssetsHash_Stable pins the embedded assets hash; update it with any asset change, since users rebuild the image on it.
func TestAssetsHash_Stable(t *testing.T) {
	const want = "20deaa3d71fc"
	got, err := assetsHash()
	if err != nil {
		t.Fatalf("assetsHash: %v", err)
	}
	if got != want {
		t.Errorf("asset hash drift: got %q, want %q — update this constant alongside any intentional edit to assets/{Dockerfile,init-firewall.sh,entrypoint.sh}", got, want)
	}
}

func TestUnpackAssets_WritesFilesWithModes(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	h, _ := assetsHash()
	dir, err := unpackAssets(h)
	if err != nil {
		t.Fatalf("unpackAssets: %v", err)
	}

	expect := map[string]os.FileMode{
		"Dockerfile":       0o644,
		"entrypoint.sh":    0o755,
		"init-firewall.sh": 0o755,
	}
	for name, wantMode := range expect {
		p := filepath.Join(dir, name)
		info, err := os.Stat(p)
		if err != nil {
			t.Errorf("stat %s: %v", p, err)
			continue
		}
		if info.Mode().Perm() != wantMode {
			t.Errorf("%s mode = %v, want %v", name, info.Mode().Perm(), wantMode)
		}
	}
}

func TestEnsureImage_OverrideSkipsBuild(t *testing.T) {
	// With an override, EnsureImage returns it unchanged and never runs docker.
	var stderr bytes.Buffer
	got, err := EnsureImage(context.Background(), "my.registry/example:v1", &stderr)
	if err != nil {
		t.Fatalf("EnsureImage: %v", err)
	}
	if got != "my.registry/example:v1" {
		t.Errorf("ref = %q, want passthrough", got)
	}
	if stderr.Len() != 0 {
		t.Errorf("override path should be silent, got stderr = %q", stderr.String())
	}
}
