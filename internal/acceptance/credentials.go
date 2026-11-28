package acceptance

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const nameCredentials = "no-credential"

var credentialShapes = map[string]*regexp.Regexp{
	"GitHub token":        regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{30,}`),
	"GitHub fine-grained": regexp.MustCompile(`github_pat_[A-Za-z0-9_]{40,}`),
	"private key":         regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
	"Langfuse secret key": regexp.MustCompile(`sk-lf-[0-9a-f-]{20,}`),
	"Anthropic API key":   regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{20,}`),
	"cloud access key id": regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
}

var credentialFiles = []string{".git-credentials", ".netrc"}
var secretNameSuffixes = []string{"_TOKEN", "_SECRET", "_PASSWORD", "_API_KEY"}

const (
	maxScanFile  = 1 << 20
	maxScanFiles = 20000
	maxScanDepth = 6
)

// checkNoCredential searches the environment and the scan directories; it never prints a value.
func checkNoCredential(cfg Config) Result {
	var found []string
	for _, kv := range cfg.Env {
		name, value, _ := strings.Cut(kv, "=")
		if slices.Contains(cfg.AllowEnv, name) {
			continue
		}
		if why := shapeOf([]byte(value)); why != "" {
			found = append(found, "environment variable "+name+" holds a "+why)
		} else if len(value) >= 8 && !strings.Contains(value, "__vault_") && hasSecretName(name) {
			found = append(found, "environment variable "+name+" is set and is not a placeholder")
		}
	}
	files, unreadable, truncated := 0, 0, false
	for _, dir := range cfg.ScanDirs {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			return fail(nameCredentials, "scan directory %s cannot be read, so the check proves nothing", dir)
		}
		_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if files >= maxScanFiles {
				truncated = true
				return fs.SkipAll
			}
			if err != nil {
				unreadable++
				return nil
			}
			if d.IsDir() {
				if strings.Count(strings.TrimPrefix(path, dir), string(filepath.Separator)) >= maxScanDepth || (d.Name() == "objects" && filepath.Base(filepath.Dir(path)) == ".git") {
					return fs.SkipDir
				}
				return nil
			}
			files++
			if slices.Contains(credentialFiles, d.Name()) {
				if info, err := d.Info(); err == nil && info.Size() > 0 {
					found = append(found, "file "+path+" is a credential store")
				}
				return nil
			}
			info, err := d.Info()
			if err != nil || !info.Mode().IsRegular() || info.Size() > maxScanFile {
				return nil
			}
			data, err := os.ReadFile(path) // #nosec G304,G122 -- reads files the operator pointed the scan at
			if err == nil {
				if why := shapeOf(data); why != "" {
					found = append(found, "file "+path+" holds a "+why)
				}
			}
			return nil
		})
	}
	if len(found) == 0 && (truncated || unreadable > 0) {
		return fail(nameCredentials, "the scan was incomplete (%d unreadable paths, truncated=%t), so it proves nothing", unreadable, truncated)
	}
	if len(found) > 0 {
		slices.Sort(found)
		return fail(nameCredentials, "%s", strings.Join(found, "; "))
	}
	return pass(nameCredentials, "no credential found in %d environment variables or %d files", len(cfg.Env), files)
}

func shapeOf(data []byte) string {
	for name, re := range credentialShapes {
		if re.Match(data) {
			return name
		}
	}
	return ""
}

func hasSecretName(name string) bool {
	upper := strings.ToUpper(name)
	for _, s := range secretNameSuffixes {
		if strings.HasSuffix(upper, s) {
			return true
		}
	}
	return false
}
