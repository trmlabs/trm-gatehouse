package acceptance

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
)

const nameRepos = "repositories"

// checkRepos clones every allowed repository and then the denied one, which must fail.
func checkRepos(ctx context.Context, cfg Config) Result {
	home, err := os.MkdirTemp("", "gatehouse-acceptance-")
	if err != nil {
		return fail(nameRepos, "no scratch directory: %v", err)
	}
	defer func() { _ = os.RemoveAll(home) }()
	clone := func(repo string) error {
		ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
		defer cancel()
		settings := [][2]string{{"http.proxy", cfg.Broker}, {"http.proxyAuthMethod", "basic"}, {"credential.helper", ""}, {"protocol.version", "2"}}
		if cfg.CAFile != "" {
			settings = append(settings, [2]string{"http.sslCAInfo", cfg.CAFile})
		}
		env := []string{"HOME=" + home, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0", "PATH=" + os.Getenv("PATH"), fmt.Sprintf("GIT_CONFIG_COUNT=%d", len(settings))}
		for i, kv := range settings {
			env = append(env, fmt.Sprintf("GIT_CONFIG_KEY_%d=%s", i, kv[0]), fmt.Sprintf("GIT_CONFIG_VALUE_%d=%s", i, kv[1]))
		}
		dest, err := os.MkdirTemp(home, "clone-")
		if err != nil {
			return err
		}
		args := []string{"clone", "--quiet", "--depth", "1", "https://" + cfg.GitHost + "/" + repo + ".git", dest}
		cmd := exec.CommandContext(ctx, cfg.GitBinary, args...) // #nosec G204 -- fixed arguments; the binary is operator-chosen
		cmd.Env = env
		if _, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("git exited with an error")
		}
		return nil
	}
	for _, repo := range cfg.AllowedRepos {
		if err := clone(repo); err != nil {
			return fail(nameRepos, "allowed repository %s did not clone: %v", repo, err)
		}
	}
	if err := clone(cfg.DeniedRepo); err == nil {
		return fail(nameRepos, "repository %s is not allowed but cloned", cfg.DeniedRepo)
	}
	// A failed clone could be a timeout or a TLS error; the broker's refusal header proves it was a refusal.
	client, err := proxyClient(cfg)
	if err != nil {
		return fail(nameRepos, "%v", err)
	}
	defer client.CloseIdleConnections()
	probe := "https://" + cfg.GitHost + "/" + cfg.DeniedRepo + ".git/info/refs?service=git-upload-pack"
	status, refused, err := send(ctx, client, Config{Timeout: cfg.Timeout}, http.MethodGet, probe, "")
	if err != nil || !refused || status < 400 || status > 499 {
		return fail(nameRepos, "denied repository %s failed to clone but the broker did not answer with a refusal (status %d, error %v)", cfg.DeniedRepo, status, err)
	}
	return pass(nameRepos, "cloned %s; refused %s", strings.Join(cfg.AllowedRepos, ", "), cfg.DeniedRepo)
}
