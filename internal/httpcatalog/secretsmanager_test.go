package httpcatalog

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	vaultapi "github.com/hashicorp/vault/api"
)

type fakeSM struct {
	secret  string
	version string
	err     error
	calls   []string
}

func (f *fakeSM) GetSecretValue(_ context.Context, in *secretsmanager.GetSecretValueInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
	f.calls = append(f.calls, aws.ToString(in.SecretId))
	if f.err != nil {
		return nil, f.err
	}
	return &secretsmanager.GetSecretValueOutput{SecretString: aws.String(f.secret), VersionId: aws.String(f.version)}, nil
}

type countingVault struct{ reads int }

func (c *countingVault) ReadWithDataWithContext(context.Context, string, map[string][]string) (*vaultapi.Secret, error) {
	c.reads++
	return nil, errors.New("vault must not be read")
}

var smRef = KeyRef{Mount: "aws-keys", Path: "vendors/example", Field: "key"}

func TestSecretsManagerKeyIsReadByMountAndVersioned(t *testing.T) {
	sm := &fakeSM{secret: `{"key":"synthetic-key-one","other":"x"}`, version: "id-1"}
	vault := &countingVault{}
	now := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	keys := &Keys{Vault: vault, Sources: map[string]KeySource{"aws-keys": SecretsManagerSource{Client: sm}}, Now: func() time.Time { return now }}
	s1, err := keys.Get(context.Background(), smRef)
	if err != nil || s1.Value() != "synthetic-key-one" || s1.Version == 0 {
		t.Fatalf("read: v%d %v", s1.Version, err)
	}
	if len(sm.calls) != 1 || sm.calls[0] != "aws-keys/vendors/example" || vault.reads != 0 {
		t.Fatalf("calls %v, vault reads %d", sm.calls, vault.reads)
	}
	sm.secret, sm.version = `{"key":"synthetic-key-two"}`, "id-2"
	now = now.Add(time.Minute)
	s2, err := keys.Get(context.Background(), smRef)
	if err != nil || s2.Value() != "synthetic-key-two" || s2.Version == s1.Version {
		t.Fatalf("rotation: v%d %v", s2.Version, err)
	}
	if strings.Contains(fmt.Sprintf("%v %+v %#v %s", s2, s2, s2, s2), "synthetic-key-two") {
		t.Fatal("key printed")
	}
}

func TestSecretsManagerRefusalsAndOutages(t *testing.T) {
	cases := map[string]struct {
		sm   *fakeSM
		want error
	}{
		"no such secret":      {&fakeSM{err: &types.ResourceNotFoundException{}}, ErrKeyDeleted},
		"pending deletion":    {&fakeSM{err: &types.InvalidRequestException{Message: aws.String("secret is marked for deletion")}}, ErrKeyDeleted},
		"reworded refusal":    {&fakeSM{err: &types.InvalidRequestException{Message: aws.String("synthetic-detail")}}, ErrKeyDeleted},
		"field removed":       {&fakeSM{secret: `{"other":"synthetic-other"}`}, ErrKeyDeleted},
		"field not a string":  {&fakeSM{secret: `{"key":5}`}, ErrKeyDeleted},
		"not json":            {&fakeSM{secret: `synthetic-plain`}, ErrKeyDeleted},
		"empty value":         {&fakeSM{secret: `{"key":""}`}, ErrKeyDeleted},
		"inner space":         {&fakeSM{secret: `{"key":"synthetic key"}`}, ErrKeyNotHeaderSafe},
		"access denied":       {&fakeSM{err: errors.New("AccessDenied synthetic-detail")}, ErrKeyUnavailable},
		"service unavailable": {&fakeSM{err: &types.InternalServiceError{}}, ErrKeyUnavailable},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			keys := &Keys{Sources: map[string]KeySource{"aws-keys": SecretsManagerSource{Client: c.sm}}}
			s, err := keys.Get(context.Background(), smRef)
			if !errors.Is(err, c.want) || s.Value() != "" {
				t.Fatalf("got %v", err)
			}
			if strings.Contains(err.Error(), "synthetic") {
				t.Fatalf("error carries detail: %v", err)
			}
		})
	}
}

func TestSecretsManagerOutageKeepsCachedKeyForGrace(t *testing.T) {
	sm := &fakeSM{secret: `{"key":"synthetic-key-one"}`, version: "id-1"}
	now := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	keys := &Keys{Sources: map[string]KeySource{"aws-keys": SecretsManagerSource{Client: sm}}, Now: func() time.Time { return now }}
	if _, err := keys.Get(context.Background(), smRef); err != nil {
		t.Fatal(err)
	}
	sm.err = errors.New("throttled")
	now = now.Add(2 * time.Minute)
	if s, err := keys.Get(context.Background(), smRef); err != nil || s.Value() != "synthetic-key-one" {
		t.Fatalf("grace: %v", err)
	}
	now = now.Add(10 * time.Minute)
	if _, err := keys.Get(context.Background(), smRef); !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("past grace: %v", err)
	}
}

func TestKeysWithoutSourcesReadOnlyVault(t *testing.T) {
	sm := &fakeSM{secret: `{"key":"from-aws"}`, version: "id-1"}
	for name, sources := range map[string]map[string]KeySource{
		"nil":                  nil,
		"empty":                {},
		"other mount listed":   {"other-mount": SecretsManagerSource{Client: sm}},
		"nil source for mount": {"gatehouse": nil},
		"ref mount not listed": {"aws-keys": SecretsManagerSource{Client: sm}},
	} {
		t.Run(name, func(t *testing.T) {
			kv := newFakeKV(t)
			keys := &Keys{Vault: kv.client.Logical(), Sources: sources}
			s, err := keys.Get(context.Background(), KeyRef{Mount: "gatehouse", Path: "vendors/example", Field: "key"})
			if err != nil || s.Value() != "synthetic-key-one" || s.Version != 1 || kv.reads.Load() != 1 {
				t.Fatalf("vault read: v%d %v, reads %d", s.Version, err, kv.reads.Load())
			}
			if len(sm.calls) != 0 {
				t.Fatalf("Secrets Manager called: %v", sm.calls)
			}
		})
	}
}
