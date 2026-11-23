package httpcatalog

import (
	"context"
	"encoding/json"
	"errors"
	"hash/fnv"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
)

// SecretsManagerAPI is the one AWS Secrets Manager call the broker makes.
type SecretsManagerAPI interface {
	GetSecretValue(ctx context.Context, in *secretsmanager.GetSecretValueInput, opts ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error)
}

// SecretsManagerSource reads a key from the JSON secret named mount/path; the key is the value of that JSON object's field.
type SecretsManagerSource struct {
	Client SecretsManagerAPI
}

func (s SecretsManagerSource) ReadKey(ctx context.Context, ref KeyRef) (string, int, error) {
	if s.Client == nil {
		return "", 0, ErrKeyUnavailable
	}
	out, err := s.Client.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{SecretId: aws.String(ref.Mount + "/" + ref.Path)})
	if err != nil {
		var missing *types.ResourceNotFoundException
		var refused *types.InvalidRequestException
		if errors.As(err, &missing) || errors.As(err, &refused) {
			return "", 0, ErrKeyDeleted // no such secret, or one AWS refuses to read, such as one scheduled for deletion
		}
		return "", 0, ErrKeyUnavailable
	}
	if out == nil || out.SecretString == nil {
		return "", 0, ErrKeyDeleted
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(*out.SecretString), &fields) != nil {
		return "", 0, ErrKeyDeleted
	}
	var value string
	if json.Unmarshal(fields[ref.Field], &value) != nil {
		return "", 0, ErrKeyDeleted
	}
	return value, versionOf(aws.ToString(out.VersionId)), nil
}

// versionOf maps a version id to a positive number that differs whenever the id does, so a rotated key is told apart from the one a cached token was minted with.
func versionOf(id string) int {
	h := fnv.New64a()
	_, _ = h.Write([]byte(id))
	return int(h.Sum64()&0x7fffffffffffffff) | 1
}
