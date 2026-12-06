package services

import (
	"crypto"
	"encoding/base64"
	"encoding/json"
	"fmt"
	messaging "github.com/eclipse-xfsc/nats-message-library"
	"github.com/eclipse-xfsc/oid4-vci-credential-retrieval-service/internal/types"
	"github.com/eclipse-xfsc/oid4-vci-vp-library/model/credential"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"strings"
)

// deriveHolderBindings runs after issuer credential validation and before any storage publication.
// A W3C subject identifier or issuer proof alone is not a holder key binding.
func deriveHolderBindings(response *credential.CredentialResponse, proof string, accept types.Acceptance) ([]*messaging.HolderBinding, error) {
	header, _, err := decodeJWT(proof)
	if err != nil {
		return nil, err
	}
	bindings := make([]*messaging.HolderBinding, len(response.Credentials))
	for i, item := range response.Credentials {
		var claims map[string]any
		var compact string
		if json.Unmarshal(item.Credential, &compact) == nil {
			claims, err = decodeJWTClaims(strings.Split(compact, "~")[0])
		} else {
			err = json.Unmarshal(item.Credential, &claims)
		}
		if err != nil {
			return nil, fmt.Errorf("credential[%d]: %w", i, err)
		}
		cnf, exists := claims["cnf"]
		if !exists {
			continue
		}
		confirmation, ok := cnf.(map[string]any)
		if !ok || len(confirmation) != 1 || confirmation["jwk"] == nil {
			return nil, fmt.Errorf("credential[%d]: unsupported confirmation method", i)
		}
		actual, err := bindingThumbprint(confirmation["jwk"])
		if err != nil {
			return nil, fmt.Errorf("credential[%d]: %w", i, err)
		}
		expected, err := bindingThumbprint(header["jwk"])
		if err != nil {
			return nil, fmt.Errorf("issuance proof key: %w", err)
		}
		if actual != expected {
			return nil, fmt.Errorf("credential[%d]: holder key mismatch", i)
		}
		if strings.TrimSpace(accept.HolderNamespace) == "" || strings.TrimSpace(accept.HolderGroup) == "" || strings.TrimSpace(accept.HolderKey) == "" {
			return nil, fmt.Errorf("credential[%d]: incomplete holder key reference", i)
		}
		bindings[i] = &messaging.HolderBinding{Namespace: accept.HolderNamespace, Group: accept.HolderGroup, KeyId: accept.HolderKey, JWKThumbprint: actual}
	}
	return bindings, nil
}

func bindingThumbprint(value any) (string, error) {
	obj, ok := value.(map[string]any)
	if !ok {
		return "", fmt.Errorf("public JWK required")
	}
	if obj["kty"] == "oct" || obj["d"] != nil || obj["k"] != nil {
		return "", fmt.Errorf("asymmetric public JWK required")
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		return "", err
	}
	key, err := jwk.ParseKey(raw)
	if err != nil {
		return "", err
	}
	thumb, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(thumb), nil
}
