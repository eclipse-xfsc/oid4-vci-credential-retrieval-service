package services

import (
	"context"
	"encoding/base64"
	"encoding/json"
	mockpkg "github.com/eclipse-xfsc/oid4-vci-credential-retrieval-service/internal/mocks"
	"github.com/eclipse-xfsc/oid4-vci-credential-retrieval-service/internal/types"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestHolderBindingBatch(t *testing.T) {
	key := map[string]any{"kty": "EC", "crv": "P-256", "x": "SbSvVMXbCn6geaL7QusrmBMgSonD-orUd5CTtkKKPfA", "y": "u3aswKUlUbxfcQqKIFIdjivfRnIDkw67I8uCFR686c0"}
	encode := func(v any) string {
		b, e := json.Marshal(v)
		require.NoError(t, e)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	compact := func(h, p any) string { return encode(h) + "." + encode(p) + ".c2ln" }
	proof := compact(map[string]any{"jwk": key}, map[string]any{})
	bound := compact(map[string]any{}, map[string]any{"cnf": map[string]any{"jwk": key}}) + "~"
	unbound := compact(map[string]any{}, map[string]any{})
	raw, e := json.Marshal(map[string]any{"credentials": []any{map[string]any{"credential": bound}, map[string]any{"credential": unbound}, map[string]any{"credential": map[string]any{"credentialSubject": map[string]any{"id": "did:example:holder"}}}}})
	require.NoError(t, e)
	response := credentialResponseFromJSON(t, string(raw))
	accept := types.Acceptance{HolderNamespace: "tenant", HolderGroup: "group", HolderKey: "key"}
	bindings, e := deriveHolderBindings(&response, proof, accept)
	require.NoError(t, e)
	require.Len(t, bindings, 3)
	require.Equal(t, "key", bindings[0].KeyId)
	require.NotEmpty(t, bindings[0].JWKThumbprint)
	require.Nil(t, bindings[1])
	require.Nil(t, bindings[2])
	publisher := &mockpkg.StoragePublisher{}
	old := newStorageMessagePublisher
	newStorageMessagePublisher = func() (storageMessagePublisher, error) { return publisher, nil }
	t.Cleanup(func() { newStorageMessagePublisher = old })
	require.NoError(t, StoreCredential("tenant", "request", "group", "EU", "DE", response, nil, context.Background(), bindings...))
	require.Len(t, publisher.Messages, 3)
	require.Equal(t, bindings[0], publisher.Messages[0].HolderBinding)
	require.Nil(t, publisher.Messages[1].HolderBinding)
	badProof := compact(map[string]any{"jwk": map[string]any{"kty": "OKP", "crv": "Ed25519", "x": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}, map[string]any{})
	_, e = deriveHolderBindings(&response, badProof, accept)
	require.Error(t, e)
	_, e = deriveHolderBindings(&response, proof, types.Acceptance{})
	require.Error(t, e)
}
