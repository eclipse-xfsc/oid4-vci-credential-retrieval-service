// SPDX-License-Identifier: Apache-2.0
package services

import "testing"

func TestCredentialIssuerPortBinding(t *testing.T) {
	for _, tc := range []struct{did, endpoint string; want bool}{
		{"did:web:issuer.example", "https://issuer.example", true},
		{"did:web:issuer.example%3A8443", "https://issuer.example:8443", true},
		{"did:web:issuer.example%3a8443:tenant", "https://issuer.example:8443/tenant", true},
		{"did:web:issuer.example%3A8443", "https://issuer.example:8444", false},
		{"did:web:issuer.example", "https://issuer.example:8443", false},
		{"did:web:issuer.example%3A8443:tenant", "https://issuer.example:8443/other", false},
	} {
		if got := credentialIssuerBound(map[string]any{}, tc.did, tc.endpoint); got != tc.want { t.Errorf("%s / %s: got %t, want %t", tc.did, tc.endpoint, got, tc.want) }
	}
}
