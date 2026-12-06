package services

import (
	"context"
	"strconv"
	"testing"
	"time"
)

func TestIssuedCompactCredentialFormatDispatch(t *testing.T) {
	original := verifyIssuedCredentialProof
	t.Cleanup(func() { verifyIssuedCredentialProof = original })
	for _, tc := range []struct{ suffix, format string }{{"", "jwt_vc_json"}, {"~", "dc+sd-jwt"}} {
		t.Run(tc.format, func(t *testing.T) {
			calls := 0
			token := makeUnsignedShapeJWT(t, map[string]any{"alg":"ES256"}, map[string]any{
				"iss":"https://issuer.example", "exp":time.Now().Add(time.Hour).Unix(),
				"vc":map[string]any{"type":[]string{"VerifiableCredential"}, "credentialSubject":map[string]any{"id":"did:example:holder"}},
			}) + tc.suffix
			verifyIssuedCredentialProof = func(_ context.Context, raw []byte, format string, _ CredentialVerificationContext) error {
				calls++
				if string(raw) != token || format != tc.format { t.Fatalf("incorrect format or changed bytes: %s", format) }
				return nil
			}
			response := credentialResponseForValidation(t, `{"credentials":[{"credential":`+strconv.Quote(token)+`}]}`)
			if err := ValidateCredentialResponse(context.Background(), &response, "https://issuer.example"); err != nil { t.Fatal(err) }
			if calls != 1 { t.Fatalf("expected one native verification, got %d",calls) }
		})
	}
}
