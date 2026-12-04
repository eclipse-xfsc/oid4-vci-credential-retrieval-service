package opa

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/eclipse-xfsc/oid4-vci-credential-retrieval-service/internal/config"
	"github.com/eclipse-xfsc/oid4-vci-vp-library/model/credential"
	"github.com/stretchr/testify/require"
)

type mockResponse struct {
	Result struct {
		Allow bool `json:"allow"`
	} `json:"result"`
}

type mockBody struct {
	TenantID string                               `json:"tenantId"`
	Payload  credential.CredentialOfferParameters `json:"payload"`
}

func startMockServer(t *testing.T) *httptest.Server {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			t.Fatalf("Expected method 'POST', got '%s'", req.Method)
		}

		if err := mockOPABehavior(w, req); err != nil {
			t.Fatal(err)
		}
	}))

	return server
}

func mockOPABehavior(w http.ResponseWriter, req *http.Request) error {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return err
	}

	var reqBody mockBody
	if err := json.Unmarshal(body, &reqBody); err != nil {
		return err
	}

	var response mockResponse
	response.Result.Allow = reqBody.TenantID == "foo" && reqBody.Payload.CredentialIssuer == "hydra"

	data, err := json.Marshal(response)
	if err != nil {
		return err
	}

	_, err = w.Write(data)
	return err
}

func TestAcceptCredentials(t *testing.T) {
	server := startMockServer(t)
	defer server.Close()

	config.CurrentCredentialRetrievalConfig.OfferingPolicy = server.URL

	mockOffer := credential.CredentialOfferParameters{}
	mockOffer.CredentialIssuer = "hydra"
	mockOffer.CredentialConfigurationIDs = []string{"VerifiableCredential", "UniversityDegreeCredential"}
	mockOffer.Grants = &credential.Grants{
		AuthorizationCode: &credential.AuthorizationCode{},
		PreAuthorizedCode: &credential.PreAuthorizedCode{},
	}

	mockOffer.Grants.AuthorizationCode.IssuerState = "eyJhbGciOiJSU0EtFYUaBy"
	mockOffer.Grants.PreAuthorizedCode.PreAuthorizedCode = "AOIPO235"

	acceptCredentials, err := GetPolicyResult(config.CurrentCredentialRetrievalConfig.OfferingPolicy, "foo", mockOffer)
	require.NoError(t, err)
	require.True(t, acceptCredentials)
	acceptCredentials, err = GetPolicyResult(config.CurrentCredentialRetrievalConfig.OfferingPolicy, "bar", mockOffer)
	require.NoError(t, err)
	require.False(t, acceptCredentials)
}
