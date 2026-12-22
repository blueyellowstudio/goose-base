package identityManager

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

type contractBackend struct {
	name                   string
	newManager             func(t *testing.T) IdentityManager
	validAuthEmail         string
	validAuthPassword      string
	supportsSuccessfulAuth bool
	// validOAuthCode and validOAuthVerifier are only meaningful when the backend can be
	// driven through a successful PKCE exchange, which a live Supabase project cannot be
	// from a test.
	validOAuthCode        string
	validOAuthVerifier    string
	supportsOAuthExchange bool
}

func selectedIdentityManagerBackends(t *testing.T) []string {
	t.Helper()
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("IDENTITYMANAGER_TEST_BACKEND")))
	switch mode {
	case "", "mock":
		return []string{"mock"}
	case "integration":
		return []string{"integration"}
	case "both":
		return []string{"mock", "integration"}
	default:
		t.Fatalf("invalid IDENTITYMANAGER_TEST_BACKEND=%q (allowed: mock|integration|both)", mode)
		return nil
	}
}

func newMockContractBackend() contractBackend {
	return contractBackend{
		name: "mock",
		newManager: func(t *testing.T) IdentityManager {
			t.Helper()
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/auth/v1/token" && r.URL.Query().Get("grant_type") == "password":
					var req map[string]string
					_ = json.NewDecoder(r.Body).Decode(&req)
					if req["email"] == "valid@example.com" && req["password"] == "Password1" {
						w.WriteHeader(http.StatusOK)
						_, _ = w.Write([]byte(`{"access_token":"access-token","refresh_token":"refresh-token"}`))
						return
					}
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"error_description":"Invalid login credentials"}`))
				case r.Method == http.MethodPost && r.URL.Path == "/auth/v1/token" && r.URL.Query().Get("grant_type") == "refresh_token":
					var req map[string]string
					_ = json.NewDecoder(r.Body).Decode(&req)
					if req["refresh_token"] == "refresh-token" {
						w.WriteHeader(http.StatusOK)
						_, _ = w.Write([]byte(`{"access_token":"new-access","refresh_token":"new-refresh"}`))
						return
					}
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte(`{"message":"invalid refresh token"}`))
				case r.Method == http.MethodPost && r.URL.Path == "/auth/v1/token" && r.URL.Query().Get("grant_type") == "pkce":
					// The field names below are the wire contract with GoTrue. Getting
					// them wrong fails only against a real project, so pin them here.
					var req map[string]string
					_ = json.NewDecoder(r.Body).Decode(&req)
					if req["auth_code"] == "valid-auth-code" && req["code_verifier"] == "valid-verifier" {
						w.WriteHeader(http.StatusOK)
						_, _ = w.Write([]byte(`{"access_token":"oauth-access","refresh_token":"oauth-refresh"}`))
						return
					}
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"error_description":"invalid request: both auth code and code verifier should be non-empty"}`))
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(ts.Close)
			return NewSupabaseIdentityManager(ts.URL, "service-key", "anon-key")
		},
		validAuthEmail:         "valid@example.com",
		validAuthPassword:      "Password1",
		supportsSuccessfulAuth: true,
		validOAuthCode:         "valid-auth-code",
		validOAuthVerifier:     "valid-verifier",
		supportsOAuthExchange:  true,
	}
}

func newIntegrationContractBackend(t *testing.T) contractBackend {
	t.Helper()
	url := strings.TrimSpace(os.Getenv("SUPABASE_URL"))
	anonKey := strings.TrimSpace(os.Getenv("SUPABASE_ANON_KEY"))
	serviceKey := strings.TrimSpace(os.Getenv("SUPABASE_SERVICE_KEY"))

	if url == "" || anonKey == "" {
		t.Skip("integration backend skipped: set SUPABASE_URL and SUPABASE_ANON_KEY")
	}

	email := strings.TrimSpace(os.Getenv("SUPABASE_TEST_EMAIL"))
	password := strings.TrimSpace(os.Getenv("SUPABASE_TEST_PASSWORD"))

	return contractBackend{
		name: "integration",
		newManager: func(t *testing.T) IdentityManager {
			t.Helper()
			return NewSupabaseIdentityManager(url, serviceKey, anonKey)
		},
		validAuthEmail:         email,
		validAuthPassword:      password,
		supportsSuccessfulAuth: email != "" && password != "",
	}
}

func runIdentityManagerContractSuite(t *testing.T, backend contractBackend) {
	t.Helper()

	t.Run("Authenticate_InvalidCredentials_ReturnsError", func(t *testing.T) {
		m := backend.newManager(t)
		_, err := m.Authenticate(context.Background(), "invalid@example.com", "WrongPassword1")
		if err == nil {
			t.Fatalf("%s backend: expected authenticate error for invalid credentials", backend.name)
		}
	})

	t.Run("RefreshToken_InvalidToken_ReturnsError", func(t *testing.T) {
		m := backend.newManager(t)
		_, err := m.RefreshToken(context.Background(), "invalid-refresh-token")
		if err == nil {
			t.Fatalf("%s backend: expected refresh-token error for invalid token", backend.name)
		}
	})

	t.Run("Authenticate_Success_ReturnsTokens", func(t *testing.T) {
		if !backend.supportsSuccessfulAuth {
			t.Skip("successful auth contract skipped: set SUPABASE_TEST_EMAIL and SUPABASE_TEST_PASSWORD for integration backend")
		}
		m := backend.newManager(t)
		resp, err := m.Authenticate(context.Background(), backend.validAuthEmail, backend.validAuthPassword)
		if err != nil {
			t.Fatalf("%s backend: expected successful authenticate, got error: %v", backend.name, err)
		}
		if resp == nil || resp.AccessToken == "" {
			t.Fatalf("%s backend: expected non-empty access token", backend.name)
		}
		if resp.RefreshToken == "" {
			t.Fatalf("%s backend: expected non-empty refresh token", backend.name)
		}
	})

	t.Run("ExchangeOAuthCode_InvalidCode_ReturnsError", func(t *testing.T) {
		m := backend.newManager(t)
		_, err := m.ExchangeOAuthCode(context.Background(), "invalid-auth-code", "invalid-verifier")
		if err == nil {
			t.Fatalf("%s backend: expected an error for an invalid authorization code", backend.name)
		}
	})

	t.Run("ExchangeOAuthCode_Success_ReturnsTokens", func(t *testing.T) {
		if !backend.supportsOAuthExchange {
			t.Skip("successful PKCE exchange contract skipped: no usable authorization code for this backend")
		}
		m := backend.newManager(t)
		resp, err := m.ExchangeOAuthCode(context.Background(), backend.validOAuthCode, backend.validOAuthVerifier)
		if err != nil {
			t.Fatalf("%s backend: expected a successful exchange, got error: %v", backend.name, err)
		}
		if resp == nil || resp.AccessToken == "" || resp.RefreshToken == "" {
			t.Fatalf("%s backend: expected both tokens from the exchange, got %+v", backend.name, resp)
		}
	})
}

func TestSupabaseIdentityManager_Contract(t *testing.T) {
	for _, backendName := range selectedIdentityManagerBackends(t) {
		backendName := backendName
		t.Run(backendName, func(t *testing.T) {
			var backend contractBackend
			switch backendName {
			case "mock":
				backend = newMockContractBackend()
			case "integration":
				backend = newIntegrationContractBackend(t)
			default:
				t.Fatalf("unexpected backend: %s", backendName)
			}
			runIdentityManagerContractSuite(t, backend)
		})
	}
}

// newUsersListServer stands in for GoTrue's admin list-users endpoint, answering with
// the supplied JSON and recording the query it was called with.
func newUsersListServer(t *testing.T, body string, gotQuery *url.Values) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/auth/v1/admin/users" {
			t.Errorf("unexpected path %q", r.URL.Path)
		}
		if gotQuery != nil {
			*gotQuery = r.URL.Query()
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
}

func TestGetUserIdByEmail(t *testing.T) {
	const wantID = "7353c17e-c3d9-4baf-9b1f-9d7c97f71e93"

	t.Run("returns the id for a known address", func(t *testing.T) {
		var query url.Values
		server := newUsersListServer(t,
			`{"users":[{"id":"`+wantID+`","email":"known@example.com"}]}`, &query)
		defer server.Close()

		got, err := NewSupabaseIdentityManager(server.URL, "service", "anon").
			GetUserIdByEmail(context.Background(), "known@example.com")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.String() != wantID {
			t.Fatalf("got %s, want %s", got, wantID)
		}

		// GoTrue ignores an unrecognised "email" parameter and answers with page 1 of
		// every user, so the parameter name is part of the contract, not a detail.
		if query.Get("filter") != "known@example.com" {
			t.Errorf("expected the address in filter=, got query %v", query)
		}
	})

	t.Run("matches the address case-insensitively", func(t *testing.T) {
		server := newUsersListServer(t,
			`{"users":[{"id":"`+wantID+`","email":"Known@Example.com"}]}`, nil)
		defer server.Close()

		if _, err := NewSupabaseIdentityManager(server.URL, "service", "anon").
			GetUserIdByEmail(context.Background(), "known@example.com"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("reports ErrUserNotFound for an empty result", func(t *testing.T) {
		server := newUsersListServer(t, `{"users":[]}`, nil)
		defer server.Close()

		_, err := NewSupabaseIdentityManager(server.URL, "service", "anon").
			GetUserIdByEmail(context.Background(), "nobody@example.com")
		if !errors.Is(err, ErrUserNotFound) {
			t.Fatalf("got %v, want ErrUserNotFound", err)
		}
	})

	// The filter matches loosely and this id decides which account a caller writes
	// against, so a non-matching result must not be trusted. Observed against a real
	// project: an unrecognised parameter returned three unrelated accounts.
	t.Run("rejects results whose address does not match", func(t *testing.T) {
		server := newUsersListServer(t, `{"users":[
			{"id":"`+wantID+`","email":"someone.else@example.com"},
			{"id":"618837e2-46e6-4ddd-b2ca-a2fdbfeab949","email":"third.party@example.com"}
		]}`, nil)
		defer server.Close()

		_, err := NewSupabaseIdentityManager(server.URL, "service", "anon").
			GetUserIdByEmail(context.Background(), "known@example.com")
		if !errors.Is(err, ErrUserNotFound) {
			t.Fatalf("got %v, want ErrUserNotFound for a non-matching address", err)
		}
	})

	t.Run("surfaces a non-200 as an error", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"invalid service key"}`))
		}))
		defer server.Close()

		_, err := NewSupabaseIdentityManager(server.URL, "service", "anon").
			GetUserIdByEmail(context.Background(), "known@example.com")
		if err == nil {
			t.Fatal("expected an error")
		}
		if errors.Is(err, ErrUserNotFound) {
			t.Fatal("a failed call must not be reported as user-not-found")
		}
	})
}

const (
	mfaManagerUserToken = "user-token"
	mfaManagerFactor1   = `{"id":"factor-1","friendly_name":"Phone","factor_type":"totp","status":"verified","created_at":"2026-12-01T10:00:00Z","updated_at":"2026-12-01T10:05:00Z"}`
	mfaManagerFactor2   = `{"id":"factor-2","friendly_name":"Tablet","factor_type":"totp","status":"unverified","created_at":"2026-12-02T08:30:00Z","updated_at":"2026-12-02T08:30:00Z"}`
	mfaManagerQrCode    = `<svg xmlns="http://www.w3.org/2000/svg"><path d="M0 0h1v1H0z"/></svg>`
)

var mfaManagerUserId = uuid.MustParse("4b5c3a2e-9d1f-4e8a-b7c6-1a2b3c4d5e6f")

func TestMfaManagerListFactors(t *testing.T) {
	manager, requests := newMfaManagerServer(t, http.StatusOK,
		`{"id":"user-1","email":"a@b.c","factors":[`+mfaManagerFactor1+`,`+mfaManagerFactor2+`]}`)

	factors, err := manager.ListFactors(t.Context(), mfaManagerUserToken)

	if err != nil {
		t.Fatalf("ListFactors returned error: %v", err)
	}
	request := mfaManagerReceived(t, requests)
	mfaManagerAssertRequest(t, request, http.MethodGet, "/auth/v1/user")
	mfaManagerAssertUserHeaders(t, request)
	mfaManagerAssertFactors(t, factors)
}

func TestMfaManagerListFactorsWithoutFactors(t *testing.T) {
	manager, _ := newMfaManagerServer(t, http.StatusOK, `{"id":"user-1","email":"a@b.c"}`)

	factors, err := manager.ListFactors(t.Context(), mfaManagerUserToken)

	if err != nil {
		t.Fatalf("ListFactors returned error: %v", err)
	}
	if len(factors) != 0 {
		t.Fatalf("factors = %v, want none", factors)
	}
}

func TestMfaManagerEnrollTotp(t *testing.T) {
	answer := `{"id":"factor-3","type":"totp","friendly_name":"Phone","totp":{"qr_code":"<svg xmlns=\"http://www.w3.org/2000/svg\"><path d=\"M0 0h1v1H0z\"/></svg>","secret":"JBSWY3DPEHPK3PXP","uri":"otpauth://totp/Eurodima:a@b.c?secret=JBSWY3DPEHPK3PXP&issuer=Eurodima"}}`
	manager, requests := newMfaManagerServer(t, http.StatusOK, answer)

	enrollment, err := manager.EnrollTotp(t.Context(), mfaManagerUserToken, "Phone")

	if err != nil {
		t.Fatalf("EnrollTotp returned error: %v", err)
	}
	request := mfaManagerReceived(t, requests)
	mfaManagerAssertRequest(t, request, http.MethodPost, "/auth/v1/factors")
	mfaManagerAssertUserHeaders(t, request)
	mfaManagerAssertBody(t, request, map[string]any{"factor_type": "totp", "friendly_name": "Phone"})
	if enrollment.Id != "factor-3" {
		t.Errorf("Id = %q, want factor-3", enrollment.Id)
	}
	if enrollment.QrCode != mfaManagerQrCode {
		t.Errorf("QrCode = %q, want %q", enrollment.QrCode, mfaManagerQrCode)
	}
	if enrollment.Secret != "JBSWY3DPEHPK3PXP" {
		t.Errorf("Secret = %q", enrollment.Secret)
	}
	wantUri := "otpauth://totp/Eurodima:a@b.c?secret=JBSWY3DPEHPK3PXP&issuer=Eurodima"
	if enrollment.Uri != wantUri {
		t.Errorf("Uri = %q, want %q", enrollment.Uri, wantUri)
	}
}

func TestMfaManagerChallenge(t *testing.T) {
	manager, requests := newMfaManagerServer(t, http.StatusOK,
		`{"id":"challenge-1","type":"totp","expires_at":1767225600}`)

	challenge, err := manager.Challenge(t.Context(), mfaManagerUserToken, "factor-1")

	if err != nil {
		t.Fatalf("Challenge returned error: %v", err)
	}
	request := mfaManagerReceived(t, requests)
	mfaManagerAssertRequest(t, request, http.MethodPost, "/auth/v1/factors/factor-1/challenge")
	mfaManagerAssertUserHeaders(t, request)
	if challenge.Id != "challenge-1" {
		t.Errorf("Id = %q, want challenge-1", challenge.Id)
	}
	if !challenge.ExpiresAt.Equal(time.Unix(1767225600, 0)) {
		t.Errorf("ExpiresAt = %v, want %v", challenge.ExpiresAt, time.Unix(1767225600, 0))
	}
}

func TestMfaManagerVerify(t *testing.T) {
	manager, requests := newMfaManagerServer(t, http.StatusOK,
		`{"access_token":"aal2-access","token_type":"bearer","expires_in":3600,"expires_at":1767229200,"refresh_token":"aal2-refresh","user":{"id":"user-1"}}`)

	response, err := manager.Verify(t.Context(), mfaManagerUserToken, "factor-1", "challenge-1", "123456")

	if err != nil {
		t.Fatalf("Verify returned error: %v", err)
	}
	request := mfaManagerReceived(t, requests)
	mfaManagerAssertRequest(t, request, http.MethodPost, "/auth/v1/factors/factor-1/verify")
	mfaManagerAssertUserHeaders(t, request)
	mfaManagerAssertBody(t, request, map[string]any{"challenge_id": "challenge-1", "code": "123456"})
	if response.AccessToken != "aal2-access" {
		t.Errorf("AccessToken = %q, want aal2-access", response.AccessToken)
	}
	if response.RefreshToken != "aal2-refresh" {
		t.Errorf("RefreshToken = %q, want aal2-refresh", response.RefreshToken)
	}
	if response.ExpiresIn != 3600 {
		t.Errorf("ExpiresIn = %d, want 3600", response.ExpiresIn)
	}
}

func TestMfaManagerUnenroll(t *testing.T) {
	manager, requests := newMfaManagerServer(t, http.StatusOK, `{"id":"factor-1"}`)

	err := manager.Unenroll(t.Context(), mfaManagerUserToken, "factor-1")

	if err != nil {
		t.Fatalf("Unenroll returned error: %v", err)
	}
	request := mfaManagerReceived(t, requests)
	mfaManagerAssertRequest(t, request, http.MethodDelete, "/auth/v1/factors/factor-1")
	mfaManagerAssertUserHeaders(t, request)
}

func TestMfaManagerListUserFactors(t *testing.T) {
	manager, requests := newMfaManagerServer(t, http.StatusOK, `[`+mfaManagerFactor1+`,`+mfaManagerFactor2+`]`)

	factors, err := manager.ListUserFactors(t.Context(), mfaManagerUserId)

	if err != nil {
		t.Fatalf("ListUserFactors returned error: %v", err)
	}
	request := mfaManagerReceived(t, requests)
	mfaManagerAssertRequest(t, request, http.MethodGet, "/auth/v1/admin/users/"+mfaManagerUserId.String()+"/factors")
	mfaManagerAssertServiceHeaders(t, request)
	mfaManagerAssertFactors(t, factors)
}

func TestMfaManagerDeleteUserFactor(t *testing.T) {
	manager, requests := newMfaManagerServer(t, http.StatusOK, `{"id":"factor-1"}`)

	err := manager.DeleteUserFactor(t.Context(), mfaManagerUserId, "factor-1")

	if err != nil {
		t.Fatalf("DeleteUserFactor returned error: %v", err)
	}
	request := mfaManagerReceived(t, requests)
	mfaManagerAssertRequest(t, request, http.MethodDelete, "/auth/v1/admin/users/"+mfaManagerUserId.String()+"/factors/factor-1")
	mfaManagerAssertServiceHeaders(t, request)
}

func TestMfaManagerErrorMapping(t *testing.T) {
	enroll := func(m *SupabaseIdentityManager) error {
		_, err := m.EnrollTotp(t.Context(), mfaManagerUserToken, "Phone")
		return err
	}
	unenroll := func(m *SupabaseIdentityManager) error {
		return m.Unenroll(t.Context(), mfaManagerUserToken, "factor-1")
	}
	verify := func(m *SupabaseIdentityManager) error {
		_, err := m.Verify(t.Context(), mfaManagerUserToken, "factor-1", "challenge-1", "123456")
		return err
	}
	challenge := func(m *SupabaseIdentityManager) error {
		_, err := m.Challenge(t.Context(), mfaManagerUserToken, "factor-1")
		return err
	}
	deleteUserFactor := func(m *SupabaseIdentityManager) error {
		return m.DeleteUserFactor(t.Context(), mfaManagerUserId, "factor-1")
	}
	sentinels := []error{ErrInsufficientAal, ErrInvalidCode, ErrFactorNameConflict, ErrTooManyAttempts}

	tests := []struct {
		name      string
		call      func(*SupabaseIdentityManager) error
		status    int
		errorCode string
		message   string
		want      error
	}{
		{"enroll insufficient aal", enroll, 403, "insufficient_aal", "AAL2 required to enroll a new factor", ErrInsufficientAal},
		{"unenroll insufficient aal", unenroll, 422, "insufficient_aal", "AAL2 required to unenroll verified factor", ErrInsufficientAal},
		{"enroll other 403 (control: code decides)", enroll, 403, "not_admin", "User not allowed", nil},
		{"enroll name conflict", enroll, 422, "mfa_factor_name_conflict", `A factor with the friendly name "Phone" for this user already exists`, ErrFactorNameConflict},
		{"verify wrong code", verify, 422, "mfa_verification_failed", "Invalid TOTP code entered", ErrInvalidCode},
		{"verify other 422 (control: code decides)", verify, 422, "validation_failed", "Invalid code", nil},
		{"verify too many attempts", verify, 429, "", "Too many wrong codes, try again later", ErrTooManyAttempts},
		{"challenge 429 (control: only Verify)", challenge, 429, "", "Too many requests", nil},
		{"admin delete unknown factor", deleteUserFactor, 404, "mfa_factor_not_found", "Factor not found", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			manager, _ := newMfaManagerServer(t, tt.status, mfaManagerErrorAnswer(t, tt.status, tt.errorCode, tt.message))

			err := tt.call(manager)

			if err == nil {
				t.Fatal("expected error, got nil")
			}
			var providerError *ProviderError
			if !errors.As(err, &providerError) {
				t.Fatalf("error %v is not a *ProviderError", err)
			}
			if providerError.StatusCode != tt.status {
				t.Errorf("StatusCode = %d, want %d", providerError.StatusCode, tt.status)
			}
			if providerError.Message != tt.message {
				t.Errorf("Message = %q, want %q", providerError.Message, tt.message)
			}
			for _, sentinel := range sentinels {
				if got, want := errors.Is(err, sentinel), sentinel == tt.want; got != want {
					t.Errorf("errors.Is(err, %v) = %t, want %t", sentinel, got, want)
				}
			}
		})
	}
}

type mfaManagerRequest struct {
	Method        string
	Path          string
	ApiKey        string
	Authorization string
	Body          map[string]any
}

func newMfaManagerServer(t *testing.T, status int, answer string) (*SupabaseIdentityManager, <-chan mfaManagerRequest) {
	t.Helper()
	requests := make(chan mfaManagerRequest, 1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request := mfaManagerRequest{
			Method:        r.Method,
			Path:          r.URL.Path,
			ApiKey:        r.Header.Get("apikey"),
			Authorization: r.Header.Get("Authorization"),
		}
		raw, _ := io.ReadAll(r.Body)
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &request.Body)
		}
		requests <- request
		w.WriteHeader(status)
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(ts.Close)
	return NewSupabaseIdentityManager(ts.URL, "service-key", "anon-key"), requests
}

func mfaManagerReceived(t *testing.T, requests <-chan mfaManagerRequest) mfaManagerRequest {
	t.Helper()
	select {
	case request := <-requests:
		return request
	default:
		t.Fatal("no request reached the server")
		return mfaManagerRequest{}
	}
}

func mfaManagerErrorAnswer(t *testing.T, status int, errorCode, message string) string {
	t.Helper()
	answer := map[string]any{"code": status, "msg": message}
	if errorCode != "" {
		answer["error_code"] = errorCode
	}
	raw, err := json.Marshal(answer)
	if err != nil {
		t.Fatalf("marshal error answer: %v", err)
	}
	return string(raw)
}

func mfaManagerAssertRequest(t *testing.T, request mfaManagerRequest, method, path string) {
	t.Helper()
	if request.Method != method || request.Path != path {
		t.Errorf("request = %s %s, want %s %s", request.Method, request.Path, method, path)
	}
}

func mfaManagerAssertUserHeaders(t *testing.T, request mfaManagerRequest) {
	t.Helper()
	mfaManagerAssertHeaders(t, request, "anon-key", "Bearer "+mfaManagerUserToken)
}

func mfaManagerAssertServiceHeaders(t *testing.T, request mfaManagerRequest) {
	t.Helper()
	mfaManagerAssertHeaders(t, request, "service-key", "Bearer service-key")
}

func mfaManagerAssertHeaders(t *testing.T, request mfaManagerRequest, apiKey, authorization string) {
	t.Helper()
	if request.ApiKey != apiKey {
		t.Errorf("apikey = %q, want %q", request.ApiKey, apiKey)
	}
	if request.Authorization != authorization {
		t.Errorf("Authorization = %q, want %q", request.Authorization, authorization)
	}
}

func mfaManagerAssertBody(t *testing.T, request mfaManagerRequest, want map[string]any) {
	t.Helper()
	if !reflect.DeepEqual(request.Body, want) {
		t.Errorf("body = %v, want %v", request.Body, want)
	}
}

func mfaManagerAssertFactors(t *testing.T, got []Factor) {
	t.Helper()
	want := []Factor{
		{Id: "factor-1", Type: "totp", FriendlyName: "Phone", Status: "verified", CreatedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)},
		{Id: "factor-2", Type: "totp", FriendlyName: "Tablet", Status: "unverified", CreatedAt: time.Date(2026, 12, 2, 8, 30, 0, 0, time.UTC)},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d factors, want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		sameFields := got[i].Id == want[i].Id && got[i].Type == want[i].Type &&
			got[i].FriendlyName == want[i].FriendlyName && got[i].Status == want[i].Status
		if !sameFields || !got[i].CreatedAt.Equal(want[i].CreatedAt) {
			t.Errorf("factor[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestMfaManagerRefusesDotFactorIds(t *testing.T) {
	calls := map[string]func(manager *SupabaseIdentityManager, factorId string) error{
		"Challenge": func(manager *SupabaseIdentityManager, factorId string) error {
			_, err := manager.Challenge(t.Context(), mfaManagerUserToken, factorId)
			return err
		},
		"Verify": func(manager *SupabaseIdentityManager, factorId string) error {
			_, err := manager.Verify(t.Context(), mfaManagerUserToken, factorId, "challenge-1", "123456")
			return err
		},
		"Unenroll": func(manager *SupabaseIdentityManager, factorId string) error {
			return manager.Unenroll(t.Context(), mfaManagerUserToken, factorId)
		},
		"DeleteUserFactor": func(manager *SupabaseIdentityManager, factorId string) error {
			return manager.DeleteUserFactor(t.Context(), mfaManagerUserId, factorId)
		},
	}
	sentinels := []error{ErrInsufficientAal, ErrInvalidCode, ErrFactorNameConflict, ErrTooManyAttempts}
	for _, method := range []string{"Challenge", "Verify", "Unenroll", "DeleteUserFactor"} {
		for _, factorId := range []string{"", ".", ".."} {
			t.Run(method+"/"+factorId, func(t *testing.T) {
				manager, requests := newMfaManagerServer(t, 200, `{"id":"factor-1"}`)

				err := calls[method](manager, factorId)

				select {
				case request := <-requests:
					t.Errorf("request reached the server: %s %s", request.Method, request.Path)
				default:
				}
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				var providerError *ProviderError
				if !errors.As(err, &providerError) {
					t.Fatalf("error %v is not a *ProviderError", err)
				}
				if providerError.StatusCode != http.StatusNotFound {
					t.Errorf("StatusCode = %d, want %d", providerError.StatusCode, http.StatusNotFound)
				}
				for _, sentinel := range sentinels {
					if errors.Is(err, sentinel) {
						t.Errorf("errors.Is(err, %v) = true, want false", sentinel)
					}
				}
			})
		}
	}
}
