package authorization

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type mfaVerifySubKey struct{}

func mfaVerifyClaims(t *testing.T, claims jwt.MapClaims) jwt.MapClaims {
	t.Helper()
	token := signedToken(t, jwt.SigningMethodHS256, []byte("secret"), claims)
	parsed, err := NewAuthorization("token", "secret", &mockTokenHandler{}, true).validateToken(token)
	if err != nil {
		t.Fatalf("failed to parse token: %v", err)
	}
	return parsed
}

func mfaVerifySubjectTokenHandler() *mockTokenHandler {
	return &mockTokenHandler{
		createContext: func(ctx context.Context, claims jwt.MapClaims) (context.Context, error) {
			return context.WithValue(ctx, mfaVerifySubKey{}, claims["sub"]), nil
		},
		getIdentityFromContext: func(ctx context.Context) (ContextIdentity, error) {
			sub, _ := ctx.Value(mfaVerifySubKey{}).(string)
			return ContextIdentity{Username: sub}, nil
		},
	}
}

func TestAalFromClaims_ReadsAal(t *testing.T) {
	claims := mfaVerifyClaims(t, jwt.MapClaims{"sub": "u1", "aal": "aal2"})

	if got := AalFromClaims(claims); got != "aal2" {
		t.Fatalf("AalFromClaims = %q, want %q", got, "aal2")
	}
}

func TestAmrFromClaims_ReadsMethodsInOrder(t *testing.T) {
	claims := mfaVerifyClaims(t, jwt.MapClaims{
		"sub": "u1",
		"amr": []any{
			map[string]any{"method": "password", "timestamp": 1},
			map[string]any{"method": "totp", "timestamp": 2},
		},
	})

	want := []string{"password", "totp"}
	if got := AmrFromClaims(claims); !reflect.DeepEqual(got, want) {
		t.Fatalf("AmrFromClaims = %v, want %v", got, want)
	}
}

func TestSessionIdFromClaims_ReadsSessionId(t *testing.T) {
	const sessionId = "0b7f3a8e-1111-4222-8333-444455556666"
	claims := mfaVerifyClaims(t, jwt.MapClaims{"sub": "u1", "session_id": sessionId})

	if got := SessionIdFromClaims(claims); got != sessionId {
		t.Fatalf("SessionIdFromClaims = %q, want %q", got, sessionId)
	}
}

func TestClaimHelpers_TokenWithoutClaims(t *testing.T) {
	claims := mfaVerifyClaims(t, jwt.MapClaims{"sub": "u1"})

	if got := AalFromClaims(claims); got != "" {
		t.Fatalf("AalFromClaims = %q, want empty", got)
	}
	if got := AmrFromClaims(claims); got != nil {
		t.Fatalf("AmrFromClaims = %#v, want nil", got)
	}
	if got := SessionIdFromClaims(claims); got != "" {
		t.Fatalf("SessionIdFromClaims = %q, want empty", got)
	}
}

func TestClaimHelpers_WrongTypes(t *testing.T) {
	claims := mfaVerifyClaims(t, jwt.MapClaims{
		"sub":        "u1",
		"aal":        2,
		"session_id": 5,
		"amr": []any{
			"totp",
			map[string]any{"timestamp": 1},
			map[string]any{"method": "totp"},
		},
	})

	if got := AalFromClaims(claims); got != "" {
		t.Fatalf("AalFromClaims = %q, want empty", got)
	}
	want := []string{"totp"}
	if got := AmrFromClaims(claims); !reflect.DeepEqual(got, want) {
		t.Fatalf("AmrFromClaims = %v, want %v", got, want)
	}
	if got := SessionIdFromClaims(claims); got != "" {
		t.Fatalf("SessionIdFromClaims = %q, want empty", got)
	}
}

func TestIdentityFromToken_ReturnsIdentityOfToken(t *testing.T) {
	a := NewAuthorization("token", "secret", mfaVerifySubjectTokenHandler(), true)
	token := signedToken(t, jwt.SigningMethodHS256, []byte("secret"), jwt.MapClaims{
		"sub": "u-token",
		"exp": time.Now().Add(time.Hour).Unix(),
	})

	identity, err := a.IdentityFromToken(t.Context(), token)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if identity.Username != "u-token" {
		t.Fatalf("Username = %q, want %q", identity.Username, "u-token")
	}
}

func TestIdentityFromToken_RejectsForeignSignature(t *testing.T) {
	a := NewAuthorization("token", "secret", mfaVerifySubjectTokenHandler(), true)
	token := signedToken(t, jwt.SigningMethodHS256, []byte("other"), jwt.MapClaims{
		"sub": "u-token",
		"exp": time.Now().Add(time.Hour).Unix(),
	})

	identity, err := a.IdentityFromToken(t.Context(), token)

	if err == nil {
		t.Fatal("expected an error for a foreign signature")
	}
	if identity != (ContextIdentity{}) {
		t.Fatalf("identity = %+v, want zero", identity)
	}
}
