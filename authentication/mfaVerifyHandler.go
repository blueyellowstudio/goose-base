package authentication

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/blueyellowstudio/goose-base/identityManager"
)

// MfaVerifyHandler verifies a TOTP code for a known challenge and swaps the session
// cookies for the AAL2 pair (D12). It uses SetAuthCookie, not the login hook.
func (a *Authentication) MfaVerifyHandler(mfa identityManager.MfaManager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := a.requireToken(w, r)
		if !ok {
			return
		}

		var body mfaVerifyBody
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeMfaError(w, r, http.StatusBadRequest, "invalidRequest", err)
			return
		}

		session, err := mfa.Verify(r.Context(), token, body.FactorId, body.ChallengeId, body.Code)
		if err != nil {
			status, code := mfaErrorStatus(err)
			writeMfaError(w, r, status, code, err)
			return
		}

		a.finishMfaVerify(w, r, session)
	}
}

// MfaEnrollVerifyHandler opens a challenge for the factor named by factorIdFromRequest
// and verifies the code against it, which activates a freshly enrolled factor.
func (a *Authentication) MfaEnrollVerifyHandler(mfa identityManager.MfaManager, factorIdFromRequest func(*http.Request) string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := a.requireToken(w, r)
		if !ok {
			return
		}

		var body mfaEnrollVerifyBody
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeMfaError(w, r, http.StatusBadRequest, "invalidRequest", err)
			return
		}

		factorId := factorIdFromRequest(r)
		challenge, err := mfa.Challenge(r.Context(), token, factorId)
		if err != nil {
			status, code := mfaErrorStatus(err)
			writeMfaError(w, r, status, code, err)
			return
		}

		session, err := mfa.Verify(r.Context(), token, factorId, challenge.Id, body.Code)
		if err != nil {
			status, code := mfaErrorStatus(err)
			writeMfaError(w, r, status, code, err)
			return
		}

		a.finishMfaVerify(w, r, session)
	}
}

func (a *Authentication) requireToken(w http.ResponseWriter, r *http.Request) (string, bool) {
	if a.authorizer == nil {
		writeMfaError(w, r, http.StatusInternalServerError, "internalError", errors.New("no authorizer configured"))
		return "", false
	}

	token := a.authorizer.TokenFromRequest(r)
	if token == "" {
		writeMfaError(w, r, http.StatusUnauthorized, "unauthorized", errors.New("no authorization token found"))
		return "", false
	}

	return token, true
}

// finishMfaVerify sets the cookies before reading the new identity: the old refresh
// token is already dead (D12), so the client must get the new pair even if the read fails.
func (a *Authentication) finishMfaVerify(w http.ResponseWriter, r *http.Request, session *identityManager.AuthResponse) {
	if session == nil {
		writeMfaError(w, r, http.StatusInternalServerError, "internalError", errors.New("mfa verify returned no session"))
		return
	}

	a.SetAuthCookie(w, session)

	identity, err := a.authorizer.IdentityFromToken(r.Context(), session.AccessToken)
	if err != nil {
		writeMfaError(w, r, http.StatusInternalServerError, "internalError", err)
		return
	}

	writeSessionResponse(w, sessionResponseOf(identity))
}

// mfaErrorStatus maps a manager error to status and code; ErrTooManyAttempts must be
// checked first because IsUnavailable is also true for 429 (DA7).
func mfaErrorStatus(err error) (int, string) {
	var providerErr *identityManager.ProviderError

	switch {
	case errors.Is(err, identityManager.ErrTooManyAttempts):
		return http.StatusTooManyRequests, "tooManyAttempts"
	case errors.Is(err, identityManager.ErrInvalidCode):
		return http.StatusBadRequest, "invalidCode"
	case errors.Is(err, identityManager.ErrInsufficientAal):
		return http.StatusForbidden, "mfaRequired"
	case errors.As(err, &providerErr) && providerErr.StatusCode == http.StatusNotFound:
		return http.StatusNotFound, "factorNotFound"
	case identityManager.IsUnavailable(err):
		return http.StatusServiceUnavailable, "mfaUnavailable"
	case errors.As(err, &providerErr) && isAuthRejection(providerErr.StatusCode):
		return http.StatusUnauthorized, "unauthorized"
	case errors.As(err, &providerErr) && isClientError(providerErr.StatusCode):
		return http.StatusBadRequest, "invalidRequest"
	default:
		return http.StatusInternalServerError, "internalError"
	}
}

func isAuthRejection(statusCode int) bool {
	return statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden
}

func isClientError(statusCode int) bool {
	return statusCode >= http.StatusBadRequest && statusCode < http.StatusInternalServerError
}

func writeMfaError(w http.ResponseWriter, r *http.Request, status int, code string, err error) {
	slog.Error("mfa verify failed", "status", status, "path", r.URL.Path, "error", err)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(mfaErrorBody{Error: code})
}

type mfaVerifyBody struct {
	FactorId    string `json:"factorId"`
	ChallengeId string `json:"challengeId"`
	Code        string `json:"code"`
}

type mfaEnrollVerifyBody struct {
	Code string `json:"code"`
}

type mfaErrorBody struct {
	Error string `json:"error"`
}
