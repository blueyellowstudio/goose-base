package identityManager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/google/uuid"
)

var _ MfaManager = (*SupabaseIdentityManager)(nil)

func (s *SupabaseIdentityManager) ListFactors(ctx context.Context, token string) ([]Factor, error) {
	var answer userFactorsWire
	if err := s.doUserRequest(ctx, http.MethodGet, "/auth/v1/user", token, nil, &answer); err != nil {
		return nil, fmt.Errorf("supabase mfa list factors: %w", err)
	}
	return factorsFromWire(answer.Factors), nil
}

func (s *SupabaseIdentityManager) EnrollTotp(ctx context.Context, token, friendlyName string) (*TotpEnrollment, error) {
	body := map[string]string{"factor_type": "totp", "friendly_name": friendlyName}
	var answer totpEnrollmentWire
	if err := s.doUserRequest(ctx, http.MethodPost, "/auth/v1/factors", token, body, &answer); err != nil {
		return nil, fmt.Errorf("supabase mfa enroll totp: %w", err)
	}
	return answer.toEnrollment(), nil
}

func (s *SupabaseIdentityManager) Challenge(ctx context.Context, token, factorId string) (*Challenge, error) {
	if err := checkFactorId("supabase mfa challenge", factorId); err != nil {
		return nil, err
	}
	var answer challengeWire
	err := s.doUserRequest(ctx, http.MethodPost, factorPath(factorId)+"/challenge", token, map[string]string{}, &answer)
	if err != nil {
		return nil, fmt.Errorf("supabase mfa challenge: %w", err)
	}
	return answer.toChallenge(), nil
}

func (s *SupabaseIdentityManager) Verify(ctx context.Context, token, factorId, challengeId, code string) (*AuthResponse, error) {
	if err := checkFactorId("supabase mfa verify", factorId); err != nil {
		return nil, err
	}
	body := map[string]string{"challenge_id": challengeId, "code": code}
	var answer AuthResponse
	err := s.doUserRequest(ctx, http.MethodPost, factorPath(factorId)+"/verify", token, body, &answer)
	if err != nil {
		return nil, fmt.Errorf("supabase mfa verify: %w", withTooManyAttempts(err))
	}
	return &answer, nil
}

func (s *SupabaseIdentityManager) Unenroll(ctx context.Context, token, factorId string) error {
	if err := checkFactorId("supabase mfa unenroll", factorId); err != nil {
		return err
	}
	if err := s.doUserRequest(ctx, http.MethodDelete, factorPath(factorId), token, nil, nil); err != nil {
		return fmt.Errorf("supabase mfa unenroll: %w", err)
	}
	return nil
}

func (s *SupabaseIdentityManager) ListUserFactors(ctx context.Context, userId uuid.UUID) ([]Factor, error) {
	var answer []factorWire
	if err := s.doAdminMfaRequest(ctx, http.MethodGet, adminFactorsPath(userId), &answer); err != nil {
		return nil, fmt.Errorf("supabase mfa list user factors: %w", err)
	}
	return factorsFromWire(answer), nil
}

func (s *SupabaseIdentityManager) DeleteUserFactor(ctx context.Context, userId uuid.UUID, factorId string) error {
	if err := checkFactorId("supabase mfa delete user factor", factorId); err != nil {
		return err
	}
	path := adminFactorsPath(userId) + "/" + url.PathEscape(factorId)
	if err := s.doAdminMfaRequest(ctx, http.MethodDelete, path, nil); err != nil {
		return fmt.Errorf("supabase mfa delete user factor: %w", err)
	}
	return nil
}

func (s *SupabaseIdentityManager) doAdminMfaRequest(ctx context.Context, method, path string, out any) error {
	body, status, err := s.doServiceRequest(ctx, method, s.supabaseURL+path, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		return parseMfaError(body, status, "supabase "+method+" "+path)
	}
	if out == nil || len(body) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("failed to parse response: %w", err)
	}
	return nil
}

// checkFactorId refuses ids that URL path cleaning would turn into another endpoint.
func checkFactorId(operation, factorId string) error {
	if factorId != "" && factorId != "." && factorId != ".." {
		return nil
	}
	return &ProviderError{Operation: operation, StatusCode: http.StatusNotFound, Message: "factor not found"}
}

func factorPath(factorId string) string {
	return "/auth/v1/factors/" + url.PathEscape(factorId)
}

func adminFactorsPath(userId uuid.UUID) string {
	return "/auth/v1/admin/users/" + userId.String() + "/factors"
}

// withTooManyAttempts maps any 429 to ErrTooManyAttempts; the hook sends no error_code (DA7).
func withTooManyAttempts(err error) error {
	var providerErr *ProviderError
	if errors.As(err, &providerErr) && providerErr.StatusCode == http.StatusTooManyRequests {
		return fmt.Errorf("%w: %w", ErrTooManyAttempts, err)
	}
	return err
}
