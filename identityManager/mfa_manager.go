package identityManager

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
)

// MfaManager manages TOTP factors of a user (D11). Calls with a token act as that user;
// the admin calls use the service key. Typed errors follow D13 and DA7.
type MfaManager interface {
	ListFactors(ctx context.Context, token string) ([]Factor, error)
	EnrollTotp(ctx context.Context, token, friendlyName string) (*TotpEnrollment, error)
	Challenge(ctx context.Context, token, factorId string) (*Challenge, error)
	Verify(ctx context.Context, token, factorId, challengeId, code string) (*AuthResponse, error)
	Unenroll(ctx context.Context, token, factorId string) error
	ListUserFactors(ctx context.Context, userId uuid.UUID) ([]Factor, error)
	DeleteUserFactor(ctx context.Context, userId uuid.UUID, factorId string) error
}

type Factor struct {
	Id           string    `json:"id"`
	Type         string    `json:"type"`
	FriendlyName string    `json:"friendlyName"`
	Status       string    `json:"status"`
	CreatedAt    time.Time `json:"createdAt"`
}

type TotpEnrollment struct {
	Id string `json:"id"`
	// QrCode is the raw SVG markup, not a data URI (DA1).
	QrCode string `json:"qrCode"`
	Secret string `json:"secret"`
	Uri    string `json:"uri"`
}

type Challenge struct {
	Id        string    `json:"id"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// ErrInsufficientAal means the session needs AAL2 for this call.
var ErrInsufficientAal = errors.New("insufficient authenticator assurance level")

// ErrInvalidCode means the TOTP code was wrong.
var ErrInvalidCode = errors.New("invalid mfa code")

// ErrFactorNameConflict means the user already has a factor with this friendly name.
var ErrFactorNameConflict = errors.New("mfa factor name already exists")

// ErrTooManyAttempts means Verify was rate limited (DA7).
var ErrTooManyAttempts = errors.New("too many mfa attempts")

var mfaErrorCodes = map[string]error{
	"insufficient_aal":         ErrInsufficientAal,
	"mfa_verification_failed":  ErrInvalidCode,
	"mfa_factor_name_conflict": ErrFactorNameConflict,
}

type factorWire struct {
	Id           string    `json:"id"`
	FriendlyName string    `json:"friendly_name"`
	FactorType   string    `json:"factor_type"`
	Status       string    `json:"status"`
	CreatedAt    time.Time `json:"created_at"`
}

type totpEnrollmentWire struct {
	Id   string `json:"id"`
	Totp struct {
		QrCode string `json:"qr_code"`
		Secret string `json:"secret"`
		Uri    string `json:"uri"`
	} `json:"totp"`
}

type challengeWire struct {
	Id        string `json:"id"`
	ExpiresAt int64  `json:"expires_at"`
}

type userFactorsWire struct {
	Factors []factorWire `json:"factors"`
}

func factorsFromWire(wires []factorWire) []Factor {
	factors := make([]Factor, 0, len(wires))
	for _, wire := range wires {
		factors = append(factors, Factor{
			Id:           wire.Id,
			Type:         wire.FactorType,
			FriendlyName: wire.FriendlyName,
			Status:       wire.Status,
			CreatedAt:    wire.CreatedAt,
		})
	}
	return factors
}

func (wire totpEnrollmentWire) toEnrollment() *TotpEnrollment {
	return &TotpEnrollment{Id: wire.Id, QrCode: wire.Totp.QrCode, Secret: wire.Totp.Secret, Uri: wire.Totp.Uri}
}

func (wire challengeWire) toChallenge() *Challenge {
	return &Challenge{Id: wire.Id, ExpiresAt: time.Unix(wire.ExpiresAt, 0)}
}
