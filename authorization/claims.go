package authorization

import "github.com/golang-jwt/jwt/v5"

// AalFromClaims returns the aal claim; "" when missing or not a string.
func AalFromClaims(claims jwt.MapClaims) string {
	return stringClaim(claims, "aal")
}

// AmrFromClaims returns the method of each amr entry in order. Supabase sends objects
// {"method", "timestamp"}; other entries are skipped, a missing claim gives nil.
func AmrFromClaims(claims jwt.MapClaims) []string {
	entries, ok := claims["amr"].([]any)
	if !ok {
		return nil
	}

	var methods []string
	for _, entry := range entries {
		object, isObject := entry.(map[string]any)
		if !isObject {
			continue
		}
		if method, isString := object["method"].(string); isString {
			methods = append(methods, method)
		}
	}

	return methods
}

// SessionIdFromClaims returns the session_id claim; "" when missing or not a string.
func SessionIdFromClaims(claims jwt.MapClaims) string {
	return stringClaim(claims, "session_id")
}

func stringClaim(claims jwt.MapClaims, key string) string {
	value, _ := claims[key].(string)
	return value
}
