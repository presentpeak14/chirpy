package auth

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestHashPassword(t *testing.T) {
	hash, err := HashPassword("mypassword")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if hash == "" {
		t.Fatal("expected non-empty hash")
	}
}

func TestCheckPasswordHash(t *testing.T) {
	hash, _ := HashPassword("mypassword")

	match, err := CheckPasswordHash("mypassword", hash)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !match {
		t.Fatal("expected password to match")
	}

	match, err = CheckPasswordHash("wrongpassword", hash)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if match {
		t.Fatal("expected password not to match")
	}
}

func TestMakeAndValidateJWT(t *testing.T) {
	userID := uuid.New()
	secret := "testsecret"

	token, err := MakeJWT(userID, secret, time.Hour)
	if err != nil {
		t.Fatalf("unexpected error making JWT: %v", err)
	}

	got, err := ValidateJWT(token, secret)
	if err != nil {
		t.Fatalf("unexpected error validating JWT: %v", err)
	}
	if got != userID {
		t.Fatalf("expected %v, got %v", userID, got)
	}
}

func TestValidateJWT_Expired(t *testing.T) {
	userID := uuid.New()
	token, _ := MakeJWT(userID, "secret", -time.Second)

	_, err := ValidateJWT(token, "secret")
	if err == nil {
		t.Fatal("expected error for expired token")
	}
}

func TestValidateJWT_WrongSecret(t *testing.T) {
	userID := uuid.New()
	token, _ := MakeJWT(userID, "correctsecret", time.Hour)

	_, err := ValidateJWT(token, "wrongsecret")
	if err == nil {
		t.Fatal("expected error for wrong secret")
	}
}

func TestGetBearerToken(t *testing.T) {
	tests := []struct {
		name      string
		header    string
		wantToken string
		wantErr   bool
	}{
		{"valid", "Bearer mytoken123", "mytoken123", false},
		{"valid with spaces", "Bearer  mytoken123 ", "mytoken123", false},
		{"missing header", "", "", true},
		{"wrong scheme", "Basic mytoken123", "", true},
		{"no token", "Bearer", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := http.Header{}
			if tt.header != "" {
				h.Set("Authorization", tt.header)
			}
			got, err := GetBearerToken(h)
			if (err != nil) != tt.wantErr {
				t.Fatalf("wantErr=%v, got err=%v", tt.wantErr, err)
			}
			if !tt.wantErr && got != tt.wantToken {
				t.Fatalf("expected %q, got %q", tt.wantToken, got)
			}
		})
	}
}
