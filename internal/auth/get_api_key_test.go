package auth

import (
	"errors"
	"net/http"
	"testing"
)

func TestGetAPIKey(t *testing.T) {
	tests := []struct {
		name       string
		header     string
		setHeader  bool
		wantKey    string
		wantErr    error
		wantAnyErr bool
	}{
		{
			name:      "valid api key",
			header:    "ApiKey my-secret-key",
			setHeader: true,
			wantKey:   "my-secret-key",
		},
		{
			name:      "no authorization header",
			setHeader: false,
			wantErr:   ErrNoAuthHeaderIncluded,
		},
		{
			name:       "wrong scheme",
			header:     "Bearer my-secret-key",
			setHeader:  true,
			wantAnyErr: true,
		},
		{
			name:       "missing key",
			header:     "ApiKey",
			setHeader:  true,
			wantAnyErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			headers := http.Header{}
			if tt.setHeader {
				headers.Set("Authorization", tt.header)
			}

			gotKey, err := GetAPIKey(headers)

			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("expected error %v, got %v", tt.wantErr, err)
				}
				return
			}
			if tt.wantAnyErr {
				if err == nil {
					t.Fatalf("expected an error, got nil (key %q)", gotKey)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if gotKey != tt.wantKey {
				t.Errorf("expected key %q, got %q", tt.wantKey, gotKey)
			}
		})
	}
}
