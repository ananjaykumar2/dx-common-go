package sql

import (
	"context"
	"testing"
)

func TestOperationName(t *testing.T) {
	for stmt, want := range map[string]string{
		"-- name: ConsentedSubjects :many\nSELECT 1": "ConsentedSubjects",
		"  -- name: ChainHeads :many\r\nSELECT 1":    "ChainHeads",
		"select id from t":                           "SELECT",
		"-- a note\nupdate t set x = 1":              "UPDATE",
		"":                                           "UNKNOWN",
	} {
		if got := operationName(context.Background(), stmt); got != want {
			t.Errorf("operationName(%q) = %q, want %q", stmt, got, want)
		}
	}
}
