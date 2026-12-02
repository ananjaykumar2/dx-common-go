package openapi

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3filter"
)

const paramSpec = `
openapi: 3.0.0
info: {title: test, version: "1.0"}
paths:
  /items:
    get:
      parameters:
        - {in: query, name: id, required: true, schema: {type: string, pattern: '^[0-9a-f-]{36}$'}}
      responses:
        "200": {description: ok}
`

func paramMW(t *testing.T, cfg Config) http.Handler {
	t.Helper()
	loader, err := NewLoaderFromBytes([]byte(paramSpec))
	if err != nil {
		t.Fatalf("load spec: %v", err)
	}
	ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }
	return ValidationMiddleware(loader, cfg)(http.HandlerFunc(ok))
}

// Without ValidationDetail the client sees the generic text (unchanged).
func TestValidationDetailDefaultIsGeneric(t *testing.T) {
	rec := httptest.NewRecorder()
	paramMW(t, Config{ValidateRequests: true}).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/items?id=x", nil))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "request validation failed") {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
}

// With ValidationDetail the service words the 400 from the validator's error
// (a Go port answering its Java original's exact message).
func TestValidationDetailWordsThe400(t *testing.T) {
	var got error
	cfg := Config{ValidateRequests: true, ValidationDetail: func(err error) string {
		got = err
		var re *openapi3filter.RequestError
		if errors.As(err, &re) && re.Parameter != nil {
			return "Invalid query parameter '" + re.Parameter.Name + "'"
		}
		return "other"
	}}
	rec := httptest.NewRecorder()
	paramMW(t, cfg).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/items?id=x", nil))
	if got == nil || rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Invalid query parameter 'id'") {
		t.Fatalf("%d %s (err %v)", rec.Code, rec.Body.String(), got)
	}
}
