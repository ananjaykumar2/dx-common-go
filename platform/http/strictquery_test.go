package httpx

import (
	"net/http/httptest"
	"testing"

	"github.com/datakaveri/dx-common-go/platform/errors"
	"github.com/datakaveri/dx-common-go/platform/paging"
)

type strictReq struct {
	StrictQueryParams
	From  string `query:"from"`
	Limit int    `query:"limit"`
}

type strictPagedReq struct {
	StrictQueryParams
	paging.Request
	Q string `query:"q"`
}

type laxReq struct {
	From string `query:"from"`
}

func TestStrictQueryRejectsUndeclaredParameters(t *testing.T) {
	for _, tc := range []struct {
		name, url string
		bind      func(string) error
		ok        bool
	}{
		{"declared", "/x?from=a&limit=3", func(u string) error { _, err := bind[strictReq](httptest.NewRequest("GET", u, nil)); return err }, true},
		{"none", "/x", func(u string) error { _, err := bind[strictReq](httptest.NewRequest("GET", u, nil)); return err }, true},
		{"typo", "/x?form=a", func(u string) error { _, err := bind[strictReq](httptest.NewRequest("GET", u, nil)); return err }, false},
		{"paging allowed when embedded", "/x?q=1&page=2&size=5", func(u string) error { _, err := bind[strictPagedReq](httptest.NewRequest("GET", u, nil)); return err }, true},
		{"paging refused when not", "/x?page=2", func(u string) error { _, err := bind[strictReq](httptest.NewRequest("GET", u, nil)); return err }, false},
		{"lax stays lax", "/x?anything=1", func(u string) error { _, err := bind[laxReq](httptest.NewRequest("GET", u, nil)); return err }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.bind(tc.url)
			if tc.ok && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !tc.ok && (err == nil || !errors.IsValidation(err)) {
				t.Fatalf("want a validation error, got %v", err)
			}
		})
	}
}
