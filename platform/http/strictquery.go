package httpx

import (
	"net/http"
	"reflect"
	"sort"
	"strings"

	"github.com/datakaveri/dx-common-go/platform/errors"
	"github.com/datakaveri/dx-common-go/platform/paging"
)

// StrictQuery is implemented by a request type whose query string must hold
// only the parameters its `query:"…"` tags declare (plus page/size/sort/cursor
// when it embeds paging.Request). Any other parameter is a 400, the same
// answer a ListContract gives (GO-SERVICE-STANDARDS S5.10).
//
// It is OPT-IN, not the binder's default: making every request strict at once
// would turn query parameters clients send today, and handlers ignore, into
// errors across the fleet. Embed StrictQueryParams to opt in:
//
//	type reportReq struct {
//		httpx.Actor
//		httpx.StrictQueryParams
//		From string `query:"from"`
//	}
//
// A ListContract is already strict through its filter spec; it needs neither.
type StrictQuery interface {
	strictQuery()
}

// StrictQueryParams marks a request type strict; embed it.
type StrictQueryParams struct{}

func (StrictQueryParams) strictQuery() {}

// checkStrictQuery rejects query parameters the request type does not declare.
func checkStrictQuery(t reflect.Type, r *http.Request) error {
	known := map[string]bool{}
	declaredQuery(t, known)
	var unknown []string
	for k := range r.URL.Query() {
		if !known[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	sort.Strings(unknown)
	return errors.Validation((&paging.ParamError{Param: strings.Join(unknown, ", "), Reason: "unknown query parameter"}).Error())
}

// declaredQuery collects the query names a request type binds, recursing into
// embedded structs the way bindStruct does.
func declaredQuery(t reflect.Type, into map[string]bool) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.Type == reflect.TypeOf(paging.Request{}) {
			for _, n := range []string{paging.ParamPage, paging.ParamSize, paging.ParamSort, paging.ParamCursor} {
				into[n] = true
			}
			continue
		}
		if raw, ok := f.Tag.Lookup("query"); ok {
			into[tagName(raw)] = true
			continue
		}
		if f.Anonymous && f.Type.Kind() == reflect.Struct && f.Tag == "" {
			declaredQuery(f.Type, into)
		}
	}
}
