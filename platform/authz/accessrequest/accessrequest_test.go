package accessrequest

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var pd = PersonalData{PrincipalKey: "farmerId", Fields: []Field{{Key: "name", Label: "Name"}, {Key: "landRecord", Label: "Land record"}}}

func TestPersonalDataValidate(t *testing.T) {
	if err := pd.Validate(); err != nil {
		t.Fatalf("valid declaration refused: %v", err)
	}
	for name, bad := range map[string]PersonalData{
		"no key":    {Fields: pd.Fields},
		"no fields": {PrincipalKey: "farmerId"},
		"repeated":  {PrincipalKey: "farmerId", Fields: []Field{{Key: "a", Label: "A"}, {Key: "a", Label: "A"}}},
		"child":     {PrincipalKey: "farmerId", Fields: pd.Fields, Category: "child"},
	} {
		if bad.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParsePersonalData(nil); err == nil {
		t.Error("a PII item without personalData was accepted")
	}
}

func TestConsentValidate(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	ok := Consent{Purpose: Purpose{Code: "subsidy", Title: "Subsidy", Description: "Check eligibility"},
		Fields: []string{"name"}, DurationDays: 90, Usage: "ONGOING"}
	if err := ok.Validate(pd, now.AddDate(1, 0, 0), now); err != nil {
		t.Fatalf("valid terms refused: %v", err)
	}
	outside := ok
	outside.Fields = []string{"aadhaar"}
	if err := outside.Validate(pd, time.Time{}, now); err == nil || !strings.Contains(err.Error(), "aadhaar") {
		t.Errorf("a field outside the declaration: %v", err)
	}
	long := ok
	long.DurationDays = 400
	if long.Validate(pd, now.AddDate(1, 0, 0), now) == nil {
		t.Error("consent outlasting the access grant was accepted")
	}
}

func TestConsentFrom(t *testing.T) {
	c, ok, err := ConsentFrom(json.RawMessage(`{"access":[{"accessType":"api"}],"consent":{"purpose":{"code":"x"},"fields":["name"]}}`))
	if err != nil || !ok || c.Purpose.Code != "x" || c.Fields[0] != "name" {
		t.Errorf("ConsentFrom = %+v %v %v", c, ok, err)
	}
	if _, ok, _ := ConsentFrom(json.RawMessage(`{"access":[]}`)); ok {
		t.Error("found consent where there is none")
	}
}

func TestRowFilterRefs(t *testing.T) {
	rf := RowFilter{Field: "farmerId", Keys: []string{"F1"}, PurposeCode: "SUBSIDY",
		Basis: map[string]SubjectBasis{"F1": {ArtefactID: "pca_1", SubjectToken: "sub_aa"}}}
	ref, ok := rf.RefFor("F1", nil)
	if !ok || ref.Basis.Type != "CONSENT" || ref.Basis.ArtefactID != "pca_1" || ref.SubjectRef.Scheme != "CM_TOKEN" ||
		ref.SubjectRef.ID != "sub_aa" || ref.PurposeCode != "SUBSIDY" {
		t.Fatalf("consent ref = %+v, %v", ref, ok)
	}
	if _, ok := rf.RefFor("F2", nil); ok {
		t.Error("a key without a basis was given a reference")
	}
	lb := RowFilter{Field: "farmerId", LawfulBasis: "STATE_BENEFIT"}
	ref, ok = lb.RefFor("F9", func(k string) string { return "sub_" + k })
	if !ok || !lb.Unrestricted() || ref.Basis.Type != "LAWFUL_BASIS" || ref.Basis.Code != "STATE_BENEFIT" ||
		ref.SubjectRef.Scheme != "FID_ID" || ref.SubjectRef.ID != "sub_F9" {
		t.Fatalf("lawful ref = %+v, %v", ref, ok)
	}
}

func TestLawfulBasis(t *testing.T) {
	l, ok, err := LawfulBasisFrom([]byte(`{"access":[],"lawfulBasis":{"code":"STATE_BENEFIT","justification":"Disbursing the crop subsidy under the state scheme"}}`))
	if err != nil || !ok || l.Validate() != nil {
		t.Fatalf("lawful basis = %+v, %v, %v", l, ok, err)
	}
	if (LawfulBasis{Code: "BECAUSE", Justification: "we would like to have it"}).Validate() == nil {
		t.Error("an unknown code was accepted")
	}
	if _, ok, _ := LawfulBasisFrom([]byte(`{"access":[]}`)); ok {
		t.Error("constraints without a lawful basis")
	}
	for in, want := range map[string]string{"subsidy-ar1": "SUBSIDY_AR1", "landRecord": "LAND_RECORD", "x": "X_X"} {
		if got := ProtocolCode(in); got != want {
			t.Errorf("ProtocolCode(%q) = %q, want %q", in, got, want)
		}
	}
}
