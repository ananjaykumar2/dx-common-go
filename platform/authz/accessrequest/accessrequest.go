// Package accessrequest is the cross-service contract for PERSONAL DATA (PII)
// resources: how a catalogue item declares that it holds personal data, the
// consent terms an AIU states when it requests access, the events dx-acl-go
// publishes when such a request is granted or revoked, and the row filter a
// data plane enforces so only consenting people's records are released.
//
// Producers and consumers:
//
//   - dx-catalogue-go validates PersonalData on items whose accessPolicy is PII
//     and carries it in cataloguepb.Item.personal_data_json.
//   - dx-acl-go validates Consent in an access request's constraints, publishes
//     Event on grant and revoke, and attaches a RowFilter to the policy it
//     returns from /verify.
//   - dx-consent-go consumes Event: it turns the grant into an approved purpose
//     and a notice, and asks every person on the provider's roster.
//   - dx-dataplane-rs-go enforces RowFilter.
//
// The types are the wire contract; keep field names stable.
package accessrequest

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	dxevents "github.com/datakaveri/dx-common-go/platform/events"
)

// AccessPolicyPII is the catalogue accessPolicy that marks an item as holding
// personal data.
const AccessPolicyPII = "PII"

// PersonalData is an item's declaration of the personal data it holds.
type PersonalData struct {
	// PrincipalKey is the record field that identifies the data principal
	// (e.g. farmerId). The row filter matches on it.
	PrincipalKey string `json:"principalKey"`
	// Fields are the personal fields a purpose may ask for.
	Fields []Field `json:"fields"`
	// Category is who the data is about: "adult" (default) or "child". Data
	// about children needs verifiable guardian consent, which the consent
	// manager does not yet support, so such items are refused for now.
	Category string `json:"category,omitempty"`
	// PrincipalKeyType says what the key field holds: ID (default), or the
	// person's MOBILE or EMAIL. With a contact as the key, people can be
	// asked without a separate contact on the provider's roster.
	PrincipalKeyType string `json:"principalKeyType,omitempty"`
}

// Principal key types.
const (
	KeyTypeID     = "ID"
	KeyTypeMobile = "MOBILE"
	KeyTypeEmail  = "EMAIL"
)

// KeyType is the principal key type, ID when unset.
func (p PersonalData) KeyType() string {
	if p.PrincipalKeyType == "" {
		return KeyTypeID
	}
	return p.PrincipalKeyType
}

var (
	mobileKey = regexp.MustCompile(`^\+?[0-9][0-9 ()-]{6,18}[0-9]$`)
	emailKey  = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
)

// ContactForKey is the contact a key names when the key is the person's
// mobile or email: kind MOBILE or EMAIL and the key as the value. ok is
// false for an ID key. The consent manager normalises the value; the key
// itself is kept as it is, because the row filter must match the data.
func ContactForKey(pd PersonalData, key string) (kind, value string, ok bool) {
	switch pd.KeyType() {
	case KeyTypeMobile:
		return KeyTypeMobile, key, mobileKey.MatchString(key)
	case KeyTypeEmail:
		return KeyTypeEmail, key, emailKey.MatchString(key)
	}
	return "", "", false
}

// Field is one personal field.
type Field struct {
	Key       string `json:"key"`
	Label     string `json:"label"`
	Sensitive bool   `json:"sensitive,omitempty"`
}

var keyPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,99}$`)

// Validate checks a declaration.
func (p PersonalData) Validate() error {
	var errs []error
	if !keyPattern.MatchString(p.PrincipalKey) {
		errs = append(errs, errors.New("personalData.principalKey must name the record field that identifies the person"))
	}
	if len(p.Fields) == 0 {
		errs = append(errs, errors.New("personalData.fields must list at least one personal field"))
	}
	seen := map[string]bool{}
	for i, f := range p.Fields {
		if !keyPattern.MatchString(f.Key) {
			errs = append(errs, fmt.Errorf("personalData.fields[%d].key is not a valid field name", i))
		}
		if f.Label == "" {
			errs = append(errs, fmt.Errorf("personalData.fields[%d].label is required", i))
		}
		if seen[f.Key] {
			errs = append(errs, fmt.Errorf("personalData.fields[%d].key %q is repeated", i, f.Key))
		}
		seen[f.Key] = true
	}
	switch p.KeyType() {
	case KeyTypeID, KeyTypeMobile, KeyTypeEmail:
	default:
		errs = append(errs, errors.New("personalData.principalKeyType must be ID, MOBILE or EMAIL"))
	}
	switch p.Category {
	case "", "adult":
	case "child":
		errs = append(errs, errors.New("personalData.category child is not supported yet: verifiable guardian consent is not built"))
	default:
		errs = append(errs, errors.New("personalData.category must be adult"))
	}
	return errors.Join(errs...)
}

// HasField reports whether key is a declared personal field.
func (p PersonalData) HasField(key string) bool {
	return slices.ContainsFunc(p.Fields, func(f Field) bool { return f.Key == key })
}

// ParsePersonalData decodes a declaration (as carried in
// cataloguepb.Item.personal_data_json or an item document) and validates it.
func ParsePersonalData(raw []byte) (PersonalData, error) {
	var p PersonalData
	if len(raw) == 0 {
		return p, errors.New("personalData is required for a PII item")
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, fmt.Errorf("personalData: %w", err)
	}
	return p, p.Validate()
}

// Consent is the consent terms an AIU states in an access request for a PII
// item, under the "consent" key of the request's constraints, next to
// "access" and "subjects".
type Consent struct {
	Purpose Purpose `json:"purpose"`
	// Fields are the personal fields the AIU needs; a subset of the item's
	// PersonalData.Fields.
	Fields []string `json:"fields"`
	// DurationDays is how long each person's consent lasts once given. It may
	// not outlast the access grant.
	DurationDays int `json:"durationDays"`
	// Usage is ONCE or ONGOING.
	Usage string `json:"usage"`
	// Principals, when set, names the people the request covers: their
	// roster keys (the principalKey values). Only they are asked, and only
	// their records can be released under the grant. Absent: everyone on
	// the provider's roster.
	Principals []string `json:"principals,omitempty"`
}

// MaxPrincipals bounds a named request.
const MaxPrincipals = 1000

// Purpose is the plain-language purpose people read in the notice.
type Purpose struct {
	Code        string `json:"code"`
	Title       string `json:"title"`
	Description string `json:"description"`
	// Translations by language code (e.g. "hi"), optional.
	Translations map[string]Text `json:"translations,omitempty"`
}

// Text is a translated title and description.
type Text struct {
	Title       string `json:"title"`
	Description string `json:"description"`
}

var codePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)

// Validate checks the terms against the item's declaration and the access
// expiry being requested (zero when none is stated yet).
func (c Consent) Validate(pd PersonalData, accessExpiry time.Time, now time.Time) error {
	var errs []error
	if !codePattern.MatchString(c.Purpose.Code) {
		errs = append(errs, errors.New("consent.purpose.code must be lowercase letters, digits, - or _"))
	}
	if c.Purpose.Title == "" || c.Purpose.Description == "" {
		errs = append(errs, errors.New("consent.purpose needs a title and a description people can read"))
	}
	if len(c.Fields) == 0 {
		errs = append(errs, errors.New("consent.fields must name the personal fields needed"))
	}
	for _, f := range c.Fields {
		if !pd.HasField(f) {
			errs = append(errs, fmt.Errorf("consent.fields: %q is not a personal field of this item", f))
		}
	}
	if c.DurationDays < 1 || c.DurationDays > 3650 {
		errs = append(errs, errors.New("consent.durationDays must be between 1 and 3650"))
	} else if !accessExpiry.IsZero() && now.AddDate(0, 0, c.DurationDays).After(accessExpiry.Add(24*time.Hour)) {
		errs = append(errs, errors.New("consent.durationDays may not outlast the access grant"))
	}
	if c.Usage != "ONCE" && c.Usage != "ONGOING" {
		errs = append(errs, errors.New("consent.usage must be ONCE or ONGOING"))
	}
	if c.Principals != nil {
		if len(c.Principals) == 0 || len(c.Principals) > MaxPrincipals {
			errs = append(errs, fmt.Errorf("consent.principals must name between 1 and %d people, or be left out for the whole dataset", MaxPrincipals))
		}
		seen := map[string]bool{}
		for i, k := range c.Principals {
			switch {
			case k == "" || len(k) > 200 || strings.TrimSpace(k) != k:
				errs = append(errs, fmt.Errorf("consent.principals[%d] must be a key of at most 200 characters", i))
			case seen[k]:
				errs = append(errs, fmt.Errorf("consent.principals[%d] %q is repeated", i, k))
			case pd.KeyType() != KeyTypeID:
				if _, _, ok := ContactForKey(pd, k); !ok {
					errs = append(errs, fmt.Errorf("consent.principals[%d] is not a valid %s", i, strings.ToLower(pd.KeyType())))
				}
			}
			seen[k] = true
		}
	}
	return errors.Join(errs...)
}

// ConsentFrom reads the "consent" key of an access request's constraints.
// ok is false when there is none.
func ConsentFrom(constraints json.RawMessage) (c Consent, ok bool, err error) {
	if len(constraints) == 0 {
		return c, false, nil
	}
	var wrap struct {
		Consent *Consent `json:"consent"`
	}
	if err := json.Unmarshal(constraints, &wrap); err != nil {
		return c, false, fmt.Errorf("constraints: %w", err)
	}
	if wrap.Consent == nil {
		return c, false, nil
	}
	return *wrap.Consent, true, nil
}

// Topics dx-acl-go publishes on its events exchange.
const (
	TopicGranted = "access_request.granted"
	TopicRevoked = "access_request.revoked"
)

// Typed topics for platform/events producers and consumers.
var (
	GrantedTopic = dxevents.NewTopic[Event](TopicGranted)
	RevokedTopic = dxevents.NewTopic[Event](TopicRevoked)
)

// Event is published, in the same transaction as the decision, when an
// access request for a PII item is granted or revoked.
type Event struct {
	RequestID string `json:"requestId"`
	PolicyID  string `json:"policyId,omitempty"`
	ItemID    string `json:"itemId"`
	ItemName  string `json:"itemName,omitempty"`
	// Provider and consumer organisations (DX organisation ids). They name
	// the parties in the consent manager (party external_ref).
	ProviderOrgID   string `json:"providerOrgId"`
	ProviderOrgName string `json:"providerOrgName,omitempty"`
	ProviderUserID  string `json:"providerUserId"`
	// ProviderEmail and ConsumerEmail are business contacts. The consent
	// manager uses them when it has to create a party it does not know yet;
	// for the AIU it is the contact people see in the notice until a tenant
	// administrator replaces it.
	ProviderEmail   string `json:"providerEmail,omitempty"`
	ConsumerOrgID   string `json:"consumerOrgId"`
	ConsumerOrgName string `json:"consumerOrgName,omitempty"`
	ConsumerUserID  string `json:"consumerUserId"`
	ConsumerEmail   string `json:"consumerEmail,omitempty"`
	// DecidedBy is who approved or revoked it.
	DecidedBy    string       `json:"decidedBy"`
	Consent      Consent      `json:"consent"`
	PersonalData PersonalData `json:"personalData"`
	ExpiresAt    time.Time    `json:"expiresAt"`
	OccurredAt   time.Time    `json:"occurredAt"`
}

// Validate checks an event before it is acted on.
func (e Event) Validate() error {
	var errs []error
	for name, v := range map[string]string{"requestId": e.RequestID, "itemId": e.ItemID,
		"providerOrgId": e.ProviderOrgID, "consumerOrgId": e.ConsumerOrgID} {
		if v == "" {
			errs = append(errs, fmt.Errorf("%s is required", name))
		}
	}
	if err := e.PersonalData.Validate(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// RowFilter is attached by dx-acl-go /verify to a PII policy it allows. A data
// plane releases only records whose Field value is in Keys. All reports that
// every person on the provider's roster has consented, which a whole-file
// download requires.
//
// A PII item released to a non-owner without a RowFilter must be refused: the
// filter is mandatory, not advisory.
type RowFilter struct {
	Field string   `json:"field"`
	Keys  []string `json:"keys"`
	All   bool     `json:"all"`
	// Total is the roster size, for reporting.
	Total int `json:"total"`
	// AccessRequestID names the grant the filter comes from; a data plane
	// reports what it released under it (SharedEvent).
	AccessRequestID string `json:"accessRequestId,omitempty"`
	// PurposeCode is the protocol purpose code (UPPER_SNAKE) records are
	// released for.
	PurposeCode string `json:"purposeCode,omitempty"`
	// Basis gives, per released key, the consent artefact and the subject
	// token the AIU knows the person by. A data plane puts it on each record
	// as dpdp_ref (data-ref.schema.json, DL-003), so the AIU can stop and
	// erase per artefact when a directive arrives.
	Basis map[string]SubjectBasis `json:"basis,omitempty"`
	// LawfulBasis, when set, releases every record without consent under a
	// legitimate use (Act s.7) or an exemption (s.17): one of
	// LawfulBasisCodes (lawful-basis/1, DL-008). Keys are then not used.
	LawfulBasis string `json:"lawfulBasis,omitempty"`
}

// SubjectBasis is the consent behind one released person's records.
type SubjectBasis struct {
	ArtefactID string `json:"artefactId"`
	// SubjectToken is the opaque token the AIU knows the person by
	// (sub_<hex>), never the roster key.
	SubjectToken string `json:"subjectToken"`
}

// Unrestricted reports whether every record may be released: a lawful basis
// other than consent.
func (rf RowFilter) Unrestricted() bool { return rf.LawfulBasis != "" }

// DataRef is the basis reference a released record carries
// (data-ref.schema.json, DL-003).
type DataRef struct {
	Basis       RefBasis   `json:"basis"`
	SubjectRef  SubjectRef `json:"subject_ref"`
	PurposeCode string     `json:"purpose_code"`
}

// RefBasis is CONSENT with an artefact, or LAWFUL_BASIS with a code.
type RefBasis struct {
	Type       string `json:"type"`
	ArtefactID string `json:"artefact_id,omitempty"`
	Code       string `json:"code,omitempty"`
}

// SubjectRef is the opaque subject reference: CM_TOKEN (the consent
// manager's token) or FID_ID (a fiduciary-minted id, lawful-basis/1).
type SubjectRef struct {
	Scheme string `json:"scheme"`
	ID     string `json:"id"`
}

// RefFor is the basis reference of a record whose principal key is key.
// fidID mints the FID_ID for a record released on a lawful basis. ok is
// false when the record must not be released.
func (rf RowFilter) RefFor(key string, fidID func(string) string) (DataRef, bool) {
	purpose := rf.PurposeCode
	if purpose == "" {
		purpose = "UNSPECIFIED"
	}
	if rf.Unrestricted() {
		return DataRef{Basis: RefBasis{Type: "LAWFUL_BASIS", Code: rf.LawfulBasis},
			SubjectRef: SubjectRef{Scheme: "FID_ID", ID: fidID(key)}, PurposeCode: purpose}, true
	}
	b, ok := rf.Basis[key]
	if !ok {
		return DataRef{}, false
	}
	return DataRef{Basis: RefBasis{Type: "CONSENT", ArtefactID: b.ArtefactID},
		SubjectRef: SubjectRef{Scheme: "CM_TOKEN", ID: b.SubjectToken}, PurposeCode: purpose}, true
}

// LawfulBasisCodes are the legitimate uses of Act s.7(a)-(i) and the
// exemptions of s.17(1)(a)-(f), in order (spec section 8, lawful-basis/1).
var LawfulBasisCodes = []string{
	"VOLUNTARY_PROVISION", "STATE_BENEFIT", "STATE_FUNCTION", "LEGAL_OBLIGATION", "JUDICIAL_ORDER",
	"MEDICAL_EMERGENCY", "PUBLIC_HEALTH", "DISASTER_RESPONSE", "EMPLOYMENT",
	"EXEMPT_LEGAL_CLAIM", "EXEMPT_COURT_OR_REGULATOR", "EXEMPT_OFFENCE_PREVENTION", "EXEMPT_OFFSHORE_CONTRACT",
	"EXEMPT_COURT_APPROVED_SCHEME", "EXEMPT_DEFAULTER_ASSETS",
}

// LawfulBasis is the "lawfulBasis" key of an access request's constraints:
// the AIU's claim that its use rests on a basis other than consent. The
// provider who approves the request accepts the claim; no person is asked.
type LawfulBasis struct {
	Code string `json:"code"`
	// Justification is the AIU's statement of why the basis applies, kept
	// with the grant for audit.
	Justification string `json:"justification"`
	// PurposeCode names the use, as a purpose code would.
	PurposeCode string `json:"purposeCode,omitempty"`
}

// Validate checks a lawful-basis claim.
func (l LawfulBasis) Validate() error {
	var errs []error
	if !slices.Contains(LawfulBasisCodes, l.Code) {
		errs = append(errs, fmt.Errorf("lawfulBasis.code must be one of %v", LawfulBasisCodes))
	}
	if len(l.Justification) < 10 || len(l.Justification) > 2000 {
		errs = append(errs, errors.New("lawfulBasis.justification must say, in 10 to 2000 characters, why the basis applies"))
	}
	if l.PurposeCode != "" && !codePattern.MatchString(l.PurposeCode) {
		errs = append(errs, errors.New("lawfulBasis.purposeCode must be lowercase letters, digits, - or _"))
	}
	return errors.Join(errs...)
}

// LawfulBasisFrom reads the "lawfulBasis" key of an access request's
// constraints. ok is false when there is none.
func LawfulBasisFrom(constraints json.RawMessage) (l LawfulBasis, ok bool, err error) {
	if len(constraints) == 0 {
		return l, false, nil
	}
	var wrap struct {
		LawfulBasis *LawfulBasis `json:"lawfulBasis"`
	}
	if err := json.Unmarshal(constraints, &wrap); err != nil {
		return l, false, fmt.Errorf("constraints: %w", err)
	}
	if wrap.LawfulBasis == nil {
		return l, false, nil
	}
	return *wrap.LawfulBasis, true, nil
}

// ProtocolCode is the UPPER_SNAKE protocol form of a purpose or field code
// (subsidy-ar1 -> SUBSIDY_AR1, landRecord -> LAND_RECORD), as the consent
// manager writes it in artefacts.
func ProtocolCode(s string) string {
	var b strings.Builder
	prevLower := false
	for _, r := range s {
		switch {
		case unicode.IsUpper(r):
			if prevLower {
				b.WriteByte('_')
			}
			b.WriteRune(r)
			prevLower = false
		case unicode.IsLower(r) || unicode.IsDigit(r):
			b.WriteRune(unicode.ToUpper(r))
			prevLower = unicode.IsLower(r) || unicode.IsDigit(r)
		default:
			b.WriteByte('_')
			prevLower = false
		}
	}
	out := strings.Trim(strings.ReplaceAll(b.String(), "__", "_"), "_")
	if out == "" || out[0] < 'A' || out[0] > 'Z' {
		out = "C_" + out
	}
	for len(out) < 3 {
		out += "_X"
	}
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

// SharedEvent is what a data plane reports after it released PII records
// under a grant: whose records, which fields, when. The consent manager turns
// it into sharing records (share notices) per consent. It carries roster
// keys, not personal data content.
type SharedEvent struct {
	AccessRequestID string    `json:"accessRequestId"`
	ItemID          string    `json:"itemId"`
	SubjectKeys     []string  `json:"subjectKeys"`
	Fields          []string  `json:"fields,omitempty"`
	Channel         string    `json:"channel"`
	SharedAt        time.Time `json:"sharedAt"`
}

// TopicShared is the topic of SharedEvent, on the same exchange as the
// access-request events.
const TopicShared = "data.shared"

// SharedTopic is the typed topic of SharedEvent.
var SharedTopic = dxevents.NewTopic[SharedEvent](TopicShared)

// ReasonConsentIncomplete is the deny reason for a whole-dataset release
// (e.g. a file download) when not everyone has consented.
const ReasonConsentIncomplete = "consent_incomplete"
