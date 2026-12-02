package httpx

import "testing"

// A bare token keeps the fleet form urn:dx:<space>:success / :created.
func TestURNSpaceTokenKeepsFleetForm(t *testing.T) {
	s := URNSpace("rs")
	if s.Success() != "urn:dx:rs:success" || s.Created() != "urn:dx:rs:created" {
		t.Fatalf("got %q %q", s.Success(), s.Created())
	}
}

// A space ending in ':' is a Java urnPrefix (e.g. "dx:dataplane:"): the type is
// prefix + Java HttpStatusCode path, and Java's CREATED path is "success".
func TestURNSpaceJavaPrefix(t *testing.T) {
	s := URNSpace("dx:dataplane:")
	if s.Success() != "dx:dataplane:success" || s.Created() != "dx:dataplane:success" {
		t.Fatalf("got %q %q", s.Success(), s.Created())
	}
}
