package magiclink

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func newIssuer() *Issuer { return NewIssuer("test-secret-at-least-thirty-two-bytes!!") }

func TestIssueAndConsumeOnce(t *testing.T) {
	i := newIssuer()
	link, err := i.Issue("/welcome", time.Minute)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	q, err := url.ParseQuery(strings.TrimPrefix(link.URL, "/magic?"))
	if err != nil {
		t.Fatal(err)
	}
	path, err := i.Consume(q)
	if err != nil || path != "/welcome" {
		t.Fatalf("Consume = (%q, %v), want /welcome", path, err)
	}
	if _, err := i.Consume(q); !errors.Is(err, ErrAlreadyUsed) {
		t.Fatalf("second consume should be ErrAlreadyUsed, got %v", err)
	}
}

func TestConsumeRejectsTamperedTarget(t *testing.T) {
	i := newIssuer()
	link, _ := i.Issue("/welcome", time.Minute)
	q, _ := url.ParseQuery(strings.TrimPrefix(link.URL, "/magic?"))
	q.Set("path", "/admin")
	if _, err := i.Consume(q); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("want ErrBadSignature, got %v", err)
	}
}

func TestConsumeRejectsExpired(t *testing.T) {
	i := newIssuer()
	link, _ := i.Issue("/x", time.Millisecond)
	time.Sleep(10 * time.Millisecond)
	q, _ := url.ParseQuery(strings.TrimPrefix(link.URL, "/magic?"))
	if _, err := i.Consume(q); !errors.Is(err, ErrExpired) {
		t.Fatalf("want ErrExpired, got %v", err)
	}
}

func TestConsumeUnknownLink(t *testing.T) {
	i := newIssuer()
	exp := time.Now().Add(time.Minute).Unix()
	q := url.Values{
		"token": {"x"},
		"path": {"/p"},
		"exp":  {strconv.FormatInt(exp, 10)},
		"sig":  {i.sign("x", "/p", exp)},
	}
	if _, err := i.Consume(q); !errors.Is(err, ErrUnknownLink) {
		t.Fatalf("want ErrUnknownLink, got %v", err)
	}
}

func TestConsumeMissingParams(t *testing.T) {
	i := newIssuer()
	if _, err := i.Consume(url.Values{}); !errors.Is(err, ErrMissingParams) {
		t.Fatalf("want ErrMissingParams, got %v", err)
	}
}

func TestIssueRejectsBadPaths(t *testing.T) {
	i := newIssuer()
	for _, p := range []string{"//evil.com", "https://evil.com", "/a\\b", "", "nope"} {
		if _, err := i.Issue(p, time.Minute); !errors.Is(err, ErrInvalidPath) {
			t.Errorf("path %q should be rejected, got %v", p, err)
		}
	}
}

func TestValidPath(t *testing.T) {
	if !ValidPath("/ok") || ValidPath("//x") || ValidPath("x") {
		t.Error("ValidPath misbehaves")
	}
}
