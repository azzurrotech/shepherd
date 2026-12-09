// Temporary live smoke-test client for a running shepherd instance.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

var failures int

func check(name string, cond bool, detail string) {
	if cond {
		fmt.Printf("PASS %s\n", name)
	} else {
		failures++
		fmt.Printf("FAIL %s — %s\n", name, detail)
	}
}

func main() {
	base, key := os.Args[1], os.Args[2]
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	req := func(method, path, auth string, body string) (int, string, http.Header) {
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		r, _ := http.NewRequest(method, base+path, rd)
		if auth != "" {
			r.Header.Set("Authorization", "Bearer "+auth)
		}
		res, err := client.Do(r)
		if err != nil {
			check("request "+path, false, err.Error())
			return 0, "", http.Header{}
		}
		defer res.Body.Close()
		data, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(data), res.Header
	}

	code, body, hdr := req("GET", "/healthz", "", "")
	check("healthz 200 ok", code == 200 && strings.Contains(body, `"status":"ok"`), fmt.Sprintf("%d %s", code, body))

	code, _, _ = req("GET", "/api/v1/status", "", "")
	check("api without key → 401", code == 401, fmt.Sprintf("got %d", code))

	code, body, hdr = req("GET", "/", "", "")
	check("dashboard serves HTML", code == 200 && strings.Contains(body, "shepherd"), fmt.Sprintf("%d", code))
	check("security headers present", hdr.Get("X-Content-Type-Options") == "nosniff" && hdr.Get("X-Frame-Options") == "DENY" && hdr.Get("Content-Security-Policy") != "", fmt.Sprintf("%v", hdr))

	code, body, _ = req("GET", "/openapi.json", "", "")
	var spec map[string]any
	check("openapi served", code == 200 && json.Unmarshal([]byte(body), &spec) == nil && spec["openapi"] != nil, fmt.Sprintf("%d", code))

	code, body, _ = req("POST", "/api/v1/keys", key, `{"scopes":["admin"],"ttl_hours":2}`)
	var issued struct {
		Key  string `json:"key"`
		Meta struct{ ID string } `json:"meta"`
	}
	check("issue key → 201", code == 201 && json.Unmarshal([]byte(body), &issued) == nil && strings.HasPrefix(issued.Key, "shep."), fmt.Sprintf("%d %s", code, body))

	code, _, _ = req("POST", "/api/v1/keys/"+issued.Meta.ID+"/block", key, "")
	check("block key → 200", code == 200, fmt.Sprintf("%d", code))

	code, body, _ = req("POST", "/api/v1/magic-links", key, `{"path":"/welcome"}`)
	var link struct {
		Link struct{ URL string } `json:"link"`
	}
	check("issue magic link → 201", code == 201 && json.Unmarshal([]byte(body), &link) == nil && strings.HasPrefix(link.Link.URL, "/magic?"), fmt.Sprintf("%d %s", code, body))

	code, _, hdr = req("GET", link.Link.URL, "", "")
	check("consume magic link → 302 /welcome", code == 302 && hdr.Get("Location") == "/welcome", fmt.Sprintf("%d loc=%q", code, hdr.Get("Location")))

	code, _, _ = req("GET", link.Link.URL, "", "")
	check("replay magic link → 410", code == 410, fmt.Sprintf("got %d", code))

	code, body, _ = req("GET", "/api/v1/status", key, "")
	var st struct {
		Keys struct{ Total, Blocked int } `json:"keys"`
	}
	check("status shows blocked key", code == 200 && json.Unmarshal([]byte(body), &st) == nil && st.Keys.Total >= 1 && st.Keys.Blocked >= 1, fmt.Sprintf("%d %s", code, body))

	if failures > 0 {
		fmt.Printf("SMOKE FAILED (%d)\n", failures)
		os.Exit(1)
	}
	fmt.Println("SMOKE OK")
}
