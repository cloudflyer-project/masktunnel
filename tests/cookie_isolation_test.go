package test

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/cloudflyer-project/masktunnel"
)

func disableCookieTestEnvProxy(t *testing.T) {
	t.Helper()
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("http_proxy", "")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("https_proxy", "")
	t.Setenv("NO_PROXY", "*")
	t.Setenv("no_proxy", "*")
}

func cookieNames(values []string) []string {
	names := make([]string, 0)
	for _, value := range values {
		for _, part := range strings.Split(value, ";") {
			name, _, ok := strings.Cut(strings.TrimSpace(part), "=")
			if ok && name != "" {
				names = append(names, name)
			}
		}
	}
	return names
}

// cookieOriginEcho reports every cookie field it received and sets two
// response cookies, one of them HttpOnly, on /set-cookie.
func cookieOriginEcho(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/set-cookie" {
			w.Header().Add("Set-Cookie", "session_a=alpha; Path=/; HttpOnly")
			w.Header().Add("Set-Cookie", "session_b=beta; Path=/; Secure")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"cookies": cookieNames(r.Header.Values("Cookie")),
		})
	})
	origin := httptest.NewUnstartedServer(handler)
	origin.EnableHTTP2 = true
	origin.StartTLS()
	t.Cleanup(origin.Close)
	return origin, origin.URL
}

func startCookieIsolationProxy(t *testing.T) *masktunnel.Server {
	t.Helper()
	server := masktunnel.NewServer(&masktunnel.Config{Addr: "127.0.0.1", Port: "0"})
	errCh := make(chan error, 1)
	go func() { errCh <- server.Start() }()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && server.ActualAddr() == "" {
		time.Sleep(10 * time.Millisecond)
	}
	if server.ActualAddr() == "" {
		t.Fatalf("masktunnel did not report its listen address")
	}
	t.Cleanup(func() {
		_ = server.Stop()
		select {
		case <-errCh:
		case <-time.After(5 * time.Second):
		}
	})
	return server
}

func newCookieIsolationClient(t *testing.T, proxyAddr string) *http.Client {
	t.Helper()
	transport := &http.Transport{
		Proxy: func(*http.Request) (*url.URL, error) {
			return url.Parse("http://" + proxyAddr)
		},
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2: true,
	}
	return &http.Client{Transport: transport, Timeout: 20 * time.Second}
}

func doCookieRequest(t *testing.T, client *http.Client, target string, cookieFields ...string) ([]string, []string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		t.Fatalf("failed to create request: %v", err)
	}
	req.Header.Set("User-Agent", UserAgents["Chrome"])
	for _, field := range cookieFields {
		req.Header.Add("Cookie", field)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("cookie request to %s failed: %v", target, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected status 200 from %s, got %d", target, resp.StatusCode)
	}
	var payload struct {
		Cookies []string `json:"cookies"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("failed to decode origin response: %v", err)
	}
	return payload.Cookies, resp.Header.Values("Set-Cookie")
}

// TestCookieStateDoesNotLeakAcrossClients pins the isolation contract: a
// proxy-side jar must never replay a Set-Cookie from one client on a later
// request, and repeated Cookie fields must survive the hop unchanged.
func TestCookieStateDoesNotLeakAcrossClients(t *testing.T) {
	disableCookieTestEnvProxy(t)
	origin, target := cookieOriginEcho(t)
	_ = origin
	proxy := startCookieIsolationProxy(t)

	first := newCookieIsolationClient(t, proxy.ActualAddr())
	seen, setCookies := doCookieRequest(t, first, target+"/set-cookie", "alpha=1", "beta=2")
	if strings.Join(seen, ",") != "alpha,beta" {
		t.Fatalf("first request cookies changed: %v", seen)
	}
	if len(setCookies) != 2 {
		t.Fatalf("expected two Set-Cookie headers to reach the client, got %v", setCookies)
	}
	joined := strings.Join(setCookies, "\n")
	if !strings.Contains(joined, "session_a=alpha") || !strings.Contains(joined, "HttpOnly") {
		t.Fatalf("HttpOnly Set-Cookie was not preserved: %v", setCookies)
	}
	if !strings.Contains(joined, "session_b=beta") {
		t.Fatalf("second Set-Cookie was not preserved: %v", setCookies)
	}

	second := newCookieIsolationClient(t, proxy.ActualAddr())
	seen, _ = doCookieRequest(t, second, target+"/echo")
	if len(seen) != 0 {
		t.Fatalf("proxy leaked stored cookies to a new client: %v", seen)
	}

	seen, _ = doCookieRequest(t, second, target+"/echo", "alpha=1", "beta=2", "gamma=3")
	if strings.Join(seen, ",") != "alpha,beta,gamma" {
		t.Fatalf("repeated Cookie fields were not preserved: %v", seen)
	}
}
