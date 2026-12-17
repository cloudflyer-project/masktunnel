package masktunnel

import (
	"bufio"
	"bytes"
	"testing"

	"github.com/valyala/fasthttp"
)

func parseRawRequest(t *testing.T, raw string) *fasthttp.Request {
	t.Helper()
	req := new(fasthttp.Request)
	if err := req.Read(bufio.NewReader(bytes.NewReader([]byte(raw)))); err != nil {
		t.Fatalf("failed to parse raw request: %v", err)
	}
	return req
}

func TestOrderedRequestHeadersMergeRepeatedCookies(t *testing.T) {
	raw := "GET /x HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"Cookie: alpha=1\r\n" +
		"Cookie: beta=2\r\n" +
		"Cookie: gamma=3\r\n" +
		"User-Agent: test-agent\r\n\r\n"

	headers := buildOrderedRequestHeaders(parseRawRequest(t, raw))

	cookieValues := make([]string, 0, 1)
	hasUserAgent := false
	for _, header := range headers {
		switch header[0] {
		case "Cookie":
			cookieValues = append(cookieValues, header[1])
		case "User-Agent":
			hasUserAgent = true
		}
	}

	if len(cookieValues) != 1 {
		t.Fatalf("expected exactly one Cookie header, got %d: %v", len(cookieValues), cookieValues)
	}
	if cookieValues[0] != "alpha=1; beta=2; gamma=3" {
		t.Fatalf("unexpected merged cookie header: %q", cookieValues[0])
	}
	if !hasUserAgent {
		t.Fatalf("expected User-Agent to be preserved, got %v", headers)
	}
}

func TestBuildCookieHeadersOmitsMissingCookie(t *testing.T) {
	raw := "GET /x HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test-agent\r\n\r\n"
	if headers := buildCookieHeaders(parseRawRequest(t, raw)); headers != nil {
		t.Fatalf("expected no cookie headers without a Cookie field, got %v", headers)
	}

	withCookie := "GET /x HTTP/1.1\r\nHost: example.com\r\nCookie: alpha=1\r\nCookie: beta=2\r\n\r\n"
	headers := buildCookieHeaders(parseRawRequest(t, withCookie))
	if len(headers) != 1 || headers[0][0] != "Cookie" || headers[0][1] != "alpha=1; beta=2" {
		t.Fatalf("unexpected websocket cookie headers: %v", headers)
	}
}
