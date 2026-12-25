package logview

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

const goodLine = `{"timestamp":"2026-12-25T01:02:03Z","service":"api-1","version":"1.2.3","level":"info","event":"request.done","trace_id":"0123456789abcdef0123456789abcdef","operation":"get_user","result":"ok","reason":"","duration_ms":12.5}`

// mockLoki는 메시지를 보낸 뒤 hold면 상대가 끊을 때까지 기다리고, 아니면 바로 끊는다.
func mockLoki(t *testing.T, hold bool, frames ...string) (string, <-chan *url.URL) {
	t.Helper()
	seen := make(chan *url.URL, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.URL
		up := websocket.Upgrader{}
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for _, frame := range frames {
			if conn.WriteMessage(websocket.TextMessage, []byte(frame)) != nil {
				return
			}
		}
		if hold {
			_, _, _ = conn.ReadMessage()
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL, seen
}

func lokiMessage(t *testing.T, service string, lines ...string) string {
	t.Helper()
	values := [][]string{}
	for _, line := range lines {
		values = append(values, []string{"1", line})
	}
	data, err := json.Marshal(map[string]any{"streams": []any{
		map[string]any{"stream": map[string]string{"service_name": service}, "values": values},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func tailRequest(t *testing.T, ids ...string) *http.Request {
	t.Helper()
	cert := &x509.Certificate{}
	for _, id := range ids {
		u, err := url.Parse(id)
		if err != nil {
			t.Fatal(err)
		}
		cert.URIs = append(cert.URIs, u)
	}
	r := httptest.NewRequest(http.MethodGet, "/v1/tail", nil)
	r.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{cert},
		VerifiedChains:   [][]*x509.Certificate{{cert}},
	}
	return r
}

func runTail(t *testing.T, loki string, lim tailLimits) *httptest.ResponseRecorder {
	t.Helper()
	s := &server{loki: loki, services: []string{"api-1", "worker"}}
	w := httptest.NewRecorder()
	s.tailWith(w, tailRequest(t, tailClientID), lim)
	return w
}

func wantGap(t *testing.T, body, reason string) {
	t.Helper()
	if !strings.Contains(body, `"reason":"`+reason+`"`) || !strings.Contains(body, `{"gap":`) {
		t.Fatalf("gap %q 없음: %s", reason, body)
	}
}

func TestTailRejects(t *testing.T) {
	noTLS := tailRequest(t, tailClientID)
	noTLS.TLS = nil
	unverified := tailRequest(t, tailClientID)
	unverified.TLS.VerifiedChains = nil
	query := tailRequest(t, tailClientID)
	query.URL.RawQuery = "query=x"
	post := tailRequest(t, tailClientID)
	post.Method = http.MethodPost

	cases := map[string]struct {
		r    *http.Request
		code int
	}{
		"no tls":     {noTLS, http.StatusForbidden},
		"unverified": {unverified, http.StatusForbidden},
		"no uri":     {tailRequest(t), http.StatusForbidden},
		"other id":   {tailRequest(t, "spiffe://tongmun.com/ns/auditman/sa/other"), http.StatusForbidden},
		"two ids":    {tailRequest(t, tailClientID, "spiffe://tongmun.com/ns/x/sa/x"), http.StatusForbidden},
		"query":      {query, http.StatusBadRequest},
		"post":       {post, http.StatusMethodNotAllowed},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			s := &server{loki: "http://127.0.0.1:1", services: []string{"api-1"}}
			w := httptest.NewRecorder()
			s.tail(w, c.r)
			if w.Code != c.code {
				t.Fatalf("상태 %d, 기대 %d", w.Code, c.code)
			}
		})
	}
}

func TestTailForwardsOnlyValidatedFields(t *testing.T) {
	extra := strings.Replace(goodLine, `{`, `{"email":"SECRET",`, 1)
	loki, seen := mockLoki(t, false, lokiMessage(t, "api-1",
		extra,
		"SECRET raw text",
		strings.Replace(goodLine, "get_user", "SECRET user@example.com", 1),
		strings.Replace(goodLine, `"result":"ok",`, "", 1),
		strings.Replace(goodLine, "api-1", "worker", 1),
	))
	w := runTail(t, loki, defaultTailLimits)
	body := w.Body.String()

	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("응답 %d %v", w.Code, w.Header())
	}
	lines := strings.Split(strings.TrimSpace(body), "\n")
	if len(lines) != 3 || lines[0] != goodLine {
		t.Fatalf("출력: %s", body)
	}
	if strings.Contains(body, "SECRET") {
		t.Fatalf("원문 유출: %s", body)
	}
	wantGap(t, lines[1], "invalid_record")
	if !strings.Contains(lines[1], `"count":4`) {
		t.Fatalf("개수: %s", lines[1])
	}
	wantGap(t, lines[2], "disconnected")

	u := <-seen
	if u.Path != "/loki/api/v1/tail" || u.Query().Get("query") != `{service_name=~"api-1|worker"}` {
		t.Fatalf("Loki 요청: %s", u)
	}
}

func TestTailGaps(t *testing.T) {
	t.Run("dropped and invalid frame", func(t *testing.T) {
		loki, _ := mockLoki(t, false,
			`{"streams":[],"dropped_entries":[{"labels":{"a":"SECRET"},"timestamp":"1"},{"labels":{},"timestamp":"2"}]}`,
			`SECRET`)
		body := runTail(t, loki, defaultTailLimits).Body.String()
		wantGap(t, body, "dropped")
		wantGap(t, body, "invalid_frame")
		if !strings.Contains(body, `"count":2`) || strings.Contains(body, "SECRET") {
			t.Fatalf("출력: %s", body)
		}
	})
	t.Run("upstream error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "SECRET", http.StatusInternalServerError)
		}))
		defer srv.Close()
		w := runTail(t, srv.URL, defaultTailLimits)
		wantGap(t, w.Body.String(), "upstream_error")
		if w.Code != http.StatusBadGateway || strings.Contains(w.Body.String(), "SECRET") {
			t.Fatalf("응답 %d %s", w.Code, w.Body)
		}
	})
	t.Run("idle then duration limit", func(t *testing.T) {
		loki, _ := mockLoki(t, true)
		lim := defaultTailLimits
		lim.idle, lim.duration = 50*time.Millisecond, 500*time.Millisecond
		body := runTail(t, loki, lim).Body.String()
		wantGap(t, body, "no_data")
		wantGap(t, body, "duration_limit")
	})
	t.Run("byte limit", func(t *testing.T) {
		loki, _ := mockLoki(t, true, lokiMessage(t, "api-1", goodLine, goodLine, goodLine, goodLine, goodLine))
		lim := defaultTailLimits
		lim.bytes = 1000
		body := runTail(t, loki, lim).Body.String()
		wantGap(t, body, "byte_limit")
		if len(body) > lim.bytes {
			t.Fatalf("크기 %d", len(body))
		}
	})
	t.Run("oversized frame", func(t *testing.T) {
		loki, _ := mockLoki(t, true, lokiMessage(t, "api-1", goodLine))
		lim := defaultTailLimits
		lim.frame = 32
		wantGap(t, runTail(t, loki, lim).Body.String(), "disconnected")
	})
}

func TestTailCancel(t *testing.T) {
	loki, seen := mockLoki(t, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &server{loki: loki, services: []string{"api-1"}}
	done := make(chan struct{})
	r := tailRequest(t, tailClientID).WithContext(ctx)
	go func() {
		defer close(done)
		s.tail(httptest.NewRecorder(), r)
	}()
	<-seen
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("취소 후에도 끝나지 않음")
	}
}
func TestTailLeaseRejected(t *testing.T) {
	loki, _ := mockLoki(t, true)
	var calls atomic.Int32
	now := time.Now()
	lim := defaultTailLimits
	lim.duration = time.Second
	lim.lease = &tailLease{
		version: 3,
		until:   now.Add(500 * time.Millisecond),
		renewAt: now.Add(100 * time.Millisecond),
		renew: func(context.Context) bool {
			calls.Add(1)
			return false
		},
	}

	body := runTail(t, loki, lim).Body.String()

	if n := calls.Load(); n != 1 {
		t.Fatalf("갱신 호출 %d번, 기대 1번", n)
	}
	lines := strings.Split(strings.TrimSpace(body), "\n")
	wantGap(t, lines[len(lines)-1], "authorization_changed")
	if strings.Contains(body, `"renewed"`) {
		t.Fatalf("거절 뒤 갱신 줄 출력: %s", body)
	}
}

func TestTailLeaseRenewedOnce(t *testing.T) {
	loki, _ := mockLoki(t, true)
	var calls atomic.Int32
	now := time.Now()
	until := now.Add(500 * time.Millisecond)
	lim := defaultTailLimits
	lim.duration = time.Second
	lim.lease = &tailLease{
		version: 3,
		until:   until,
		renewAt: now.Add(100 * time.Millisecond),
		renew: func(context.Context) bool {
			calls.Add(1)
			return true
		},
	}

	body := runTail(t, loki, lim).Body.String()

	if n := calls.Load(); n != 1 {
		t.Fatalf("갱신 호출 %d번, 기대 1번", n)
	}
	renewed := 0
	for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
		var got struct {
			Renewed *int64 `json:"renewed"`
			Expires int64  `json:"expires_unix_ms"`
		}
		if err := json.Unmarshal([]byte(line), &got); err != nil {
			t.Fatalf("JSON 아님 %q: %v", line, err)
		}
		if got.Renewed == nil {
			continue
		}
		renewed++
		if *got.Renewed != 3 || got.Expires < until.UnixMilli() {
			t.Fatalf("갱신 줄: %s", line)
		}
	}
	if renewed != 1 {
		t.Fatalf("갱신 줄 %d개, 기대 1개: %s", renewed, body)
	}
}

func TestRenewalPreservesBudgetAndDeadline(t *testing.T) {
	w := httptest.NewRecorder()
	now := time.Now()
	lease := &tailLease{version: 3, until: now.Add(time.Second), renew: func(context.Context) bool { return true }}
	lim := defaultTailLimits
	lim.lease = lease
	out := &tailWriter{w: w, rc: http.NewResponseController(w), lim: lim, sent: 199, written: 99}
	if !out.renewLease(context.Background()) || out.sent != 199 || out.written <= 99 {
		t.Fatal("budget reset")
	}
	s := &server{services: []string{"api-1"}}
	n, ok := s.forward(context.Background(), out, []byte(lokiMessage(t, "api-1", goodLine, goodLine)))
	if ok || n != 1 || out.sent != 200 || out.renewLease(context.Background()) {
		t.Fatal("count limit")
	}
	lease.until = now
	if out.write([]byte(goodLine)) {
		t.Fatal("expired write")
	}
}
