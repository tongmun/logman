package logview

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFixedDashboard(t *testing.T) {
	var calls atomic.Int32
	g := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Tongmun-Local-Origin") != "" || r.Header.Get("Origin") != "" || !strings.HasPrefix(r.Header.Get("X-Webauth-User"), "reader-") || r.URL.RawQuery != "" {
			t.Error("untrusted metadata relayed")
		}
		var body struct {
			Queries []struct {
				Expr     string
				MaxLines int
			}
			From, To string
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || len(body.Queries) != 1 || body.Queries[0].Expr != `{service_name=~".+"}` || body.Queries[0].MaxLines != 200 {
			t.Error("query not pinned")
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, "{}")
	}))
	defer g.Close()
	s := &server{web: g.Client(), grafana: g.URL}
	req := httptest.NewRequest("POST", "https://test.invalid/logman/api/ds/query?unexpected=yes", strings.NewReader(`{"query":"not-forwarded"}`))
	req.Header.Set("Origin", "https://test.invalid")
	req.Header.Set("X-Tongmun-Email", "viewer@example.org")
	req.Header.Set("X-Webauth-User", "other")
	req.Header.Set("Cookie", "sample")
	req.Header.Set("Authorization", "sample")
	if _, _, e := s.read(context.Background(), req, "viewer@example.org", ""); e != nil {
		t.Fatal(e)
	}
	req.Header.Set("Origin", "https://other.invalid")
	if _, _, e := s.read(context.Background(), req, "viewer@example.org", ""); e == nil {
		t.Fatal("bad origin")
	}
	req.Header.Set("Origin", "https://test.invalid")
	req.Header.Add("X-Tongmun-Email", "viewer@example.org")
	if _, _, e := s.read(context.Background(), req, "viewer@example.org", ""); e == nil || calls.Load() != 1 {
		t.Fatal("duplicate identity")
	}
	req.Host = "localhost:18080"
	req.Header.Set("Origin", "http://localhost:18080")
	req.Header.Set("X-Tongmun-Local-Origin", "http://localhost:18080")
	req.Header.Set("X-Tongmun-Email", "local@localhost.invalid")
	if _, _, e := s.read(context.Background(), req, "local@localhost.invalid", ""); e != nil || calls.Load() != 2 {
		t.Fatalf("local query: %v", e)
	}
}

func peer(t *testing.T, id string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	u, e := url.Parse(id)
	if e != nil {
		t.Fatal(e)
	}
	b := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute), URIs: []*url.URL{u}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	raw, e := x509.CreateCertificate(rand.Reader, b, b, &k.PublicKey, k)
	if e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(raw)
	if e != nil {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: k}, pool
}

func mutual(t *testing.T, h http.HandlerFunc, id string) (string, *http.Client) {
	t.Helper()
	pair, pool := peer(t, id)
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	client := srv.Client()
	client.Timeout = 4 * time.Second
	client.Transport.(*http.Transport).TLSClientConfig.Certificates = []tls.Certificate{pair}
	return srv.URL, client
}

func TestRoleScopedTail(t *testing.T) {
	var revoke, mixed atomic.Bool
	role, auth := mutual(t, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			RequestID                        string `json:"request_id"`
			Actor, Resource, Session, Action string
		}
		if r.URL.Path != "/v1/authorize" || json.NewDecoder(r.Body).Decode(&req) != nil || req.Actor != "tomun/auditman" || req.Action != "read" || !strings.HasPrefix(req.Session, "stream/") {
			w.WriteHeader(403)
			return
		}
		d := "deny"
		if req.Resource == "log/api-1/api-1/live" && !revoke.Load() {
			d = "allow"
		}
		version := 3
		if d == "deny" && mixed.Load() {
			version = 4
		}
		fmt.Fprintf(w, `{"decision":"%s","request_id":"%s","version":%d,"trace":["test"]}`, d, req.RequestID, version)
	}, "spiffe://tongmun.com/ns/logman/sa/logman")
	loki, seen := mockLoki(t, false, lokiMessage(t, "api-1", goodLine))
	s := &server{loki: loki, roleURL: role, auth: auth, services: []string{"api-1", "other"}, busy: make(chan struct{}, 1)}
	endpoint, client := mutual(t, s.audit, tailClientID)
	res, e := client.Get(endpoint + "/v1/tail")
	if e != nil {
		t.Fatal(e)
	}
	raw, e := io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil || res.StatusCode != 200 || res.Header.Get("X-Roleman-Version") != "3" || !strings.Contains(string(raw), goodLine) {
		t.Fatalf("valid request %d %v", res.StatusCode, e)
	}
	if (<-seen).Query().Get("query") != `{service_name=~"api-1"}` {
		t.Error("wrong service scope")
	}
	if res.Header.Get("X-Logman-Renewal") != "" {
		t.Fatal("legacy negotiated without request")
	}
	req, _ := http.NewRequest("GET", endpoint+"/v1/tail", nil)
	req.Header.Set("X-Logman-Renewal", "v1")
	res, e = client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	raw, e = io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil || res.StatusCode != 200 || res.Header.Get("X-Logman-Renewal") != "v1" || res.Header.Get("X-Logman-Expires") == "" || !strings.Contains(string(raw), goodLine) {
		t.Fatal("negotiation")
	}
	<-seen
	mixed.Store(true)
	res, e = client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 503 {
		t.Fatal("mixed policy versions")
	}
	mixed.Store(false)
	revoke.Store(true)
	res, e = client.Get(endpoint + "/v1/tail")
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatalf("revocation: %d", res.StatusCode)
	}
}

func TestSameWebOrigin(t *testing.T) {
	const local = "http://localhost:18080"
	for _, tc := range []struct {
		host             string
		origins, markers []string
		want             bool
	}{
		{"logs.example", []string{"https://logs.example"}, nil, true},
		{"logs.example", []string{"http://logs.example"}, nil, false},
		{"logs.example", []string{"http://logs.example"}, []string{"http://logs.example"}, false},
		{"logs.example", []string{"https://other.example"}, nil, false},
		{"localhost:18080", []string{local}, []string{local}, true},
		{"localhost:65535", []string{"http://localhost:65535"}, []string{"http://localhost:65535"}, true},
		{"localhost:18080", []string{local}, nil, false},
		{"localhost:18080", nil, []string{local}, false},
		{"localhost:18080", []string{local, local}, []string{local}, false},
		{"localhost:18080", []string{local}, []string{local, local}, false},
		{"localhost:18080", []string{local}, []string{"http://localhost:18081"}, false},
		{"localhost:18081", []string{local}, []string{local}, false},
		{"localhost:18080", []string{"https://localhost:18080"}, []string{local}, false},
		{"localhost:018080", []string{"http://localhost:018080"}, []string{"http://localhost:018080"}, false},
		{"localhost:80", []string{"http://localhost:80"}, []string{"http://localhost:80"}, false},
		{"localhost:65536", []string{"http://localhost:65536"}, []string{"http://localhost:65536"}, false},
	} {
		r := httptest.NewRequest(http.MethodPost, "/logman/api/ds/query", nil)
		r.Host = tc.host
		r.Header["Origin"] = tc.origins
		r.Header["X-Tongmun-Local-Origin"] = tc.markers
		if _, ok := fixed(r, "", time.Now()); ok != tc.want {
			t.Errorf("host=%q origin=%q local=%q want=%v", tc.host, tc.origins, tc.markers, tc.want)
		}
	}
}
