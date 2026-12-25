package logview

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	tm "github.com/tangine/tangine/go/pkg/tangine"
)

type server struct {
	loki, grafana, roleURL string
	services               []string
	auth, web              *http.Client
	srv                    *http.Server
	busy                   chan struct{}
}

var active atomic.Pointer[server]

func configTLS(prefix string, cert, key, ca string) (tls.Certificate, *x509.CertPool, error) {
	pair, err := tls.LoadX509KeyPair(os.Getenv(prefix+cert), os.Getenv(prefix+key))
	pool := x509.NewCertPool()
	pem, e := os.ReadFile(os.Getenv(prefix + ca))
	if err != nil || e != nil || !pool.AppendCertsFromPEM(pem) {
		return pair, nil, errors.New("mTLS 인증서 설정 오류")
	}
	return pair, pool, nil
}
func endpoint(v string, secure bool) bool {
	u, e := url.Parse(v)
	return e == nil && u.Host != "" && u.User == nil && u.Opaque == "" && u.RawQuery == "" && !u.ForceQuery && u.Path == "" && u.Fragment == "" && (u.Scheme == "https" || (!secure && u.Scheme == "http"))
}
func noRedirect(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }

func Open(_ tm.Context, _ tm.Backing) error {
	srv := &server{loki: os.Getenv("LOGMAN_LOKI_URL"), grafana: os.Getenv("LOGMAN_GRAFANA_URL"), roleURL: os.Getenv("LOGMAN_ROLEMAN_URL"), busy: make(chan struct{}, 1)}
	if !endpoint(srv.loki, false) || !endpoint(srv.grafana, false) || !endpoint(srv.roleURL, true) {
		return errors.New("서비스 주소 설정 오류")
	}
	srv.services = strings.Split(os.Getenv("LOGMAN_AUDIT_SERVICES"), ",")
	if len(srv.services) > 32 {
		return errors.New("허용 대상 수 초과")
	}
	for _, v := range srv.services {
		if len(v) > 63 || !tailServiceRE.MatchString(v) || strings.ToLower(v) != v {
			return errors.New("감사 범위 설정 오류")
		}
	}
	pair, pool, e := configTLS("LOGMAN_", "TLS_CERT_FILE", "TLS_KEY_FILE", "CLIENT_CA_FILE")
	if e != nil {
		return e
	}
	client, roots, e := configTLS("LOGMAN_ROLEMAN_", "CERT_FILE", "KEY_FILE", "CA_FILE")
	if e != nil {
		return e
	}
	srv.auth = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{client}, RootCAs: roots}}, Timeout: 2 * time.Second, CheckRedirect: noRedirect}
	srv.web = &http.Client{Transport: &http.Transport{MaxConnsPerHost: 16, MaxIdleConnsPerHost: 16, IdleConnTimeout: time.Minute}, Timeout: 20 * time.Second, CheckRedirect: noRedirect}
	l, e := net.Listen("tcp", ":8443")
	if e != nil {
		return errors.New("감사 포트 시작 실패")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/tail", srv.audit)
	srv.srv = &http.Server{Handler: mux, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16384}
	active.Store(srv)
	go func() {
		if e := srv.srv.ServeTLS(l, "", ""); e != nil && !errors.Is(e, http.ErrServerClosed) {
			fmt.Fprintln(os.Stderr, "audit_listener_stopped")
			os.Exit(1)
		}
	}()
	return nil
}

func Close(_ tm.Context, _ tm.Backing) error {
	srv := active.Swap(nil)
	if srv == nil {
		return nil
	}
	srv.web.CloseIdleConnections()
	srv.auth.CloseIdleConnections()
	return srv.srv.Close()
}

func (s *server) allow(ctx context.Context, service, session string) (bool, int64, error) {
	var id [16]byte
	if _, e := rand.Read(id[:]); e != nil {
		return false, 0, e
	}
	key := hex.EncodeToString(id[:])
	input, _ := json.Marshal(map[string]any{"request_id": key, "actor": "tomun/auditman", "session": "stream/" + session, "resource": "log/" + service + "/" + service + "/live", "action": "read", "paths": []string{}, "conditions_ok": true})
	req, e := http.NewRequestWithContext(ctx, "POST", s.roleURL+"/v1/authorize", bytes.NewReader(input))
	if e != nil {
		return false, 0, e
	}
	req.Header.Set("Content-Type", "application/json")
	resp, e := s.auth.Do(req)
	if e != nil {
		return false, 0, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return false, 0, errors.New("authorization unavailable")
	}
	var a struct {
		ID       string `json:"request_id"`
		Decision string
		Version  int64
		Trace    []string
	}
	raw, e := io.ReadAll(io.LimitReader(resp.Body, 16385))
	if e != nil || len(raw) > 16384 || json.Unmarshal(raw, &a) != nil || a.ID != key || a.Version < 1 || len(a.Trace) == 0 {
		return false, 0, errors.New("decision invalid")
	}
	for _, step := range a.Trace {
		if strings.TrimSpace(step) == "" {
			return false, 0, errors.New("trace invalid")
		}
	}
	if a.Decision == "deny" || a.Decision == "insufficient" {
		return false, a.Version, nil
	}
	if a.Decision != "allow" {
		return false, 0, errors.New("unknown decision")
	}
	return true, a.Version, nil
}

func (s *server) audit(w http.ResponseWriter, r *http.Request) {
	if !tailAllowed(r) || r.Method != "GET" || r.URL.RequestURI() != "/v1/tail" {
		w.WriteHeader(403)
		return
	}
	select {
	case s.busy <- struct{}{}:
		defer func() { <-s.busy }()
	default:
		w.WriteHeader(429)
		return
	}
	var session [16]byte
	if _, e := rand.Read(session[:]); e != nil {
		w.WriteHeader(503)
		return
	}
	started := time.Now()
	sessionID := hex.EncodeToString(session[:])
	services, version, e := s.auditScope(r.Context(), sessionID)
	if e != nil {
		w.WriteHeader(503)
		return
	}
	if len(services) == 0 {
		w.WriteHeader(403)
		return
	}
	view := &server{loki: s.loki, services: services}
	w.Header().Set("X-Roleman-Version", strconv.FormatInt(version, 10))
	lim := defaultTailLimits
	if h := r.Header.Values("X-Logman-Renewal"); len(h) == 1 && h[0] == "v1" {
		lease := &tailLease{version: version, until: started.Add(grantDuration), renewAt: started.Add(renewAfter)}
		lease.renew = func(ctx context.Context) bool {
			next, v, err := s.auditScope(ctx, sessionID)
			return err == nil && v == version && slices.Equal(next, services)
		}
		for _, cert := range r.TLS.VerifiedChains[0] {
			lim.duration = min(lim.duration, time.Until(cert.NotAfter))
		}
		if lim.duration <= 0 {
			w.WriteHeader(403)
			return
		}
		lim.lease = lease
		w.Header().Set("X-Logman-Renewal", "v1")
		w.Header().Set("X-Logman-Expires", strconv.FormatInt(lease.until.UnixMilli(), 10))
	} else {
		lim.duration = grantDuration
	}
	view.tailWith(w, r, lim)
}

// 조회 권한이 없는 대상도 같은 정책 버전에서 판정했는지 확인한다.
func (s *server) auditScope(parent context.Context, session string) ([]string, int64, error) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	var services []string
	var version int64
	for _, service := range s.services {
		allowed, v, err := s.allow(ctx, service, session)
		if err != nil || (version != 0 && v != version) {
			return nil, 0, errors.New("authorization inconsistent")
		}
		version = v
		if allowed {
			services = append(services, service)
		}
	}
	return services, version, ctx.Err()
}
