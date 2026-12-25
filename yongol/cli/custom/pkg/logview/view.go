package logview

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/mail"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	tm "github.com/tangine/tangine/go/pkg/tangine"
	service "github.com/tangine/tangstd/go/pkg/errors"
)

const home = `<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=/logman/d/logman/overview?kiosk&amp;theme=light"><meta name="viewport" content="width=device-width, initial-scale=1"><title>운영 로그 · 통문</title></head><body><a href="/logman/d/logman/overview?kiosk&amp;theme=light">운영 로그 보기</a></body></html>`
const logQuery = `{"queries":[{"refId":"A","datasource":{"type":"loki","uid":"loki"},"expr":"{service_name=~\".+\"}","maxLines":200,"queryType":"range","intervalMs":500,"maxDataPoints":1408}],"from":"%d","to":"%d"}`

var staticName = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]{0,199}\.(js|css|woff2|svg|png)$`)
var getPaths = map[string]bool{
	"/logman/d/logman/overview": true, "/logman/public/plugins/loki/module.js": true,
	"/logman/apis/preferences.grafana.app/v1/namespaces/default/preferences/merged":  true,
	"/logman/apis/discovery/v1alpha2/manifests":                                      true,
	"/logman/apis/dashboard.grafana.app/":                                            true,
	"/logman/apis/dashboard.grafana.app/v2/namespaces/default/dashboards/logman/dto": true,
}

// 통문은 외부 입력의 로컬 표시를 버리고 루프백 전용 리스너에서만 이 헤더를 채운다.
func sameWebOrigin(r *http.Request) bool {
	origins := r.Header.Values("Origin")
	if len(origins) != 1 {
		return false
	}
	local := r.Header.Values("X-Tongmun-Local-Origin")
	if len(local) == 0 {
		return strings.EqualFold(origins[0], "https://"+r.Host)
	}
	port, ok := strings.CutPrefix(r.Host, "localhost:")
	n, err := strconv.ParseUint(port, 10, 16)
	return ok && err == nil && n >= 1024 && port == strconv.FormatUint(n, 10) &&
		len(local) == 1 && local[0] == "http://"+r.Host && origins[0] == local[0]
}

func fixed(r *http.Request, asset string, now time.Time) (body string, ok bool) {
	if r.URL.RawPath != "" || r.URL.EscapedPath() != r.URL.Path {
		return "", false
	}
	p := r.URL.Path
	if r.Method == "GET" {
		if asset == "" {
			return "", getPaths[p]
		}
		dir, file := path.Split(p)
		return "", asset == file && staticName.MatchString(file) && !strings.Contains(file, "..") && (dir == "/logman/public/build/static/img/" || dir == "/logman/public/build/img/icons/unicons/" || dir == "/logman/public/fonts/roboto/" || dir == "/logman/public/build/" || dir == "/logman/public/build/img/" || dir == "/logman/public/fonts/inter/")
	}
	if r.Method != "POST" || !sameWebOrigin(r) {
		return "", false
	}
	switch p {
	case "/logman/ofrep/v1/evaluate/flags":
		return "{}", true
	case "/logman/api/ds/query":
		return fmt.Sprintf(logQuery, now.Add(-15*time.Minute).UnixMilli(), now.UnixMilli()), true
	}
	return "", false
}

func (s *server) read(ctx context.Context, r *http.Request, email, asset string) (string, string, error) {
	unavailable := service.New(503, "unavailable", "로그 화면을 불러오지 못했습니다")
	refused := service.New(403, "forbidden", "열람할 수 없는 요청입니다")
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email || len(r.Header.Values("X-Tongmun-Email")) != 1 || email != r.Header.Get("X-Tongmun-Email") {
		return "", "", refused
	}
	p := r.URL.Path
	if r.Method == "GET" && p == "/logman/" {
		return home, "text/html; charset=utf-8", nil
	}
	// 이 화면에는 알림 규칙과 주석이 없다. Grafana의 다른 자료에 접근하지 않는다.
	if r.Method == "GET" && p == "/logman/api/annotations" {
		return "[]", "application/json", nil
	}
	if r.Method == "GET" && p == "/logman/api/prometheus/grafana/api/v1/rules" {
		return `{"status":"success","data":{"groups":[]}}`, "application/json", nil
	}
	body, ok := fixed(r, asset, time.Now())
	if !ok {
		return "", "", refused
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, s.grafana+p, strings.NewReader(body))
	if err != nil {
		return "", "", unavailable
	}
	id := sha256.Sum256([]byte(strings.ToLower(email)))
	req.Header.Set("X-WEBAUTH-USER", "reader-"+hex.EncodeToString(id[:16]))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.web.Do(req)
	if err != nil {
		return "", "", unavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", "", unavailable
	}
	typ := resp.Header.Get("Content-Type")
	media, _, err := mime.ParseMediaType(typ)
	if err != nil || !compatible(p, media) {
		return "", "", unavailable
	}
	const max = 12 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil || len(data) > max || len(data) == 0 {
		return "", "", unavailable
	}
	return string(data), typ, nil
}

func compatible(p, media string) bool {
	if p == "/logman/d/logman/overview" {
		return media == "text/html"
	}
	switch path.Ext(p) {
	case ".js":
		return media == "application/javascript" || media == "text/javascript"
	case ".css":
		return media == "text/css"
	case ".svg":
		return media == "image/svg+xml"
	case ".png":
		return media == "image/png"
	case ".woff2":
		return media == "font/woff2" || media == "application/font-woff2"
	}
	return media == "application/json"
}

func Render(c tm.Context, b tm.Backing) error {
	gc, _ := tm.GoContext(c).Value(gin.ContextKey).(*gin.Context)
	email, e := tm.Arg[string](c, b, "email")
	asset, a := tm.Arg[string](c, b, "asset")
	s := active.Load()
	if gc == nil || e != nil || a != nil || s == nil {
		return service.New(503, "unavailable", "열람할 수 없습니다")
	}
	gc.Header("Cache-Control", "no-store")
	gc.Header("Referrer-Policy", "no-referrer")
	gc.Header("X-Content-Type-Options", "nosniff")
	gc.Header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline' blob:; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; worker-src 'self' blob:; frame-ancestors 'none'; form-action 'none'; object-src 'none'; base-uri 'self'")
	content, typ, err := s.read(tm.GoContext(c), gc.Request, email, asset)
	if err != nil {
		return err
	}
	if err = b.Set(c, "content", content); err != nil {
		return err
	}
	return b.Set(c, "mime", typ)
}
