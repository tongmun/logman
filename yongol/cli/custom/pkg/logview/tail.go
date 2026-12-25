package logview

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

const tailClientID = "spiffe://tongmun.com/ns/auditman/sa/auditman"

// gapReserve는 바이트 상한에 닿아도 마지막 gap을 쓸 수 있게 남겨 두는 크기다.
const gapReserve = 256

const grantDuration = 55 * time.Second
const renewAfter = 45 * time.Second

type tailLease struct {
	version        int64
	until, renewAt time.Time
	renew          func(context.Context) bool
}

type tailLimits struct {
	lease     *tailLease
	duration  time.Duration // 연결 하나의 최대 시간
	bytes     int           // 연결 하나의 최대 출력 크기
	frame     int64         // Loki 메시지 하나의 최대 크기
	line      int           // 로그 본문 하나의 최대 크기
	idle      time.Duration // 유효한 로그가 없을 때 gap을 내는 간격
	handshake time.Duration
	ping      time.Duration
	read      time.Duration // ping·pong·메시지가 모두 없을 때 단절로 보는 시간
	write     time.Duration
}

var defaultTailLimits = tailLimits{
	duration:  15 * time.Minute,
	bytes:     64 << 20,
	frame:     4 << 20,
	line:      16 << 10,
	idle:      30 * time.Second,
	handshake: 10 * time.Second,
	ping:      10 * time.Second,
	read:      30 * time.Second,
	write:     10 * time.Second,
}

var (
	tailServiceRE = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	tailVersionRE = regexp.MustCompile(`^v?(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})([-+][0-9A-Za-z.-]{1,40})?$`)
	tailTraceRE   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	tailTokenRE   = regexp.MustCompile(`^[a-z][a-z0-9]*([_.-][a-z0-9]+)*$`)
)

// tailEntry는 밖으로 내보내는 열 필드다. 포인터는 빠진 필드를 가려내기 위한 것이다.
type tailEntry struct {
	Timestamp  *string  `json:"timestamp"`
	Service    *string  `json:"service"`
	Version    *string  `json:"version"`
	Level      *string  `json:"level"`
	Event      *string  `json:"event"`
	TraceID    *string  `json:"trace_id"`
	Operation  *string  `json:"operation"`
	Result     *string  `json:"result"`
	Reason     *string  `json:"reason"`
	DurationMS *float64 `json:"duration_ms"`
}

type tailGap struct {
	At     string `json:"at"`
	Reason string `json:"reason"`
	Count  int    `json:"count,omitempty"`
}

type lokiFrame struct {
	Streams []struct {
		Stream map[string]string   `json:"stream"`
		Values [][]json.RawMessage `json:"values"`
	} `json:"streams"`
	Dropped []json.RawMessage `json:"dropped_entries"`
}

func (s *server) tail(w http.ResponseWriter, r *http.Request) {
	s.tailWith(w, r, defaultTailLimits)
}

func (s *server) tailWith(w http.ResponseWriter, r *http.Request, lim tailLimits) {
	if !tailAllowed(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "query not allowed", http.StatusBadRequest)
		return
	}
	target, err := tailURL(s.loki, s.services, time.Now())
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), lim.duration)
	defer cancel()

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	out := &tailWriter{w: w, rc: http.NewResponseController(w), lim: lim}

	// 환경 변수의 프록시를 쓰지 않도록 DefaultDialer 대신 새 Dialer를 쓴다.
	dialer := websocket.Dialer{HandshakeTimeout: lim.handshake}
	conn, _, err := dialer.DialContext(ctx, target, nil)
	if err != nil {
		if r.Context().Err() == nil {
			w.WriteHeader(http.StatusBadGateway)
			out.gap("upstream_error", 0)
		}
		return
	}
	defer conn.Close()

	w.WriteHeader(http.StatusOK)
	if out.rc.Flush() != nil {
		return
	}

	frames := make(chan []byte)
	go readTail(ctx, conn, lim, frames)

	idle := time.NewTicker(lim.idle)
	defer idle.Stop()
	// 재인가 중에는 같은 실시간 소켓을 유지한다. readTail은 한 프레임만
	// 들고 대기하며, 판정 실패 시 후속 프레임을 쓰지 않고 연결을 닫는다.
	var renew <-chan time.Time
	var timer *time.Timer
	if lim.lease != nil {
		timer = time.NewTimer(time.Until(lim.lease.renewAt))
		defer timer.Stop()
		renew = timer.C
	}
	ping := time.NewTicker(lim.ping)
	defer ping.Stop()

	for {
		select {
		case <-ctx.Done():
			out.finish(ctx)
			return
		case <-renew:
			if !out.renewLease(ctx) {
				return
			}
			timer.Reset(time.Until(lim.lease.renewAt))
		case <-ping.C:
			// 실패는 읽기 쪽에서 단절로 드러난다.
			_ = conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(lim.write))
		case <-idle.C:
			if !out.gap("no_data", 0) {
				return
			}
		case data, ok := <-frames:
			if !ok {
				if ctx.Err() != nil {
					out.finish(ctx)
				} else {
					out.gap("disconnected", 0)
				}
				return
			}
			sent, ok := s.forward(ctx, out, data)
			if !ok {
				return
			}
			if sent > 0 {
				idle.Reset(lim.idle)
			}
		}
	}
}

// tailAllowed는 검증된 클라이언트 인증서의 URI SAN이 정해진 신원 하나뿐일 때만 참이다.
func tailAllowed(r *http.Request) bool {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return false
	}
	uris := r.TLS.VerifiedChains[0][0].URIs
	return len(uris) == 1 && uris[0].String() == tailClientID
}

func tailURL(base string, services []string, now time.Time) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", errors.New("invalid loki url")
	}
	switch u.Scheme {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	default:
		return "", errors.New("invalid loki url")
	}
	if u.Host == "" || len(services) == 0 {
		return "", errors.New("invalid tail configuration")
	}
	for _, name := range services {
		if !tailServiceRE.MatchString(name) {
			return "", errors.New("invalid service")
		}
	}
	u = u.JoinPath("loki", "api", "v1", "tail")
	u.RawQuery = url.Values{
		"query": {`{service_name=~"` + strings.Join(services, "|") + `"}`},
		// 지정하지 않으면 Loki가 한 시간 전부터 보낸다.
		"start": {strconv.FormatInt(now.UnixNano(), 10)},
	}.Encode()
	u.Fragment = ""
	return u.String(), nil
}

func readTail(ctx context.Context, conn *websocket.Conn, lim tailLimits, frames chan<- []byte) {
	defer close(frames)
	extend := func() { _ = conn.SetReadDeadline(time.Now().Add(lim.read)) }
	conn.SetReadLimit(lim.frame)
	pong := conn.PingHandler()
	conn.SetPingHandler(func(data string) error {
		extend()
		return pong(data)
	})
	conn.SetPongHandler(func(string) error {
		extend()
		return nil
	})
	for {
		extend()
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		select {
		case frames <- data:
		case <-ctx.Done():
			return
		}
	}
}

// forward는 메시지 하나를 검증해 내보낸다. 계속할 수 없으면 두 번째 값이 거짓이다.
func (s *server) forward(ctx context.Context, out *tailWriter, data []byte) (int, bool) {
	var frame lokiFrame
	if json.Unmarshal(data, &frame) != nil {
		return 0, out.gap("invalid_frame", 0)
	}
	if n := len(frame.Dropped); n > 0 && !out.gap("dropped", n) {
		return 0, false
	}
	sent, invalid := 0, 0
	for _, stream := range frame.Streams {
		service := stream.Stream["service_name"]
		for _, value := range stream.Values {
			if ctx.Err() != nil {
				out.finish(ctx)
				return sent, false
			}
			entry, ok := s.parseEntry(service, value, out.lim.line)
			if !ok {
				invalid++
				continue
			}
			if out.sent >= 200 {
				out.gap("count_limit", 0)
				return sent, false
			}
			out.sent++
			if !out.entry(entry) {
				return sent, false
			}
			sent++
		}
	}
	if invalid > 0 && !out.gap("invalid_record", invalid) {
		return sent, false
	}
	return sent, true
}

func (s *server) parseEntry(service string, value []json.RawMessage, maxLine int) (*tailEntry, bool) {
	var line string
	if len(value) < 2 || json.Unmarshal(value[1], &line) != nil || len(line) > maxLine {
		return nil, false
	}
	var e tailEntry
	if json.Unmarshal([]byte(line), &e) != nil {
		return nil, false
	}
	if e.Timestamp == nil || e.Service == nil || e.Version == nil || e.Level == nil ||
		e.Event == nil || e.TraceID == nil || e.Operation == nil || e.Result == nil ||
		e.Reason == nil || e.DurationMS == nil {
		return nil, false
	}
	at, err := time.Parse(time.RFC3339Nano, *e.Timestamp)
	if err != nil {
		return nil, false
	}
	*e.Timestamp = at.UTC().Format(time.RFC3339Nano)

	if *e.Service != service || !s.knownService(service) || !tailVersionRE.MatchString(*e.Version) {
		return nil, false
	}
	switch strings.ToLower(*e.Level) {
	case "debug", "info", "warn", "error":
	default:
		return nil, false
	}
	if !tailTraceRE.MatchString(*e.TraceID) {
		return nil, false
	}
	if !tailToken(*e.Event) || !tailToken(strings.ToLower(strings.ReplaceAll(*e.Operation, " ", "-"))) || !tailToken(*e.Result) {
		return nil, false
	}
	if *e.Reason != "" && !tailToken(*e.Reason) {
		return nil, false
	}
	if *e.DurationMS < 0 || *e.DurationMS > 24*60*60*1000 {
		return nil, false
	}
	return &e, true
}

func (s *server) knownService(name string) bool {
	for _, known := range s.services {
		if name == known {
			return true
		}
	}
	return false
}

func tailToken(v string) bool {
	return len(v) <= 64 && tailTokenRE.MatchString(v)
}

type tailWriter struct {
	w       http.ResponseWriter
	rc      *http.ResponseController
	lim     tailLimits
	written int
	sent    int
}

// entry는 상한을 넘기면 로그 대신 gap을 쓰고 거짓을 돌려준다.
func (t *tailWriter) entry(e *tailEntry) bool {
	line, err := json.Marshal(e)
	if err != nil {
		return false
	}
	if t.full(len(line) + 1) {
		t.writeGap("byte_limit", 0)
		return false
	}
	return t.write(line)
}

func (t *tailWriter) gap(reason string, count int) bool {
	if t.full(gapReserve) {
		t.writeGap("byte_limit", 0)
		return false
	}
	return t.writeGap(reason, count)
}

// finish는 시간 상한이면 gap을 남긴다. 클라이언트가 끊었으면 쓰지 않는다.
func (t *tailWriter) finish(ctx context.Context) {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.gap("duration_limit", 0)
	}
}

func (t *tailWriter) full(n int) bool {
	return t.written+n > t.lim.bytes-gapReserve
}

func (t *tailWriter) writeGap(reason string, count int) bool {
	line, err := json.Marshal(map[string]tailGap{"gap": {
		At:     time.Now().UTC().Format(time.RFC3339Nano),
		Reason: reason,
		Count:  count,
	}})
	return err == nil && t.write(line)
}

func (t *tailWriter) renewLease(ctx context.Context) bool {
	lease := t.lim.lease
	start := time.Now()
	if !start.Before(lease.until) || t.sent >= 200 {
		return false
	}
	check, cancel := context.WithDeadline(ctx, lease.until)
	defer cancel()
	if !lease.renew(check) || check.Err() != nil {
		t.gap("authorization_changed", 0)
		return false
	}
	until := start.Add(grantDuration)
	data, err := json.Marshal(map[string]int64{"renewed": lease.version, "expires_unix_ms": until.UnixMilli()})
	if err != nil || !t.write(data) || !time.Now().Before(lease.until) {
		return false
	}
	lease.until = until
	lease.renewAt = start.Add(renewAfter)
	return true
}

func (t *tailWriter) write(line []byte) bool {
	deadline := time.Now().Add(t.lim.write)
	if l := t.lim.lease; l != nil {
		if !time.Now().Before(l.until) {
			return false
		}
		if deadline.After(l.until) {
			deadline = l.until
		}
	}
	_ = t.rc.SetWriteDeadline(deadline)
	n, err := t.w.Write(append(line, '\n'))
	t.written += n
	if err != nil || t.rc.Flush() != nil {
		return false
	}
	// HTTP/2에서는 쓰지 않는 동안에도 기한이 지나면 스트림이 끊기므로 되돌린다.
	_ = t.rc.SetWriteDeadline(time.Time{})
	return true
}
