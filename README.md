# LogMan

![버전 v0.0.1](https://img.shields.io/badge/version-v0.0.1-444444) [![통문 설치판 v0.0.1](https://img.shields.io/badge/tongctl-v0.0.1-222222)](https://github.com/tongmun/tongctl/releases/tag/v0.0.1)

통문에 로그인한 사용자가 고정 Grafana 대시보드를 보고, 인증된 AuditMan이 허용된 서비스의 실시간 운영 로그를 읽도록 중계한다. 용골로 CLI와 HTTP 계약을 함께 생성한다.

## 흐름

| 경로 | 범위 |
|---|---|
| 용골 → OpenTelemetry Collector → Loki | OTLP HTTP 로그를 받고, 운영 필드 10개를 Loki 본문으로 재구성한다. |
| 통문 → LogMan → Grafana | 통문에서 RoleMan이 승인한 사용자에게 최근 15분의 전 서비스 로그 최대 200건을 제공한다. |
| AuditMan → LogMan → Loki | 내부 mTLS와 RoleMan을 거쳐 승인된 서비스의 현재 기록만 NDJSON으로 전달한다. |

원문을 MsgMan으로 발행하지 않는다. 운영 로그는 독립 감사 증거 또는 실제 업무의 완료 기록을 대신하지 않는다.

## 생성과 검사

용골은 OpenCLI·OpenAPI 복합 생성, 통문 인증 및 `authz.json` 산출을 지원하는 v1.2.2 소스판으로 검증했다.

```sh
yongl check yongol
yongl gen yongol artifacts
cd artifacts/backend
go test -race ./...
go vet ./...
CGO_ENABLED=0 GOOS=linux go build -o logman ./cmd/logman
./logman serve --help
```

배포용 Dockerfile은 위에서 생성한 정적 실행 파일을 사용한다. Kubernetes 명세는 `kubectl kustomize k8s`로 확인한다. 설치할 때는 Kustomize의 `images`에 승인한 레지스트리와 이미지 지문을 지정한다. 직접 설치하거나 외부에 노출하지 않는다.

## 통문과 Grafana

- 통문 서비스 등록명은 `logman`이다. 내부 주소는 `http://logman.logman.svc:8080`이고 사용자는 FrontMan에서 `/logman/`을 연다.
- 생성된 `artifacts/authz.json`을 통문의 인가 목록 디렉터리에 `logman.json`으로 제공한다. RoleMan의 `route/logman`에서 조회 담당자에게 이 목록의 작업 17개만 부여한다. 통문이 HTTP 요청마다 인가를 확인한다. 화면 접근은 **전 서비스 운영 로그** 열람 권한을 의미한다. 서비스별 열람 제한이 필요한 사용자에게 이 권한을 부여하지 않는다.
- 용골의 통문 인증 미들웨어가 단일 이메일 헤더를 확인한다. 8080은 인증된 통문만 접근할 수 있도록 네임스페이스와 파드 레이블을 함께 제한한다. NetworkPolicy를 실제로 집행하고 해당 레이블을 보호하는 클러스터가 필수다. 일반 클라이언트나 다른 프록시가 헤더를 직접 전달할 수 있는 환경에서는 사용하지 않는다.
- LogMan은 브라우저의 쿠키와 인증 헤더를 Grafana로 전달하지 않는다. 검증된 이메일의 해시에서 읽기 전용 가명 계정을 만든다. 대시보드 UID는 `logman`이며 브라우저에서 지정한 원격 주소, 쿼리, 범위 및 본문은 전달하지 않는다. 쿼리는 서버가 생성한다. 밝은 키오스크 화면의 통문 링크로 홈으로 돌아갈 수 있다. 시간 선택기는 숨기고 30초마다 갱신한다. 사용자 방문 이력 API는 열지 않으므로 차단 응답이 정상이다.
- Grafana는 LogMan과 같은 파드에 두며 별도 Service로 노출하지 않는다. [Grafana Auth Proxy](https://grafana.com/docs/grafana/latest/setup-grafana/configure-access/configure-authentication/auth-proxy/)의 허용 원본은 루프백이다. 임시 데이터 디렉터리는 파드 교체 때 초기화된다. 대시보드와 데이터 소스는 매번 ConfigMap으로 복원한다.
- Grafana 조회 POST는 통문의 HTTPS 출처와 Host가 일치해야 한다. 로컬 모드에서는 통문이 검증해 전달한 `X-Tongmun-Local-Origin`, 브라우저의 `Origin`, 요청 Host가 모두 같은 `http://localhost:<포트>`를 가리켜야 한다. 포트는 1024~65535 범위의 앞자리 0 없는 숫자만 허용한다. 통문은 외부에서 들어온 로컬 표시를 제거해야 한다.
- 고정한 판은 Grafana 13.4.1, Loki 3.7.11, OpenTelemetry Collector Contrib 0.167.0이다. Grafana 교체 시 대시보드 API와 정적 자산 경로를 다시 검증한다.

## 수집과 보존

송신 측에서 `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT=http://otel-collector.logman.svc:4318/v1/logs`를 선택한다. 네임스페이스에는 `logman.tongmun.com/source=approved`, 파드에는 `logman.tongmun.com/export=approved`가 필요하다. 송신 측 egress도 허용해야 한다. 노드 디스크를 마운트하지 않는다.

[Collector 구성](k8s/config/collector.yaml)은 시각, 서비스, 버전, 수준, 사건, 추적 ID, 작업, 결과, 사유, 처리 시간만 로그 본문으로 남긴다. OTLP의 원래 본문과 추가 속성은 버린다. 허용된 값 안에 개인정보를 넣지 않아야 한다. 네트워크 허용 목록은 제출한 서비스 이름의 진위를 증명하지 않는다. 승인된 송신자의 허위 명칭이나 손실 전부를 검출할 수 없다.

[Loki 구성](k8s/config/loki.yaml)은 단일 인스턴스와 5Gi PVC, 7일 보존을 사용한다. 저장량과 백업은 별도로 관리한다. Collector 큐에는 장애 중 손실 가능성이 있다. 최초 조회 이전, 재접속 사이, 예기치 않은 종료 전 기록은 복구를 보장하지 않는다.

## 감사 전용 실시간 열람

`GET https://logman.logman.svc:8443/v1/tail`은 클라이언트 인증서 URI SAN이 `spiffe://tongmun.com/ns/auditman/sa/auditman` 하나인 경우만 허용한다. 임의 조회 인자는 받지 않는다.

1. `LOGMAN_AUDIT_SERVICES`의 서비스마다 RoleMan에 mTLS로 `POST /v1/authorize`를 질의한다. 주체는 `tomun/auditman`, 대상은 `log/<서비스>/<서비스>/live`, 자원 소유 서비스는 `logman`, 작업은 `read`다. 이 프로필은 네임스페이스와 워크로드 이름이 서비스명과 같은 서비스에 한정한다.
2. 로컬 허용 목록과 승인된 대상의 교집합만 조회한다. 허용 대상이 없으면 403, 인가 장애나 승인 버전 충돌은 503이다. `X-Roleman-Version`에 승인 버전을 기록한다.
3. [Loki Tail API](https://grafana.com/docs/loki/latest/reference/loki-http-api/)로 조회한다. 동시 한 연결, 연결당 최대 200건·64MiB다. 권한은 최대 55초간 유효하며 재접속할 때마다 다시 확인한다. 429는 연결 사용 중, 502는 Loki 연결 실패다.
4. 정상 행은 운영 필드 10개다. 무관측 30초, 누락, 잘못된 형식, 단절과 상한 도달 시 별도 `{"gap":{"at":"…","reason":"no_data"}}` 형식으로 표시한다. 공백은 정상 판정도 침해 판정도 아니다.

두 서비스가 요청과 응답에서 모두 `X-Logman-Renewal: v1`을 명시하면 응답의 `X-Logman-Expires`에 최초 만료 시각을 Unix 밀리초로 담는다. 45초마다 같은 세션과 서비스별 `live` 읽기 권한을 RoleMan에 다시 묻는다. 기존 승인 시간 안에 동일한 정책 버전과 대상 목록을 확인해야만 `{"renewed":3,"expires_unix_ms":1800000000000}` 형식의 제어행으로 갱신한다. 두 노드의 시계가 맞아야 한다. 대상 변경·오류·만료 시 대기 중인 프레임은 폐기한다. 권한 변경은 다음 확인까지 늦게 반영될 수 있다.

재인가 중에도 Loki 연결은 유지하며 읽기 측은 최대 한 프레임(4MiB)을 들고 대기한다. 과거 로그는 조회하지 않는다. 갱신해도 총 연결 수명은 최대 15분이며 건수와 바이트 상한도 초기화하지 않는다. 어느 쪽이든 미지원이면 기존처럼 최대 55초 후 종료한다. 상한 도달이나 연결 장애로 재접속하는 동안에는 누락될 수 있다.

## 필요한 설정

| 설정 | 값 |
|---|---|
| LOGMAN_GRAFANA_URL | 루프백의 Grafana 기본 주소 |
| LOGMAN_LOKI_URL | 내부 Loki 기본 주소 |
| LOGMAN_AUDIT_SERVICES | 허용 서비스 이름 최대 32개, 공백 없이 쉼표로 구분 |
| LOGMAN_TLS_CERT_FILE, LOGMAN_TLS_KEY_FILE, LOGMAN_CLIENT_CA_FILE | 감사 서버 인증서, 키와 감사 클라이언트 CA 파일 |
| LOGMAN_ROLEMAN_URL | RoleMan의 HTTPS 기본 주소 |
| LOGMAN_ROLEMAN_CERT_FILE, LOGMAN_ROLEMAN_KEY_FILE, LOGMAN_ROLEMAN_CA_FILE | RoleMan 전용 클라이언트 인증서, 키와 서버 CA 파일 |

사전 준비 대상은 `logman` 네임스페이스의 `logman-access` ConfigMap 키 `services`, `logman-tls` 및 `logman-roleman-tls` Secret의 `tls.crt`·`tls.key`·`ca.crt`다. 서비스 범위나 인증서는 기본으로 발급하지 않는다. RoleMan용 인증서는 CN과 DNS SAN이 모두 `logman`이어야 한다. 변경 후 프로세스를 다시 시작한다.

## 검증 범위

격리 환경에서 실제 Collector·Loki·Grafana 및 통문 경유 Chromium을 사용했다. 사용자 인증과 권한 응답은 합성 자료로 시험했다. 감사 스트림은 시험 인증서와 모의 인가 서버, 실제 Loki 전달을 확인했다. 운영 계정·실자료·실제 클러스터 설치와 장기 보존은 검증하지 않았다.
