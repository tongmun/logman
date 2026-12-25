# 보조 글꼴

## tangdown:주제

- 이 문서는 `web` 의 `RobotoAsset` 이다

## tangdown:참조

- `로그` 는 `consumer/pkg/logview` 에서 참조한다
- `response` 은 `tangstd/response` 에서 참조한다

## tangdown:업무

- `RobotoAsset` 을 한다면
  1. {email: 맥락["query"]["x-tongmun-email"], asset: 맥락["request"]["asset"]} 로 `로그`.`Render` 해서 {content: 맥락["page"]["content"], mime: 맥락["page"]["mime"]} 에 쓴다
  2. {content: 맥락["page"]["content"], filename: "logman", content-type: 맥락["page"]["mime"], disposition: "inline"} 로 `response`.`File` 한다
