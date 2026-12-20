# Kubernetes eBPF 침해 탐지 및 공격 흐름 상관분석

토스뱅크 사이버보안 엔지니어 부트캠프 1기(6인 팀, 2025.11 — 2026.02) 프로젝트입니다.
Kubernetes 클러스터에서 Tetragon과 Cilium Hubble로 커널·네트워크 이벤트를 수집하고, 실시간 시그니처 탐지(OpenSearch)와 대용량 집계 분석(ClickHouse) 경로를 분리해 React2Shell 모의 침해의 공격 흐름을 복원했습니다.

## 탐지 · 분석 분리 구조

```text
[K8s 클러스터]
  ├── Tetragon 정책 10종 (Discovery · Impact · Lateral Movement)
  └── Cilium Hubble (L3/L4 네트워크 플로우)
         │
         ▼
[Fluentd 필터 · 분기] (MITRE 태깅, 노이즈 제외)
  ├──▶ [OpenSearch] Sigma 규칙 185종 기반 실시간 경보
  └──▶ [ClickHouse] 커널 · 네트워크 원본 적재
                │
                ▼
[상관분석 파이프라인] (corrAnalyScript)
  ├── detect_baseline.py : 60초 주기 정상 통신 기준선 대조 → 기준 외 연결 격리
  ├── server.py          : OpenSearch Webhook 수신 → exec_id 기준 프로세스 계보 복원
  └── summary.py         : 명령 전후(-10s ~ +120s) 외부 통신 매칭 및 검증 SQL 출력
```

## 공개 저장소

| 저장소 | 내용 |
|---|---|
| [`tetragon-policy` (`Han` 브랜치)](https://github.com/tossProjectKernel/tetragon-policy/tree/Han) | Discovery · Impact · Lateral Movement `TracingPolicy` 10종 (`sys_open`, `sys_unlink` 구형 시스템콜 보완 포함) |
| [`corrAnalyScript`](https://github.com/tossProjectKernel/corrAnalyScript) | ClickHouse 기준선 대조(`detect_baseline.py`), FastAPI 4-워커 계보 추적(`server.py`), 타임라인·검증 SQL 생성(`summary.py`) |

인프라(`infra`), 모의 침해(`redteaming`), 내부 분석 산출물(`analysis`) 저장소는 비공개입니다.

## 측정 및 검증 결과

- 유사 규모 약 85만 건 네트워크 로그 기준 출발지 IP 집계 응답이 1.968초에서 0.389초(-80%)로 줄었고, 저장 용량은 929.3 MB에서 49.09 MB(-94.7%)로 감소했습니다.
- 정상 통신 베이스라인과 대조해 기준에 없는 외부 연결 3,424건을 `network_incidents` 테이블로 따로 분리했습니다.
- React2Shell RCE 모의 침해에서 `web-service` 파드의 `node → /bin/sh` 실행 계보부터 `/etc/shadow` 조회, `nohup`·`/dev/tcp` 리버스 쉘, 민감 경로 접근과 동시간대 외부 통신을 묶어 타임라인과 원문 재조회용 ClickHouse SQL을 출력했습니다.
