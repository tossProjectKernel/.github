# Kubernetes eBPF 침해 탐지 및 공격 흐름 상관분석

**토스뱅크 사이버보안 엔지니어 부트캠프 1기** (6인 팀 · 2025.11 — 2026.02)

Kubernetes 클러스터에서 eBPF(Tetragon · Cilium Hubble)로 커널·네트워크 런타임 이벤트를 수집하고, OpenSearch 실시간 시그니처 탐지와 ClickHouse 대용량 분석 저장소를 분리 연동해 공격 흐름을 재구성한 침해 탐지·상관분석 프로젝트입니다.

---

## 탐지 · 분석 분리 아키텍처

```text
[K8s 타겟 클러스터]
  ├── Tetragon 정책 10종 (탐색 · 측면이동 · 영향 · 구형 파일 열기 시스템콜 보완)
  └── Cilium Hubble (L3/L4 네트워크 플로우)
         │
         ▼
[Fluentd 로그 필터 · 이중 분기] (MITRE 태깅 · 노이즈 제거)
  ├──▶ [OpenSearch · 실시간 시그니처 탐지] (Sigma 규칙 185종 · STRIDE 경보)
  └──▶ [ClickHouse · 대용량 분석 저장소] (커널 · 네트워크 원본 적재)
                │
                ▼
[상관분석 자동화 파이프라인] (corrAnalyScript / Python)
  ├── detect_baseline.py : 60초 주기 정상 통신 기준선 대조 → 기준 외 연결 격리
  ├── server.py          : OpenSearch Webhook 수신 → exec_id 기반 프로세스 계보 복원
  └── summary.py         : 명령 실행 전후(-10s ~ +120s) 외부 통신 매칭 + 원문 검증 SQL 출력
```

---

## 공개 저장소 구성

| 저장소 | 설명 | 주요 내용 |
|---|---|---|
| [`tetragon-policy` (`Han` 브랜치)](https://github.com/tossProjectKernel/tetragon-policy/tree/Han) | MITRE ATT&CK 기반 커널 관측 정책 | Discovery · Impact · Lateral Movement `TracingPolicy` 10종, 구형 시스템콜(`sys_open`, `sys_unlink`) 누락 보완 |
| [`corrAnalyScript`](https://github.com/tossProjectKernel/corrAnalyScript) | ClickHouse 이상 탐지 · 계보 추적 · 타임라인 리포트 | `detect_baseline.py`, `server.py` (FastAPI 4-워커 큐), `summary.py` (`clickhouse/`) |

> ※ 클러스터 인프라(`infra`), 모의 침해(`redteaming`), 내부 분석 산출물(`analysis`) 저장소는 비공개로 관리합니다.

---

## 주요 검증 결과

- **분석 저장소 성능 개선**: 유사 규모 약 85만 건 네트워크 로그 기준 출발지 IP 집계 **`1.968초 → 0.389초` (-80%)**, 저장량 **`929.3 MB → 49.09 MB` (-94.7%)**
- **정상 기준 외 외부 연결 격리**: 주기적 기준선 차집합 대조로 기준에 없는 비인가 외부 연결 **`3,424건`**을 `network_incidents` 테이블로 분리 저장
- **React2Shell RCE 모의 침해 타임라인 복원**: `web-service` 파드의 `node → /bin/sh` 원격 코드 실행, `/etc/shadow` 조회, `nohup`·`/dev/tcp` 리버스 쉘, 민감 경로 접근 및 동시간대 외부 통신을 시간·계보로 연결하고 조사관 원문 재조회용 ClickHouse SQL을 자동 출력
