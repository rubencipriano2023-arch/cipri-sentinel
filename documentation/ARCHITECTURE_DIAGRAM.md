# Architecture Diagram

```mermaid
flowchart TD
    UI[React + TypeScript Dashboard] --> API[FastAPI REST API]
    API --> AUTH[JWT Authentication]
    API --> DOMAIN[Vulnerability Domain Services]
    DOMAIN --> DB[(SQLite / PostgreSQL)]
    DOMAIN --> SCORE[Explainable Weighted Baseline]
    DOMAIN --> INTEL[Intelligence Adapter]
    INTEL --> NVD[NIST NVD]
    INTEL --> EPSS[FIRST EPSS]
    INTEL --> KEV[CISA KEV]
    API --> AUDIT[Audit Events]
    AUDIT --> DB
    EXP[Offline ML Experiment Pipeline] --> DATA[Documented Labelled Dataset]
    EXP --> METRICS[Evaluation Metrics]
```

The offline ML pipeline is deliberately separated from production request scoring. It must not be connected to the operational ranking until evaluation, calibration, robustness and leakage checks have been completed.
