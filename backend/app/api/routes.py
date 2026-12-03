import csv, io, re
from fastapi import APIRouter, Depends, File, HTTPException, Path, Query, UploadFile, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from sqlalchemy import func, text
from sqlalchemy.exc import IntegrityError
from app.core.database import get_db
from app.core.security import create_access_token, get_current_user, verify_password
from app.models.entities import AuditEvent, IntelligenceSnapshot, User, Vulnerability
from app.schemas.vulnerability import Token, VulnerabilityCreate, VulnerabilityRead, VulnerabilityUpdate
from app.services.audit import record_event
from app.services.scoring import calculate_risk
from app.services.intelligence import fetch_intelligence

router = APIRouter(prefix="/api/v1")

@router.post("/auth/token", response_model=Token)
def login(form: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == form.username).first()
    if not user or not user.is_active or not verify_password(form.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Incorrect username or password")
    record_event(db, user.username, "login", "Successful authentication")
    return Token(access_token=create_access_token(user.username))

@router.get("/health")
def health(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Database unavailable") from exc
    return {"status": "ok", "service": "cipri-sentinel-api", "version": "1.1.0", "database": "ready"}

@router.get("/vulnerabilities", response_model=list[VulnerabilityRead])
def list_vulnerabilities(skip: int = Query(default=0, ge=0), limit: int = Query(default=100, ge=1, le=500), risk_level: str | None = Query(default=None, pattern="^(critical|high|medium|low|unknown)$"), status_filter: str | None = Query(default=None, pattern="^(open|in_progress|mitigated|accepted)$"), db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    query = db.query(Vulnerability)
    if risk_level: query = query.filter(Vulnerability.risk_level == risk_level)
    if status_filter: query = query.filter(Vulnerability.status == status_filter)
    return query.order_by(Vulnerability.risk_score.desc()).offset(skip).limit(limit).all()

@router.post("/vulnerabilities", response_model=VulnerabilityRead, status_code=201)
def create_vulnerability(payload: VulnerabilityCreate, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    score, level, rationale = calculate_risk(payload.cvss_score, payload.epss_score, payload.in_kev, payload.asset_criticality)
    item = Vulnerability(**payload.model_dump(), risk_score=score, risk_level=level, rationale=rationale)
    db.add(item)
    try:
        db.commit()
        db.refresh(item)
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="This CVE is already registered for this asset") from exc
    record_event(db, user.username, "vulnerability_created", f"{item.cve_id} on {item.asset_name}")
    return item

@router.patch("/vulnerabilities/{vulnerability_id}", response_model=VulnerabilityRead)
def update_vulnerability(payload: VulnerabilityUpdate, vulnerability_id: int = Path(ge=1), db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    item = db.get(Vulnerability, vulnerability_id)
    if not item: raise HTTPException(status_code=404, detail="Vulnerability not found")
    item.status = payload.status
    db.commit(); db.refresh(item)
    record_event(db, user.username, "vulnerability_status_changed", f"{item.cve_id}: {item.status}")
    return item

@router.post("/vulnerabilities/import-csv")
async def import_csv(file: UploadFile = File(...), db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Upload a .csv file")
    raw = await file.read(5_000_001)
    if len(raw) > 5_000_000: raise HTTPException(status_code=413, detail="CSV exceeds 5 MB")
    try:
        reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
        required = {"cve_id"}
        if not reader.fieldnames or not required.issubset(set(reader.fieldnames)):
            raise ValueError("CSV must contain a cve_id column")
        created = 0; skipped = 0
        seen_in_upload: set[tuple[str, str]] = set()
        for row in reader:
            try:
                cve_id = (row.get("cve_id") or "").strip().upper()
                if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id): raise ValueError()
                asset = ((row.get("asset_name") or "Unassigned").strip() or "Unassigned")[:160]
                key = (cve_id, asset)
                if key in seen_in_upload or db.query(Vulnerability).filter_by(cve_id=cve_id, asset_name=asset).first():
                    skipped += 1; continue
                seen_in_upload.add(key)
                cvss = float(row["cvss_score"]) if row.get("cvss_score") else None
                epss = float(row["epss_score"]) if row.get("epss_score") else None
                criticality = int(row.get("asset_criticality") or 3)
                if (cvss is not None and not 0 <= cvss <= 10) or (epss is not None and not 0 <= epss <= 1) or not 1 <= criticality <= 5: raise ValueError()
                raw_kev = (row.get("in_kev") or "false").strip().lower()
                if raw_kev not in {"true", "false", "1", "0", "yes", "no"}:
                    raise ValueError()
                kev = raw_kev in {"true", "1", "yes"}
                score, level, rationale = calculate_risk(cvss, epss, kev, criticality)
                db.add(Vulnerability(cve_id=cve_id, title=(row.get("title") or "")[:300], description=(row.get("description") or "")[:5000], asset_name=asset or "Unassigned", asset_criticality=criticality, cvss_score=cvss, epss_score=epss, in_kev=kev, risk_score=score, risk_level=level, rationale=rationale))
                created += 1
            except (ValueError, TypeError, KeyError):
                skipped += 1
        try:
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(status_code=409, detail="A vulnerability was added concurrently; retry the CSV import") from exc
        record_event(db, user.username, "csv_import", f"created={created}; skipped={skipped}")
        return {"created": created, "skipped": skipped}
    except (UnicodeDecodeError, csv.Error, ValueError) as exc:
        db.rollback()
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/vulnerabilities/{vulnerability_id}/enrich")
async def enrich_vulnerability(vulnerability_id: int = Path(ge=1), db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    item = db.get(Vulnerability, vulnerability_id)
    if not item: raise HTTPException(status_code=404, detail="Vulnerability not found")
    intelligence = await fetch_intelligence(item.cve_id)
    if intelligence["cvss_score"] is not None: item.cvss_score = intelligence["cvss_score"]
    if intelligence["epss_score"] is not None: item.epss_score = intelligence["epss_score"]
    if "CISA KEV" in intelligence["sources"]:
        item.in_kev = intelligence["in_kev"]
    item.risk_score, item.risk_level, item.rationale = calculate_risk(item.cvss_score, item.epss_score, item.in_kev, item.asset_criticality)
    snapshot = IntelligenceSnapshot(
        vulnerability_id=item.id,
        cve_id=item.cve_id,
        payload=intelligence,
    )
    db.add(snapshot)
    db.commit()
    db.refresh(item)
    record_event(db, user.username, "intelligence_enrichment", f"{item.cve_id}; sources={','.join(intelligence['sources'])}")
    return {"vulnerability": VulnerabilityRead.model_validate(item), "intelligence": intelligence}

@router.get("/vulnerabilities/{vulnerability_id}/enrichment-history")
def enrichment_history(vulnerability_id: int = Path(ge=1), db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    item = db.get(Vulnerability, vulnerability_id)
    if not item:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    snapshots = db.query(IntelligenceSnapshot).filter_by(vulnerability_id=item.id).order_by(IntelligenceSnapshot.retrieved_at.desc()).limit(100).all()
    return {
        "cve_id": item.cve_id,
        "items": [
            {"id": row.id, "retrieved_at": row.retrieved_at, "payload": row.payload}
            for row in snapshots
        ],
    }

@router.get("/dashboard/summary")
def dashboard_summary(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    total = db.query(func.count(Vulnerability.id)).scalar() or 0
    open_count = db.query(func.count(Vulnerability.id)).filter(Vulnerability.status == "open").scalar() or 0
    kev_count = db.query(func.count(Vulnerability.id)).filter(Vulnerability.in_kev.is_(True)).scalar() or 0
    levels = {level: db.query(func.count(Vulnerability.id)).filter(Vulnerability.risk_level == level).scalar() or 0 for level in ["critical", "high", "medium", "low", "unknown"]}
    latest = db.query(Vulnerability).order_by(Vulnerability.created_at.desc()).limit(5).all()
    return {"total": total, "open": open_count, "kev": kev_count, "by_risk": levels, "latest": [VulnerabilityRead.model_validate(x).model_dump(mode="json") for x in latest]}

@router.get("/audit")
def audit_log(limit: int = Query(default=100, ge=1, le=500), db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return db.query(AuditEvent).order_by(AuditEvent.created_at.desc()).limit(limit).all()
