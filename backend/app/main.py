from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.api.routes import router
from app.core.config import settings
from app.core.database import Base, SessionLocal, engine
from app.core.security import hash_password
from app.models.entities import User

def validate_runtime_configuration() -> None:
    if len(settings.jwt_secret) < 32 or "change-me" in settings.jwt_secret.lower() or "replace-with" in settings.jwt_secret.lower():
        raise RuntimeError("Set JWT_SECRET to a unique random value of at least 32 characters before starting the API")
    if len(settings.admin_password) < 14 or "changeme" in settings.admin_password.lower() or "replace-with" in settings.admin_password.lower():
        raise RuntimeError("Set ADMIN_PASSWORD to a unique password of at least 14 characters before starting the API")


@asynccontextmanager
async def lifespan(application: FastAPI):
    validate_runtime_configuration()
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        if not db.query(User).filter_by(username=settings.admin_username).first():
            db.add(User(username=settings.admin_username, password_hash=hash_password(settings.admin_password)))
            db.commit()
    finally:
        db.close()
    yield


app = FastAPI(
    title=settings.app_name,
    version="1.1.0",
    description="Research platform for explainable vulnerability prioritization.",
    lifespan=lifespan,
)
app.add_middleware(CORSMiddleware, allow_origins=settings.allowed_origins, allow_credentials=True, allow_methods=["GET", "POST", "PATCH", "OPTIONS"], allow_headers=["Authorization", "Content-Type"])
app.include_router(router)


@app.get("/")
def root():
    return {"name": "CIPRI SENTINEL", "docs": "/docs", "health": "/api/v1/health"}
