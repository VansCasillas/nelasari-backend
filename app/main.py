from fastapi import FastAPI
from app.core.config import settings
from app.routers import auth

app = FastAPI(
    title=settings.APP_NAME,
    description="Backend API for NelaSari Application",
    version="1.0.0"
)

app.include_router(auth.router)


@app.get("/")
def root():
    return {
        "message": "Welcome to NelaSari API",
        "status": "running"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy"
    }