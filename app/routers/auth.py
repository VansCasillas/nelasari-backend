from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.auth import RegisterRequest, UserResponse
from app.services.auth_service import register_user
from app.schemas.auth import LoginRequest, LoginResponse
from app.services.auth_service import login_user
from app.core.config import settings
from app.schemas.auth import GoogleLoginRequest, LoginResponse
from app.services.auth_service import google_login_user

from app.schemas.auth import (
    LoginRequest,
    LoginResponse,
    RefreshRequest,
    RefreshResponse,
    RegisterRequest,
    UserResponse
)

from app.services.auth_service import (
    login_user,
    refresh_user_token,
    logout_user,
    register_user
)

from app.core.dependencies import get_current_user
from app.schemas.auth import UserResponse
from app.models.user import User

router = APIRouter(
    prefix="/auth",
    tags=["Authentication"]
)


@router.post(
    "/register",
    status_code=status.HTTP_201_CREATED
)
def register(
    data: RegisterRequest,
    db: Session = Depends(get_db)
):
    user = register_user(db, data)

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email sudah terdaftar"
        )

    return {
        "message": "Registrasi berhasil",
        "user": UserResponse.model_validate(user)
    }

@router.post("/login", response_model=LoginResponse)
def login(
    data: LoginRequest,
    db: Session = Depends(get_db)
):
    result = login_user(db, data)

    if result is None:
        raise HTTPException(
            status_code=401,
            detail="Email atau password salah"
        )

    return {
        "message": "Login berhasil",
        "token": {
            "access_token": result["access_token"],
            "refresh_token": result["refresh_token"],
            "token_type": "bearer",
            "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            "refresh_expires_in": settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400
        },
        "user": result["user"]
    }

@router.post("/refresh", response_model=RefreshResponse)
def refresh(
    data: RefreshRequest,
    db: Session = Depends(get_db)
):
    result = refresh_user_token(
        db,
        data.refresh_token
    )

    if result is None:
        raise HTTPException(
            status_code=401,
            detail="Refresh token tidak valid atau sudah kedaluwarsa"
        )

    return {
        "message": "Token berhasil diperbarui",
        "token": {
            "access_token": result["access_token"],
            "refresh_token": result["refresh_token"],
            "token_type": "bearer",
            "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            "refresh_expires_in": settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400
        }
    }

@router.get("/me", response_model=UserResponse)
def get_profile(
    current_user: User = Depends(get_current_user)
):
    return current_user

@router.post("/google", response_model=LoginResponse)
def google_login(
    data: GoogleLoginRequest,
    db: Session = Depends(get_db)
):
    result, error = google_login_user(
        db,
        data.id_token
    )

    if error == "INVALID_TOKEN":
        raise HTTPException(
            status_code=401,
            detail="Google ID Token tidak valid"
        )

    if error == "EMAIL_ALREADY_REGISTERED":
        raise HTTPException(
            status_code=409,
            detail="Email sudah terdaftar. Silakan login dengan metode sebelumnya."
        )

    if error == "ACCOUNT_INACTIVE":
        raise HTTPException(
            status_code=403,
            detail="Akun tidak aktif"
        )

    return {
        "message": "Google Login berhasil",
        "token": {
            "access_token": result["access_token"],
            "refresh_token": result["refresh_token"],
            "token_type": "bearer",
            "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            "refresh_expires_in": settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400
        },
        "user": result["user"]
    }

@router.post("/logout")
def logout(
    data: RefreshRequest,
    db: Session = Depends(get_db)
):
    success = logout_user(db, data.refresh_token)

    if not success:
        raise HTTPException(
            status_code=401,
            detail="Refresh token tidak valid"
        )

    return {
        "message": "Logout berhasil"
    }