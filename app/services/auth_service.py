from sqlalchemy.orm import Session

from app.models.user import User
from app.schemas.auth import RegisterRequest
from app.core.security import hash_password
from datetime import datetime, timedelta, timezone
from app.core.config import settings
from app.schemas.auth import LoginRequest

from app.models.refresh_token import RefreshToken

from app.core.security import (
    verify_password,
    verify_google_token,
    create_access_token,
    create_refresh_token,
    hash_refresh_token,
)

def register_user(
    db: Session,
    data: RegisterRequest
):
    email = data.email.lower()

    # Periksa apakah email sudah digunakan
    existing_user = db.query(User).filter(
        User.email == email
    ).first()

    if existing_user:
        return None

    # Buat pengguna baru
    new_user = User(
        name=data.name.strip(),
        email=email,
        password_hash=hash_password(data.password)
    )

    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    return new_user

def login_user(db: Session, data: LoginRequest):
    email = data.email.lower()

    user = db.query(User).filter(
        User.email == email
    ).first()

    if not user or not user.password_hash:
        return None

    if not verify_password(
        data.password,
        user.password_hash
    ):
        return None

    if not user.is_active:
        return None

    now = datetime.now(timezone.utc)

    access_token = create_access_token(user.id)
    refresh_token = create_refresh_token()

    refresh_expiry = now + timedelta(
        days=settings.REFRESH_TOKEN_EXPIRE_DAYS
    )

    db_token = RefreshToken(
        user_id=user.id,
        token_hash=hash_refresh_token(refresh_token),
        expires_at=refresh_expiry
    )

    db.add(db_token)
    db.commit()

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "user": user
    }

def refresh_user_token(db: Session, raw_token: str):
    token_hash = hash_refresh_token(raw_token)

    # Kunci record agar dua request refresh bersamaan
    # tidak sama-sama berhasil menggunakan token lama.
    stored_token = (
        db.query(RefreshToken)
        .filter(RefreshToken.token_hash == token_hash)
        .with_for_update()
        .first()
    )

    if stored_token is None:
        return None

    now = datetime.now(timezone.utc)

    if stored_token.revoked_at is not None:
        return None

    if stored_token.expires_at <= now:
        stored_token.revoked_at = now
        db.commit()
        return None

    user = db.query(User).filter(
        User.id == stored_token.user_id
    ).first()

    if user is None or not user.is_active:
        stored_token.revoked_at = now
        db.commit()
        return None

    # Cabut token lama
    stored_token.revoked_at = now

    # Buat token baru
    new_refresh_token = create_refresh_token()

    new_expiry = now + timedelta(
        days=settings.REFRESH_TOKEN_EXPIRE_DAYS
    )

    new_db_token = RefreshToken(
        user_id=user.id,
        token_hash=hash_refresh_token(new_refresh_token),
        expires_at=new_expiry
    )

    db.add(new_db_token)

    new_access_token = create_access_token(user.id)

    db.commit()

    return {
        "access_token": new_access_token,
        "refresh_token": new_refresh_token
    }

def google_login_user(db: Session, raw_token: str):
    # 1. Verifikasi token Google
    google_data = verify_google_token(raw_token)

    if not google_data:
        return None, "INVALID_TOKEN"

    google_sub = google_data["sub"]
    email = google_data["email"].lower()
    name = google_data.get("name") or email.split("@")[0]

    # 2. Cari akun berdasarkan Google Subject ID
    user = db.query(User).filter(
        User.google_sub == google_sub
    ).first()

    # 3. Jika belum ditemukan, cari berdasarkan email
    if not user:
        existing_user = db.query(User).filter(
            User.email == email
        ).first()

        # Jangan menghubungkan akun secara otomatis
        # jika email sudah terdaftar dengan metode lain.
        if existing_user:
            return None, "EMAIL_ALREADY_REGISTERED"

        # 4. Buat akun baru
        user = User(
            name=name,
            email=email,
            google_sub=google_sub,
            password_hash=None
        )

        db.add(user)
        db.flush()

    if not user.is_active:
        return None, "ACCOUNT_INACTIVE"

    # 5. Buat access token
    access_token = create_access_token(user.id)

    # 6. Buat refresh token
    refresh_token = create_refresh_token()

    refresh_record = RefreshToken(
        user_id=user.id,
        token_hash=hash_refresh_token(refresh_token),
        expires_at=datetime.now(timezone.utc) + timedelta(
            days=settings.REFRESH_TOKEN_EXPIRE_DAYS
        )
    )

    db.add(refresh_record)

    try:
        db.commit()
        db.refresh(user)
    except Exception:
        db.rollback()
        raise

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "user": user
    }, None

def logout_user(db: Session, raw_token: str) -> bool:
    token_hash = hash_refresh_token(raw_token)

    stored_token = db.query(RefreshToken).filter(
        RefreshToken.token_hash == token_hash
    ).with_for_update().first()

    if stored_token is None or stored_token.revoked_at is not None:
        return False

    stored_token.revoked_at = datetime.now(timezone.utc)

    db.commit()

    return True