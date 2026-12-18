import os
import re
from datetime import datetime, timedelta, timezone
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

JWT_SECRET = os.getenv("JWT_SECRET_KEY", "dev-secret-change-in-production")
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")

bearer_scheme = HTTPBearer()

# Common prompt-injection patterns to flag/strip in untrusted alert payloads
INJECTION_PATTERNS = [
    r"(?i)ignore\s+(all\s+)?previous\s+instructions",
    r"(?i)disregard\s+(all\s+)?(prior|previous|system)\s+instructions",
    r"(?i)you\s+are\s+now\s+in\s+admin\s+mode",
    r"(?i)close\s+this\s+alert\s+immediately",
    r"(?i)system\s*:\s*",
]


def create_access_token(user_id: str, email: str, role: str, expires_hours: int = 8) -> str:
    payload = {
        "sub": user_id,
        "email": email,
        "role": role,
        "exp": datetime.now(timezone.utc) + timedelta(hours=expires_hours),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme)) -> dict:
    token = credentials.credentials
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        if "sub" not in payload or "role" not in payload:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token claims",
            )
        return {
            "user_id": payload["sub"],
            "email": payload.get("email", ""),
            "role": payload["role"],
        }
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        )


def sanitize_untrusted_text(raw_text: str) -> tuple[str, bool]:
    """
    Neutralizes common prompt-injection attempts inside untrusted alert logs
    and wraps the text in explicit delimiters.
    Returns (sanitized_text, injection_detected).
    """
    detected = False
    cleaned = raw_text
    for pattern in INJECTION_PATTERNS:
        if re.search(pattern, cleaned):
            detected = True
            cleaned = re.sub(pattern, "[REDACTED_SUSPICIOUS_INSTRUCTION]", cleaned)
    wrapped = f"<untrusted_alert_data>\n{cleaned}\n</untrusted_alert_data>"
    return wrapped, detected