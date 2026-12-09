import os
from datetime import timedelta

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RUNTIME_ENV = os.environ.get("FOODSHARE_ENV", "development").lower()


class Config:
    """Application configuration for FoodShare."""

    SECRET_KEY = os.environ.get("FOODSHARE_SECRET_KEY")
    if RUNTIME_ENV == "production":
        if not SECRET_KEY:
            raise RuntimeError("FOODSHARE_SECRET_KEY must be set in production.")
    else:
        SECRET_KEY = SECRET_KEY or "foodshare-dev-secret-key-change-in-production-2026"

    DATABASE_PATH = os.environ.get(
        "FOODSHARE_DB_PATH",
        os.path.join(BASE_DIR, "foodshare.db"),
    )
    SCHEMA_PATH = os.path.join(BASE_DIR, "database.sql")

    # File upload settings
    UPLOAD_FOLDER = os.environ.get(
        "FOODSHARE_UPLOAD_FOLDER",
        os.path.join(BASE_DIR, "static", "uploads"),
    )
    MAX_CONTENT_LENGTH = 5 * 1024 * 1024  # 5 MB limit
    ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "gif"}

    # Session security settings
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("FOODSHARE_HTTPS", "0") == "1"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)

    # Seeded Admin account (override via environment variables in production)
    DEFAULT_ADMIN_EMAIL = os.environ.get("FOODSHARE_ADMIN_EMAIL")
    DEFAULT_ADMIN_PASS = os.environ.get("FOODSHARE_ADMIN_PASS")
    if RUNTIME_ENV == "production":
        if not DEFAULT_ADMIN_EMAIL or not DEFAULT_ADMIN_PASS:
            raise RuntimeError(
                "FOODSHARE_ADMIN_EMAIL and FOODSHARE_ADMIN_PASS must be set in production."
            )
    else:
        DEFAULT_ADMIN_EMAIL = DEFAULT_ADMIN_EMAIL or "admin@foodshare.local"
        DEFAULT_ADMIN_PASS = DEFAULT_ADMIN_PASS or "Admin@123"
    DEFAULT_ADMIN_NAME = os.environ.get("FOODSHARE_ADMIN_NAME", "FoodShare Admin")

    # Food categories and fallback placeholder images
    FOOD_CATEGORIES = [
        "Cooked meal",
        "Fruits & vegetables",
        "Bakery",
        "Packaged food",
        "Groceries",
        "Dairy & beverages",
    ]

    FRESHNESS_LEVELS = [
        "Freshly Prepared",
        "Fresh",
        "Good (Consume Soon)",
        "Sealed / Packaged",
    ]

    CATEGORY_IMAGES = {
        "Cooked meal": "/static/images/cat-cooked.svg",
        "Fruits & vegetables": "/static/images/cat-produce.svg",
        "Bakery": "/static/images/cat-bakery.svg",
        "Packaged food": "/static/images/cat-packaged.svg",
        "Groceries": "/static/images/cat-groceries.svg",
        "Dairy & beverages": "/static/images/cat-dairy.svg",
    }

