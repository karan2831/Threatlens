import os
import logging
from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("threatlens")

# Load environment variables from backend/.env
load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")

if not DATABASE_URL:
    raise RuntimeError("Missing required environment variable: DATABASE_URL")

# Load and validate Supabase integration credentials
SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_ANON_KEY = os.getenv("SUPABASE_ANON_KEY")
SUPABASE_SERVICE_ROLE_KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY")

required = [
    "SUPABASE_URL",
    "SUPABASE_SERVICE_ROLE_KEY"
]

for key in required:
    if not os.getenv(key):
        raise RuntimeError(
            f"Missing required environment variable: {key}"
        )

logger.info("Supabase configuration loaded successfully")

# Parse connection host for diagnostic logging
try:
    host_info = DATABASE_URL.split("@")[1].split("/")[0]
except IndexError:
    host_info = "Unknown Host"

logger.info(f"Database host detected: {host_info}")
logger.info("Initializing SQLAlchemy engine and connection pool...")

if DATABASE_URL.startswith("sqlite"):
    engine = create_engine(
        DATABASE_URL, 
        connect_args={"check_same_thread": False}
    )
else:
    engine = create_engine(
        DATABASE_URL, 
        pool_pre_ping=True,
        pool_size=10,
        max_overflow=20
    )

logger.info("Connection pool initialized successfully.")

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

def get_db():
    """Dependency provider for database session injection in FastAPI endpoints."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
