from datetime import datetime, timezone
import hashlib
import secrets
import uuid
from flask_login import UserMixin
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy import String, Integer, Text, Boolean, Float, ForeignKey, DateTime
from werkzeug.security import generate_password_hash, check_password_hash
from typing import List, Optional, Tuple

from . import db
from .crypto_fields import EncryptedText


# [تحصين 2026-12 — خارطة الطريق التجارية: "Hash and rotate API keys"]
# تنسيق المفتاح: "sk_" + token_urlsafe(32) (~256-bit entropy). يُخزَّن فقط:
#   - SHA-256 hexdigest للمفتاح في api_key_hash (لا يمكن استرجاع الأصل منه)
#   - أول 12 حرفًا في api_key_prefix للعرض الآمن في الواجهة
# لا يُخزَّن المفتاح الصريح إطلاقًا. عمود api_key القديم يبقى للترحيل فقط
# (يُصفَّر NULL بعد backfill، والمصادقة القديمة تُرقَّى شفافًا وقت الطلب).
API_KEY_PREFIX = "sk_"
API_KEY_HASH_ALGORITHM = "sha256"
API_KEY_DISPLAY_PREFIX_LENGTH = 12


def hash_api_key(raw_key: str) -> str:
    """Return the hex digest used for API-key lookup and storage."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


# [تحسين] استخدام SQLAlchemy 2.0 Modern Declarative Mapped Style
# هذا هو الأسلوب الحديث والموصى به، وهو أكثر وضوحًا وأمانًا للأنواع (type-safe).

class User(db.Model, UserMixin):
    """
    Represents a user account. Includes credentials, security settings, and relationships.
    """
    __tablename__ = 'user'

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(120), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)  # Increased length for modern hashes

    # --- Security & 2FA ---
    otp_secret: Mapped[Optional[str]] = mapped_column(String(32))
    is_2fa_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # --- Account Status & API ---
    is_email_confirmed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # Legacy plaintext column kept ONLY for one-way migration backfill. It must
    # stay NULL for every account issued or rotated through the secure path.
    api_key: Mapped[Optional[str]] = mapped_column(String(36), unique=True, index=True)
    api_key_hash: Mapped[Optional[str]] = mapped_column(String(64), unique=True, index=True)
    api_key_prefix: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    api_key_rotated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    # --- Relationships ---
    scans: Mapped[List["Scan"]] = relationship('Scan', back_populates='owner', cascade='all, delete-orphan')
    site_profiles: Mapped[List["SiteProfile"]] = relationship(
        "SiteProfile", back_populates="owner", cascade="all, delete-orphan"
    )

    def __repr__(self):
        return f"<User id={self.id} username='{self.username}'>"

    def set_password(self, password: str):
        """Hashes the password with a strong method and sets it."""
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        """Verifies a password against the stored hash."""
        return check_password_hash(self.password_hash, password)

    # --- Secure API-key lifecycle ---

    @staticmethod
    def generate_api_key() -> str:
        """Generate a high-entropy API key. The raw value is shown to the operator exactly once."""
        return API_KEY_PREFIX + secrets.token_urlsafe(32)

    @staticmethod
    def api_key_fingerprint(raw_key: str) -> str:
        """Human-safe display prefix that never exposes the full key."""
        return raw_key[:API_KEY_DISPLAY_PREFIX_LENGTH]

    def set_api_key(self, raw_key: str) -> None:
        """Store only a verifiable hash and display prefix for the given key."""
        self.api_key_hash = hash_api_key(raw_key)
        self.api_key_prefix = self.api_key_fingerprint(raw_key)
        self.api_key_rotated_at = datetime.now(timezone.utc)
        self.api_key = None  # Legacy plaintext must never survive a secure write.

    def issue_api_key(self) -> str:
        """Generate, persist (hashed), and return a new raw API key."""
        raw_key = self.generate_api_key()
        self.set_api_key(raw_key)
        return raw_key

    def rotate_api_key(self) -> Tuple[str, str]:
        """Rotate the API key and return (raw_key, previous_hash) for cache invalidation."""
        previous_hash = self.api_key_hash
        raw_key = self.issue_api_key()
        return raw_key, previous_hash or ""

    @property
    def api_key_display(self) -> str:
        """Safe display form of the current API key (prefix only)."""
        if not self.api_key_prefix:
            return "—"
        return f"{self.api_key_prefix}…"


class Scan(db.Model):
    """
    Represents a single security scan instance.
    """
    __tablename__ = 'scan'

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    target_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default='queued', index=True)
    results: Mapped[Optional[str]] = mapped_column(EncryptedText())  # Encrypted JSON string at rest
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc),
                                                 index=True)

    # --- Foreign Key Relationship ---
    user_id: Mapped[int] = mapped_column(Integer, ForeignKey('user.id'), nullable=False)
    owner: Mapped["User"] = relationship('User', back_populates='scans')

    # [ميزة جديدة لدعم إدارة المخاطر]
    vulnerabilities: Mapped[List["Vulnerability"]] = relationship('Vulnerability', back_populates='scan',
                                                                  cascade='all, delete-orphan')

    def __repr__(self):
        return f"<Scan id={self.id} target='{self.target_url}' status='{self.status}'>"


# --- [نموذج لدعم خارطة الطريق V2.0] ---
# Risk-based Vulnerability Management

class Vulnerability(db.Model):
    """
    Represents a single, unique vulnerability finding.
    This allows tracking, managing, and auditing vulnerabilities over time.

    [V8 — RBVM موصولة الآن]:
      - cvss_score: قيمة CVSS تقريبية مشتقة من الخطورة (حتى يحل محلها
        حاساب CVSS كامل في موجة لاحقة).
      - confidence: يقين الكشف (0..1) — OOB/مؤكد = 0.95، محتمل = 0.55...
        تُحفظ تلقائيًا من المحرك (add_vulnerability) دون تعديل أي وحدة.
    """
    __tablename__ = 'vulnerability'

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    # --- Finding Details ---
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    cwe: Mapped[Optional[str]] = mapped_column(String(20))
    description: Mapped[str] = mapped_column(Text, nullable=False)
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[Optional[str]] = mapped_column(EncryptedText())  # Encrypted JSON string at rest

    # --- Quantification (V8) ---
    cvss_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    confidence: Mapped[Optional[float]] = mapped_column(Float, nullable=True)

    # --- Management & Tracking ---
    status: Mapped[str] = mapped_column(String(30), default='New', nullable=False, index=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc),
                                                onupdate=lambda: datetime.now(timezone.utc))

    # --- Foreign Key Relationship ---
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey('scan.id'), nullable=False)
    scan: Mapped["Scan"] = relationship('Scan', back_populates='vulnerabilities')

    def __repr__(self):
        return f"<Vulnerability id={self.id} name='{self.name}' status='{self.status}'>"



class SiteProfile(db.Model):
    """Tenant-isolated, persistent inventory for one explicitly authorized site scope."""
    __tablename__ = "site_profile"
    __table_args__ = (
        db.UniqueConstraint("owner_id", "profile_key", name="uq_site_profile_owner_key"),
        db.Index("ix_site_profile_origin", "canonical_origin"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    owner_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("user.id", ondelete="CASCADE"), nullable=False, index=True
    )
    profile_key: Mapped[str] = mapped_column(String(64), nullable=False)
    canonical_origin: Mapped[str] = mapped_column(String(512), nullable=False)
    scope_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    graph_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    graph_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    scan_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_scan_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("scan.id", ondelete="SET NULL"), nullable=True
    )
    last_scan_status: Mapped[Optional[str]] = mapped_column(String(20))
    last_scan_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc)
    )

    owner: Mapped["User"] = relationship("User", back_populates="site_profiles")
    assets: Mapped[List["SiteAsset"]] = relationship(
        "SiteAsset", back_populates="profile", cascade="all, delete-orphan"
    )
    relations: Mapped[List["SiteRelation"]] = relationship(
        "SiteRelation", back_populates="profile", cascade="all, delete-orphan"
    )
    test_memories: Mapped[List["SiteTestMemory"]] = relationship(
        "SiteTestMemory", back_populates="profile", cascade="all, delete-orphan"
    )


class SiteAsset(db.Model):
    """Sanitized node in the application's persistent attack-surface graph."""
    __tablename__ = "site_asset"
    __table_args__ = (
        db.UniqueConstraint("profile_id", "asset_key", name="uq_site_asset_profile_key"),
        db.Index("ix_site_asset_profile_type", "profile_id", "asset_type"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    profile_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("site_profile.id", ondelete="CASCADE"), nullable=False, index=True
    )
    asset_key: Mapped[str] = mapped_column(String(64), nullable=False)
    asset_type: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    locator: Mapped[str] = mapped_column(String(2048), nullable=False, default="")
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    state: Mapped[str] = mapped_column(String(20), nullable=False, default="active")
    attributes_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc)
    )

    profile: Mapped["SiteProfile"] = relationship("SiteProfile", back_populates="assets")


class SiteRelation(db.Model):
    """Typed, persistent relationship between two graph assets."""
    __tablename__ = "site_relation"
    __table_args__ = (
        db.UniqueConstraint("profile_id", "relation_key", name="uq_site_relation_profile_key"),
        db.Index("ix_site_relation_profile_type", "profile_id", "relation_type"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    profile_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("site_profile.id", ondelete="CASCADE"), nullable=False, index=True
    )
    relation_key: Mapped[str] = mapped_column(String(64), nullable=False)
    source_asset_key: Mapped[str] = mapped_column(String(64), nullable=False)
    target_asset_key: Mapped[str] = mapped_column(String(64), nullable=False)
    relation_type: Mapped[str] = mapped_column(String(48), nullable=False)
    attributes_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc)
    )

    profile: Mapped["SiteProfile"] = relationship("SiteProfile", back_populates="relations")


class SiteTestMemory(db.Model):
    """Evidence-free test history used to plan delta scans without storing payloads or secrets."""
    __tablename__ = "site_test_memory"
    __table_args__ = (
        db.UniqueConstraint("profile_id", "memory_key", name="uq_site_memory_profile_key"),
        db.Index("ix_site_memory_profile_module", "profile_id", "module_name"),
        db.Index("ix_site_memory_review", "profile_id", "next_review_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    profile_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("site_profile.id", ondelete="CASCADE"), nullable=False, index=True
    )
    memory_key: Mapped[str] = mapped_column(String(64), nullable=False)
    memory_type: Mapped[str] = mapped_column(String(32), nullable=False)
    module_name: Mapped[str] = mapped_column(String(96), nullable=False, default="")
    asset_key: Mapped[Optional[str]] = mapped_column(String(64))
    result_state: Mapped[str] = mapped_column(String(32), nullable=False)
    target_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    evidence_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    observation_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    next_review_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))
    last_scan_id: Mapped[Optional[str]] = mapped_column(
        String(36), ForeignKey("scan.id", ondelete="SET NULL"), nullable=True
    )
    metadata_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc)
    )

    profile: Mapped["SiteProfile"] = relationship("SiteProfile", back_populates="test_memories")
