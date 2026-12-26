"""User and Role ORM models."""

from datetime import datetime
from typing import List, Optional

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from core.storage.models.base import Base
from core.time import utcnow


class Principal(Base):
    """Whoever or whatever acts: a person, a service account, an agent, or the
    system. The id never changes and is never reused, and the row outlives the
    account: deleting one sets ``deleted_at``. For a person or a service account
    the id is the ``user_id``; an agent's is ``agent:<key>``; the system's is
    ``system``. Built by ``core/upgrade/versions/0003_principals_sign_ins.sql``.
    """

    __tablename__ = "principals"

    principal_id: Mapped[str] = mapped_column(Text, primary_key=True)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    # What to call it. Erasure may blank it; the id stays.
    label: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    deleted_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    __table_args__ = (
        CheckConstraint(
            "kind IN ('person', 'service_account', 'agent', 'system')",
            name="principals_kind_check",
        ),
    )


class SignIn(Base):
    """One sign-in, from login to its end: the server's record of it.

    Its id rides on both tokens as ``sid`` and survives every refresh. A token
    is honoured only while this row is open and inside the session policy
    (``core/auth/session_policy.py``); ending the row refuses it at the next
    request.
    """

    __tablename__ = "sign_ins"

    sign_in_id: Mapped[str] = mapped_column(String(50), primary_key=True)
    principal_id: Mapped[str] = mapped_column(
        Text,
        ForeignKey("principals.principal_id", ondelete="RESTRICT"),
        nullable=False,
    )
    started_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    # The current refresh token's expiry; each refresh moves it.
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    ended_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    end_reason: Mapped[Optional[str]] = mapped_column(String(30), nullable=True)
    # When the person last confirmed: completing MFA at sign-in, a confirmation
    # or a strong check, and, with Require MFA off, a password. Confirm it's you
    # counts from it (core/auth/step_up.py): the privileged idle limit, up to
    # 12 hours, or 10 minutes when that limit is 0.
    confirmed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    # Failed confirmations in a row; the third ends the sign-in.
    confirm_failures: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    # The person's last own action: what the idle limit counts from. An idle
    # setting of 0 is no idle limit, so idleness does not end the sign-in.
    last_action_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    # 'password', 'mfa', 'mfa_step_down', 'recovery_step_down' or 'sso'
    auth_method: Mapped[str] = mapped_column(
        String(20), nullable=False, default="password", server_default="password"
    )
    # An SSO sign-in's way of meeting MFA (core/auth/sign_ins.py, epic #4751).
    mfa_met: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    # Set when the end comes before started_at plus the absolute length: an SSO
    # sign-in whose MFA came from an earlier sign-in at the provider.
    # Not the length cap: a password sign-in never has one (core/auth/sign_ins.py).
    ends_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    # The absolute end under the length in force when the sign-in started, pulled
    # earlier when the length is lowered. A later raise does not pass it. Null on
    # a row from before it was recorded: that row still lengthens on a raise.
    capped_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    # When the length is counted from, set once at the start. A provider factor
    # that counted is that sign-in; every other sign-in is its start. Not
    # confirmed_at: a later confirm moves that.
    counted_from: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    # The browser's user agent: the sign-in's tokens are honoured only from it.
    user_agent: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    device: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    address: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # Advances with each refresh; a refresh token carries the one it was minted at.
    refresh_generation: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    refresh_rotated_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime, nullable=True
    )

    __table_args__ = (
        CheckConstraint(
            "end_reason IN ('sign_out', 'expiry', 'revoked', 'idle', 'length_limit',"
            " 'token_reuse', 'upgrade', 'account_changed', 'deactivated', 'erased',"
            " 'ended_by_person', 'ended_by_admin', 'everyone_signed_out',"
            " 'sign_in_limit', 'too_many_confirmations', 'restore',"
            " 'recovery', 'mfa_reset', 'sso_required')",
            name="sign_ins_end_reason_check",
        ),
        CheckConstraint(
            "mfa_met IN ('provider_mfa', 'provider_phr', 'vigil_factor',"
            " 'step_down', 'none')",
            name="sign_ins_mfa_met_check",
        ),
        Index("idx_sign_ins_principal", "principal_id"),
    )


class SecurityKey(Base):
    """A security key (WebAuthn credential) a person registered (#4234).

    Holds what verifying an assertion needs and nothing else: no attestation, no
    authenticator model. Belongs to the principal's account like ``sign_ins``;
    ``core/auth/security_keys.py`` owns it.
    """

    __tablename__ = "security_keys"

    key_id: Mapped[str] = mapped_column(String(50), primary_key=True)
    principal_id: Mapped[str] = mapped_column(
        Text,
        ForeignKey("principals.principal_id", ondelete="RESTRICT"),
        nullable=False,
    )
    credential_id: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    # The COSE-encoded public key and its COSE algorithm number.
    public_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    algorithm: Mapped[int] = mapped_column(Integer, nullable=False)
    sign_count: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default=text("0")
    )
    # The person's name for it.
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    # Replay guard for an authenticator whose counter never moves.
    last_challenge: Mapped[Optional[bytes]] = mapped_column(LargeBinary, nullable=True)

    __table_args__ = (
        Index("idx_security_keys_principal", "principal_id"),
        Index("uq_security_keys_credential", "credential_id", unique=True),
    )


class SsoLink(Base):
    """An account's identity at the single sign-on provider (#4284): the
    provider's issuer and subject. One subject names one account; the link is
    made at the first sign-in through the provider. ``core/auth/sso.py`` owns it.
    """

    __tablename__ = "sso_links"

    link_id: Mapped[str] = mapped_column(String(50), primary_key=True)
    principal_id: Mapped[str] = mapped_column(
        Text,
        ForeignKey("principals.principal_id", ondelete="RESTRICT"),
        nullable=False,
    )
    issuer: Mapped[str] = mapped_column(Text, nullable=False)
    subject: Mapped[str] = mapped_column(Text, nullable=False)
    # The provider's externalId. Nullable until a sign-in or a push records it.
    # Unique per issuer when set. ``managed`` is set by a push, not by sign-in.
    directory_id: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    managed: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )

    __table_args__ = (
        Index("idx_sso_links_principal", "principal_id"),
        Index("uq_sso_links_subject", "issuer", "subject", unique=True),
        Index(
            "uq_sso_links_directory",
            "issuer",
            "directory_id",
            unique=True,
            postgresql_where=text("directory_id IS NOT NULL"),
        ),
    )


class AuthLink(Base):
    """A single-use link that reaches a public screen: an invite (#4226), a
    password reset, or a confirmation of an address the person changed. Only
    the SHA-256 of the random value is kept; the value itself is shown once
    and never stored. ``core/auth/invites.py`` owns it.
    """

    __tablename__ = "auth_links"

    link_id: Mapped[str] = mapped_column(String(50), primary_key=True)
    kind: Mapped[str] = mapped_column(String(10), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    # The address an invite is for; a reset names its account instead.
    email: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    principal_id: Mapped[Optional[str]] = mapped_column(
        Text, ForeignKey("principals.principal_id", ondelete="RESTRICT"), nullable=True
    )
    # Not a foreign key: a role deleted since is refused at acceptance.
    role_id: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    invited_by: Mapped[Optional[str]] = mapped_column(
        Text, ForeignKey("principals.principal_id", ondelete="RESTRICT"), nullable=True
    )
    channel: Mapped[Optional[str]] = mapped_column(String(10), nullable=True)
    issued_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    used_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    # Set when the trail first recorded the link as expired.
    expired_noted_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime, nullable=True
    )
    # Failed tries (a refused password or a taken username).
    attempts: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    # Teams chosen for the account, kept until accept. Null joins the default team.
    team_ids: Mapped[Optional[list[str]]] = mapped_column(
        ARRAY(String(50)), nullable=True
    )

    __table_args__ = (
        CheckConstraint(
            "kind IN ('invite', 'reset', 'email')", name="auth_links_kind_check"
        ),
        Index("uq_auth_links_token_hash", "token_hash", unique=True),
        # One open invite per address, whatever its expiry: replacing closes it.
        Index(
            "uq_auth_links_open_invite",
            text("lower(email)"),
            unique=True,
            postgresql_where=text(
                "kind = 'invite' AND used_at IS NULL AND revoked_at IS NULL"
            ),
        ),
        # One open email-confirmation link per account: a new one closes the last.
        Index(
            "uq_auth_links_open_email",
            "principal_id",
            unique=True,
            postgresql_where=text(
                "kind = 'email' AND used_at IS NULL AND revoked_at IS NULL"
            ),
        ),
    )


class User(Base):
    """
    User Model - System users with authentication and authorization.

    Stores user credentials, profile information, and role assignments.
    """

    __tablename__ = "users"

    # Primary key
    user_id: Mapped[str] = mapped_column(String(50), primary_key=True)
    # Equal to user_id. The account is deleted by marking this principal.
    principal_id: Mapped[str] = mapped_column(
        Text,
        ForeignKey("principals.principal_id", ondelete="RESTRICT"),
        unique=True,
        nullable=False,
    )

    # Authentication
    username: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    email: Mapped[str] = mapped_column(String(200), unique=True, nullable=False)
    # NULL for a service account: it signs in by token only (#4224).
    password_hash: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)

    # Profile
    full_name: Mapped[str] = mapped_column(String(200), nullable=False)
    # Slack member ID an admin binds to this account (#7102); one account per ID.
    slack_user_id: Mapped[Optional[str]] = mapped_column(
        Text, unique=True, nullable=True
    )

    # Role and permissions
    role_id: Mapped[str] = mapped_column(
        String(50), ForeignKey("roles.role_id"), nullable=False
    )

    # Status
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # Why the account is inactive, written only by deactivate_account and cleared
    # on reactivate. Null on rows deactivated before this existed, and that is
    # not a sync deactivation. scim_version is the If-Match token for a push.
    deactivation_route: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    deactivated_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    scim_version: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default=text("1")
    )

    # MFA
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    mfa_secret: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    mfa_recovery_codes: Mapped[list] = mapped_column(
        JSONB, nullable=False, default=list
    )
    # Last accepted TOTP time step (unix_time // 30); that step and earlier
    # ones are refused so a code works once (RFC 6238 §5.2).
    mfa_last_totp_step: Mapped[Optional[int]] = mapped_column(BigInteger, nullable=True)

    # Session tracking
    last_login: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    login_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    # Failed-login tracking and account lockout
    failed_login_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    # Locked while locked_until is in the future, or, with locked_at set and
    # locked_until empty, until an Unlock or a password reset.
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    locked_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    locked_from: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # Dormancy (#4176). The activity clock starts no earlier than this (the upgrade,
    # or the account's last reactivation); dormancy_warned_at is when its holder
    # and managers were last warned, dormancy_held_at when managers were last told
    # it was kept as the last role manager. See core/auth/dormancy.py.
    dormancy_floor: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    dormancy_warned_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime, nullable=True
    )
    dormancy_held_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime, nullable=True
    )

    # Break-glass (#4532): when the host marked this account. Set and cleared only
    # by scripts/reset_password.py. A marked account signs in under Require SSO
    # with its password, a code and a reason; its lock is always timed, and it is
    # left out of dormancy and password expiry.
    break_glass_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    # Password history — list of prior bcrypt hashes, newest first. Used
    # to reject reuse of the last N passwords. Capped in application code.
    password_history: Mapped[List[str]] = mapped_column(
        JSONB, nullable=False, default=list, server_default="[]"
    )
    password_changed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime, nullable=True
    )

    # A machine login, not a person: today only Medic's gateway (D2-17). Exempt
    # from lockout and held to the Viewer role. Set only by
    # core/auth/service_account.py, which the enable flow runs, or
    # POST /api/users/service-accounts.
    service_account: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    # A created service account's purpose, and the person answerable for it, by
    # principal id: an erasure rewrites names but keeps ids (#4224).
    purpose: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    accountable_principal_id: Mapped[Optional[str]] = mapped_column(
        Text, ForeignKey("principals.principal_id", ondelete="RESTRICT"), nullable=True
    )

    # Timestamps
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        default=utcnow,
        onupdate=utcnow,
        server_default=text("now()"),
    )

    # Indexes
    __table_args__ = (
        Index("idx_user_username", "username"),
        Index("idx_user_email", "email"),
        Index("idx_user_role_id", "role_id"),
        Index("idx_user_is_active", "is_active"),
    )


class Role(Base):
    """
    Role Model - Defines user roles and their permissions.

    RBAC (Role-Based Access Control) system for authorization.
    """

    __tablename__ = "roles"

    # Primary key
    role_id: Mapped[str] = mapped_column(String(50), primary_key=True)

    # Role details
    name: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)

    # Permissions (JSONB for flexibility)
    permissions: Mapped[dict] = mapped_column(JSONB, nullable=False, default={})

    # System role flag (cannot be deleted/modified)
    is_system_role: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    # A wall display (#7119): replies hide every IP, the sign-in holds up to 24 h
    # with no idle limit. Only a role with read permissions may be marked.
    is_display: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )

    # Timestamps
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        default=utcnow,
        onupdate=utcnow,
        server_default=text("now()"),
    )

    # Indexes
    __table_args__ = (Index("idx_role_name", "name"),)


class McpCredential(Base):
    """A credential a program holds, to reach Vigil's MCP surface.

    Tied to a user and carrying no permissions of its own: what the holder may
    do is what that user may do. See ``infra/database/init/34_mcp_credentials.sql``
    for why it is a table of its own rather than columns on ``users``. Deleting
    the user revokes it and keeps the row, so the foreign key restricts.
    """

    __tablename__ = "mcp_credentials"

    credential_id: Mapped[str] = mapped_column(String(50), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        String(50), ForeignKey("users.user_id", ondelete="RESTRICT"), nullable=False
    )

    # SHA-256 of a token this never stores. The token is 256 bits from a
    # CSPRNG, so there is nothing to guess; bcrypt's work factor is for a
    # secret a person chose, and would be paid on every call a program makes.
    token_hash: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    label: Mapped[str] = mapped_column(String(200), nullable=False)

    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    # The credential that replaced this one when it was rotated. Set once: a
    # rotated credential is not rotated again.
    successor_id: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    # When the unused-token reminder went out (core.auth.token_unused). Whether it
    # still counts is judged against last use, the last restore and the period.
    reminded_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    # An OAuth grant (#4787): the client it was issued to, the access token's
    # end, and SHA-256s of the current and previous refresh tokens. All null on
    # a personal API token.
    oauth_client_id: Mapped[Optional[str]] = mapped_column(
        String(2000), ForeignKey("oauth_clients.client_id"), nullable=True
    )
    access_expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime, nullable=True
    )
    refresh_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    previous_refresh_hash: Mapped[Optional[str]] = mapped_column(
        String(64), nullable=True
    )
    # The resource (RFC 8707) a grant's tokens are for (#4788, revision 0099).
    resource: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    __table_args__ = (Index("idx_mcp_credentials_user", "user_id"),)

    def is_usable(self, now: Optional[datetime] = None) -> bool:
        """Whether this credential may authenticate a call right now."""
        now = now or utcnow()
        if self.revoked_at is not None:
            return False
        if self.expires_at is not None and self.expires_at <= now:
            return False
        return True

    def status(self, now: Optional[datetime] = None) -> str:
        """``revoked``, ``expired``, ``rotated`` (still good until it ends) or ``active``."""
        now = now or utcnow()
        if self.revoked_at is not None:
            return "revoked"
        if self.expires_at is not None and self.expires_at <= now:
            return "expired"
        return "rotated" if self.successor_id else "active"

    def to_dict(self) -> dict:
        """What an operator may see. Never the token; it no longer exists."""
        return {
            "credential_id": self.credential_id,
            "user_id": self.user_id,
            "label": self.label,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "last_used_at": (
                self.last_used_at.isoformat() if self.last_used_at else None
            ),
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "revoked_at": self.revoked_at.isoformat() if self.revoked_at else None,
            "successor_id": self.successor_id,
            "status": self.status(),
        }


class OAuthClient(Base):
    """A client that registered itself with the authorization server (#4787).

    Public only: no secret is issued or stored. ``source`` is how it came to
    exist: ``dynamic`` registration (RFC 7591, deprecated by MCP 2026-07-28) or
    ``metadata_document``, where the id is the https URL of the client's
    metadata document and the row caches it (``core/auth/oauth_cimd.py``). Built
    by ``0098_oauth_clients.sql`` and ``0145_oauth_client_documents.sql``.
    """

    __tablename__ = "oauth_clients"

    client_id: Mapped[str] = mapped_column(String(2000), primary_key=True)
    name: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    redirect_uris: Mapped[list] = mapped_column(JSONB, nullable=False)
    auth_method: Mapped[str] = mapped_column(String(40), nullable=False)
    source: Mapped[str] = mapped_column(
        String(20), nullable=False, default="dynamic", server_default="dynamic"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    # A metadata document client only: the validated document, when it was
    # fetched, when it must be fetched again, and the validators for that fetch.
    document: Mapped[Optional[dict]] = mapped_column(JSONB, nullable=True)
    fetched_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    etag: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    last_modified: Mapped[Optional[str]] = mapped_column(Text, nullable=True)


class OAuthPending(Base):
    """An authorization request waiting for consent, then its code (#4787).

    Keyed by a SHA-256 of the request id; the code is stored the same way.
    """

    __tablename__ = "oauth_pending"

    request_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    client_id: Mapped[str] = mapped_column(
        String(2000),
        ForeignKey("oauth_clients.client_id", ondelete="CASCADE"),
        nullable=False,
    )
    redirect_uri: Mapped[str] = mapped_column(Text, nullable=False)
    redirect_uri_explicit: Mapped[bool] = mapped_column(Boolean, nullable=False)
    state: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    code_challenge: Mapped[str] = mapped_column(String(128), nullable=False)
    scopes: Mapped[str] = mapped_column(Text, nullable=False)
    resource: Mapped[str] = mapped_column(Text, nullable=False)
    user_id: Mapped[Optional[str]] = mapped_column(
        String(50), ForeignKey("users.user_id", ondelete="CASCADE"), nullable=True
    )
    code_hash: Mapped[Optional[str]] = mapped_column(
        String(64), unique=True, nullable=True
    )
    # The sign-in that approved it (#4788): the code is good only while it is open.
    sign_in_id: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)

    __table_args__ = (Index("idx_oauth_pending_expires", "expires_at"),)


class BreachedPassword(Base):
    """A breached-list entry an administrator imported, lowercased (#4175).

    Imports only add: nothing deletes a row. The shipped list stays a file."""

    __tablename__ = "breached_passwords"

    entry: Mapped[str] = mapped_column(Text, primary_key=True)
    added_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow, server_default=text("now()")
    )


class IdentifierReservation(Base):
    """An erased person's username or email, kept as a keyed hash of its folded
    form so nobody else can take it. Never the value, its kind or the person.
    ``key_version`` is the key-ring ``identifier`` key that made the hash.
    ``core/auth/identity.py`` reads it and ``core/audit/retention.py`` writes it.
    """

    __tablename__ = "identifier_reservations"

    hash: Mapped[str] = mapped_column(Text, primary_key=True)
    key_version: Mapped[int] = mapped_column(Integer, nullable=False)
    # Naive UTC, as everywhere else (core/time.py).
    reserved_at: Mapped[datetime] = mapped_column(
        DateTime,
        nullable=False,
        default=utcnow,
        server_default=text("(now() AT TIME ZONE 'utc')"),
    )
