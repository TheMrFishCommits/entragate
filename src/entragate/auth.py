"""Microsoft Entra ID authentication via MSAL Python + Windows DPAPI encrypted token cache."""

from __future__ import annotations

import asyncio
import logging
import os
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

import msal
import requests

from entragate.config import AzureADConfig
from entragate.dpapi import DPAPIError, protect_bytes, unprotect_bytes

logger = logging.getLogger(__name__)


class AuthenticationError(RuntimeError):
    """Raised when an Entra ID JWT cannot be acquired."""


class EntraUnreachableError(AuthenticationError):
    """Raised when Microsoft Entra ID could not be contacted (network, proxy, DNS, TLS)."""


def _one_line(text: object, limit: int = 300) -> str:
    """Collapse to one line and bound the length (the text may be a whole response body)."""
    line = " ".join(str(text).split())
    return line if len(line) <= limit else line[:limit] + "..."


def _describe_failed_answer(answer: dict[str, Any]) -> str:
    """Describe a sign-in answer that carries no token, without quoting the answer itself."""
    description = answer.get("error_description")
    if description:
        return _one_line(description)
    # Never fall back to the whole answer: it could hold codes or other tokens.
    return "answer had only: " + ", ".join(sorted(str(key) for key in answer))


def _as_authentication_error(exc: Exception) -> AuthenticationError:
    """Turn what MSAL lets through into an error the proxy and the CLI can answer with.

    Only a failed HTTP exchange is called "unreachable". Anything else (a tenant or
    authority MSAL rejects, a scope it does not allow, a token cache that cannot be
    written, a sign-in window that timed out) is reported as what it is, so that a
    configuration mistake is not presented as a network problem.
    """
    # MsalServiceError is what the sign-in library raises for an HTTP 5xx answer.
    if isinstance(exc, (requests.exceptions.RequestException, msal.exceptions.MsalServiceError)):
        # The exception text can carry proxy addresses and URLs: keep it out of the answer.
        logger.warning("Could not contact Microsoft Entra ID (%s)", type(exc).__name__)
        logger.debug("Entra ID contact failure detail", exc_info=exc)
        return EntraUnreachableError(
            "Could not contact Microsoft Entra ID. Check the network connection and try again."
        )
    detail = _one_line(exc)
    logger.warning("Entra ID sign-in failed (%s): %s", type(exc).__name__, detail)
    message = f"Entra ID sign-in failed ({type(exc).__name__}): {detail}"
    if isinstance(exc, ValueError):
        # What the sign-in library raises for an answer it cannot use, which is also
        # what a proxy or sign-in page answering in place of Entra ID produces.
        message += (
            " (If the tenant and scopes are correct, check for a proxy or sign-in page "
            "between this computer and Microsoft Entra ID.)"
        )
    return AuthenticationError(message)


@dataclass(frozen=True)
class AuthStatus:
    authenticated: bool
    username: str | None = None
    tenant_id: str | None = None
    expires_at: float | None = None
    cache_path: str | None = None
    busy: bool = False


class TokenProvider(Protocol):
    """Protocol implemented by EntraTokenProvider (and test doubles)."""

    async def get_access_token(self, *, force_refresh: bool = False) -> str: ...
    async def login_interactive(self, *, force_prompt: bool = False) -> AuthStatus: ...
    def logout(self) -> None: ...
    def get_status(self) -> AuthStatus: ...


class DPAPITokenCacheStore:
    """Persists MSAL's SerializableTokenCache encrypted with current-user Windows DPAPI."""

    def __init__(self, cache_path: Path, *, entropy: bytes | None = None) -> None:
        self.cache_path = cache_path
        self._entropy = entropy

    def signature(self) -> tuple[int, int] | None:
        """Modification time and size of the cache file (None if there is none).

        Lets a long-running process notice that another process (``entragate login``,
        ``Sign-In.cmd``, ``entragate logout``) has written or removed the cache.
        """
        try:
            st = self.cache_path.stat()
        except OSError:
            return None
        return (st.st_mtime_ns, st.st_size)

    def load_into(self, cache: msal.SerializableTokenCache) -> None:
        if not self.cache_path.exists():
            return
        try:
            raw = self.cache_path.read_bytes()
            if not raw:
                return
            if sys.platform == "win32":
                plaintext = unprotect_bytes(raw, entropy=self._entropy)
            else:
                plaintext = raw
            cache.deserialize(plaintext.decode("utf-8"))
        except (DPAPIError, UnicodeDecodeError, ValueError) as exc:
            logger.warning(
                "Could not decrypt/parse existing token cache at %s (%s); starting fresh.",
                self.cache_path,
                exc,
            )

    def save_from(self, cache: msal.SerializableTokenCache) -> None:
        if not cache.has_state_changed:
            return
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        payload = cache.serialize().encode("utf-8")
        if sys.platform == "win32":
            data = protect_bytes(
                payload,
                entropy=self._entropy,
                description="entragate MSAL token cache",
            )
        else:
            data = payload

        tmp_path = self.cache_path.with_suffix(self.cache_path.suffix + ".tmp")
        tmp_path.write_bytes(data)
        os.replace(tmp_path, self.cache_path)

    def clear(self) -> None:
        try:
            self.cache_path.unlink(missing_ok=True)
        except OSError as exc:
            logger.warning("Failed to delete token cache %s: %s", self.cache_path, exc)


class EntraTokenProvider:
    """Thread-safe, singleflight MSAL token manager backed by per-user DPAPI storage."""

    def __init__(
        self,
        config: AzureADConfig,
        *,
        on_device_code_message: Callable[[str], None] | None = None,
    ) -> None:
        self.config = config
        self._on_device_code_message = on_device_code_message or self._default_device_code_cb
        self._lock = threading.Lock()
        self._cache = msal.SerializableTokenCache()
        # Bind DPAPI entropy to client_id + tenant_id so caches don't cross app registrations
        entropy = f"entragate:{config.tenant_id}:{config.client_id}".encode()
        self._store = DPAPITokenCacheStore(config.resolved_token_cache_path, entropy=entropy)
        # Taken before reading, so a write that lands in between is picked up next time.
        self._loaded_signature = self._store.signature()
        self._store.load_into(self._cache)
        self._last_expires_at: float | None = None
        self._app: msal.PublicClientApplication | None = None

    def _ensure_app(self) -> msal.PublicClientApplication:
        if self._app is None:
            self._app = self._build_msal_app()
        return self._app

    def _build_msal_app(self) -> msal.PublicClientApplication:
        kwargs: dict[str, Any] = {
            "client_id": self.config.client_id,
            "authority": self.config.authority,
            "token_cache": self._cache,
        }
        if self.config.auth_mode == "broker" and sys.platform == "win32":
            try:
                app = msal.PublicClientApplication(
                    **kwargs,
                    enable_broker_on_windows=True,
                )
                logger.info("MSAL Windows WAM broker enabled.")
                return app
            except Exception as exc:
                logger.warning(
                    "Windows WAM broker requested but unavailable (%s); falling back to browser PKCE.",
                    exc,
                )
        return msal.PublicClientApplication(**kwargs)

    @staticmethod
    def _default_device_code_cb(message: str) -> None:
        logger.warning("Microsoft Device Code Sign-In:\n%s", message)
        print(f"\n{message}\n", flush=True)

    def _select_account(self) -> dict[str, Any] | None:
        app = self._ensure_app()
        accounts = app.get_accounts(username=self.config.login_hint)
        if accounts:
            return accounts[0]
        if self.config.login_hint:
            # Fallback to any cached account if hint didn't match exactly
            all_accounts = app.get_accounts()
            return all_accounts[0] if all_accounts else None
        return None

    def _select_cached_account_offline(self) -> dict[str, Any] | None:
        """Inspect MSAL token cache accounts without triggering OIDC discovery over the network."""
        # TokenCache.find() is deprecated in newer MSAL releases in favour of search().
        search = getattr(self._cache, "search", None)
        if search is not None:
            accounts = list(search(msal.TokenCache.CredentialType.ACCOUNT))
        else:
            accounts = self._cache.find(msal.TokenCache.CredentialType.ACCOUNT)
        if not accounts:
            return None
        if self.config.login_hint:
            hint_lower = self.config.login_hint.lower()
            for acc in accounts:
                if str(acc.get("username", "")).lower() == hint_lower:
                    return acc
        return accounts[0]

    def _reload_if_changed_locked(self) -> None:
        """Take over a sign-in or sign-out that another process saved (caller holds the lock).

        ``entragate login`` and ``Sign-In.cmd`` sign in in their own process and save the
        cache file; without this the running proxy would keep answering from the cache it
        read at start until it was restarted. The cache object is refilled in place, so
        the MSAL application bound to it stays valid.
        """
        current = self._store.signature()
        if current == self._loaded_signature:
            return
        try:
            fresh = msal.SerializableTokenCache()
            self._store.load_into(fresh)
        except OSError as exc:
            # Typically the file is being replaced by that other process right now. Keep
            # the cache as it is and try again on the next request.
            logger.debug("Token cache could not be re-read yet (%s); will retry.", type(exc).__name__)
            return
        self._loaded_signature = current
        # Refilled in place (a removed file means signed out), so the MSAL application
        # bound to this cache object stays valid.
        self._cache.deserialize(fresh.serialize() if current is not None else None)
        self._last_expires_at = None
        logger.info("Token cache changed on disk (sign-in or sign-out in another process); reloaded.")

    def _record_result(self, result: dict[str, Any]) -> str:
        self._store.save_from(self._cache)
        self._loaded_signature = self._store.signature()
        token = result.get("access_token")
        if not token:
            err = result.get("error", "unknown_error")
            raise AuthenticationError(
                f"Entra ID authentication failed ({_one_line(err, 80)}): "
                f"{_describe_failed_answer(result)}"
            )

        expires_in = result.get("expires_in")
        if isinstance(expires_in, (int, float)):
            self._last_expires_at = time.time() + float(expires_in)
        return str(token)

    def _acquire_silent_locked(self, *, force_refresh: bool = False) -> str | None:
        # Nobody is signed in: answer from the local cache, without contacting Entra ID.
        if self._select_cached_account_offline() is None:
            return None
        account = self._select_account()
        if not account:
            return None
        app = self._ensure_app()
        result = app.acquire_token_silent(
            list(self.config.scopes),
            account=account,
            force_refresh=force_refresh,
        )
        if result and "access_token" in result:
            return self._record_result(result)
        return None

    def _acquire_interactive_locked(self, *, force_prompt: bool = False) -> str:
        app = self._ensure_app()
        scopes = list(self.config.scopes)
        if self.config.auth_mode == "device_code":
            flow = app.initiate_device_flow(scopes=scopes)
            if "user_code" not in flow:
                raise AuthenticationError(
                    f"Failed to initiate Microsoft device code flow: {_describe_failed_answer(flow)}"
                )
            self._on_device_code_message(flow["message"])
            result = app.acquire_token_by_device_flow(flow)
            return self._record_result(result)

        kwargs: dict[str, Any] = {
            "scopes": scopes,
            "timeout": self.config.login_timeout_seconds,
        }
        if self.config.login_hint:
            kwargs["login_hint"] = self.config.login_hint
        if force_prompt:
            kwargs["prompt"] = "select_account"
        if self.config.auth_mode == "broker" and sys.platform == "win32":
            kwargs["parent_window_handle"] = msal.application.PublicClientApplication.CONSOLE_WINDOW_HANDLE

        logger.info("Launching interactive Microsoft Entra ID login in user session...")
        result = app.acquire_token_interactive(**kwargs)
        return self._record_result(result)

    def get_access_token_sync(self, *, force_refresh: bool = False) -> str:
        """Synchronously get a valid Entra ID JWT, refreshing or logging in with singleflight locking."""
        with self._lock:
            try:
                self._reload_if_changed_locked()
                token = self._acquire_silent_locked(force_refresh=force_refresh)
                if token:
                    return token

                if not self.config.auto_interactive_login:
                    if self._select_cached_account_offline() is not None:
                        # Signed in, but the session can no longer be renewed (the refresh
                        # token was refused: expired, revoked, or a password change).
                        raise AuthenticationError(
                            "The Microsoft Entra ID sign-in has expired or was revoked. "
                            "Run `entragate login` to sign in again."
                        )
                    raise AuthenticationError(
                        "No cached Microsoft Entra ID session. Run `entragate login` first."
                    )

                return self._acquire_interactive_locked(force_prompt=False)
            except AuthenticationError:
                raise
            except Exception as exc:
                # Whatever the sign-in library lets through must reach the caller as an
                # answer, not as an unhandled error.
                raise _as_authentication_error(exc) from exc

    def login_interactive_sync(self, *, force_prompt: bool = False) -> AuthStatus:
        with self._lock:
            try:
                self._reload_if_changed_locked()
                if not force_prompt:
                    token = self._acquire_silent_locked(force_refresh=False)
                    if token:
                        return self._status_snapshot()
                self._acquire_interactive_locked(force_prompt=force_prompt)
                return self._status_snapshot()
            except AuthenticationError:
                raise
            except Exception as exc:
                # Whatever the sign-in library lets through must reach the caller as an
                # answer, not as an unhandled error.
                raise _as_authentication_error(exc) from exc

    async def get_access_token(self, *, force_refresh: bool = False) -> str:
        return await asyncio.to_thread(
            self.get_access_token_sync, force_refresh=force_refresh
        )

    async def login_interactive(self, *, force_prompt: bool = False) -> AuthStatus:
        return await asyncio.to_thread(
            self.login_interactive_sync, force_prompt=force_prompt
        )

    def logout(self) -> None:
        with self._lock:
            if self._app is not None:
                for account in list(self._app.get_accounts()):
                    self._app.remove_account(account)
            self._cache = msal.SerializableTokenCache()
            self._app = None
            self._last_expires_at = None
            self._store.clear()
            self._loaded_signature = self._store.signature()
            logger.info("Cleared per-user Microsoft Entra ID token cache.")

    def _status_snapshot(self, *, busy: bool = False) -> AuthStatus:
        account = self._select_cached_account_offline()
        if not account:
            return AuthStatus(
                authenticated=False,
                cache_path=str(self.config.resolved_token_cache_path),
                busy=busy,
            )
        return AuthStatus(
            authenticated=True,
            username=account.get("username"),
            tenant_id=account.get("realm") or self.config.tenant_id,
            expires_at=self._last_expires_at,
            cache_path=str(self.config.resolved_token_cache_path),
            busy=busy,
        )

    def get_status(self) -> AuthStatus:
        """Report cached sign-in state without ever waiting on the token lock.

        The lock is held for the whole of an interactive sign-in (minutes). Status is read
        from the in-memory MSAL cache, which has its own short-lived internal lock, so the
        health endpoint and ``entragate status`` stay responsive while a login is open.
        When the lock is free, a sign-in or sign-out saved by another process is taken
        over first.
        """
        acquired = self._lock.acquire(blocking=False)
        if acquired:
            try:
                self._reload_if_changed_locked()
            finally:
                self._lock.release()
        return self._status_snapshot(busy=not acquired)
