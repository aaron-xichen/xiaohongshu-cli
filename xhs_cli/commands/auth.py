"""Authentication commands: login, status, logout."""

import time

import click

from ..client import XhsClient
from ..command_normalizers import normalize_xhs_user_payload
from ..cookies import clear_cookies, extract_browser_cookies, get_cookies, save_cookies
from ..exceptions import XhsApiError
from ..formatter import (
    console,
    maybe_print_structured,
    print_success,
    render_user_info,
    success_payload,
)
from ._common import handle_errors, run_client_action, structured_output_options


# Chromium-based browsers (Chrome, Edge, 豆包/Doubao, …) keep freshly-set
# cookies in memory and commit them to their on-disk SQLite store on a periodic
# timer (~30s) or when the browser quits. Since cookies are read from that disk
# store, a session created moments before login may not be visible yet. Re-read
# the browser for a short while to catch that flush.
_SESSION_FLUSH_TIMEOUT_S = 35.0
_SESSION_FLUSH_POLL_S = 3.0


def _emit_payload(data: dict[str, object], *, as_json: bool, as_yaml: bool) -> bool:
    """Emit a structured success payload when requested."""
    return maybe_print_structured(success_payload(data), as_json=as_json, as_yaml=as_yaml)


def _is_valid_login(user: dict[str, object]) -> bool:
    """Check whether the normalized user payload represents a real logged-in session."""
    if user.get("guest"):
        return False
    nickname = user.get("nickname", "")
    return bool(nickname and nickname != "Unknown")


def _fetch_user(cookies: dict[str, str]) -> dict[str, object]:
    """Fetch and normalize the current user for the given cookies."""
    with XhsClient(cookies) as client:
        info = client.get_self_info()
    return normalize_xhs_user_payload(info)


def _print_login_success(user: dict[str, object]) -> None:
    """Print a concise login success message."""
    print_success(f"Logged in as: {user['nickname']} (ID: {user['red_id']})")


def _print_status_summary(user: dict[str, object]) -> None:
    """Render a short authenticated-user summary."""
    console.print("[bold green]✓ Logged in[/bold green]")
    console.print(f"  昵称: [bold]{user['nickname']}[/bold]")
    if user["red_id"]:
        console.print(f"  小红书号: {user['red_id']}")
    if user["ip_location"]:
        console.print(f"  IP 属地: {user['ip_location']}")
    if user["desc"]:
        console.print(f"  简介: {user['desc']}")

@click.command()
@click.option(
    "--cookie-source",
    type=str,
    default=None,
    help="Browser to read cookies from (default: auto-detect all installed browsers)",
)
@structured_output_options
@click.option("--qrcode", "use_qrcode", is_flag=True, default=False,
              help="Login via QR code (scan with Xiaohongshu app)")
@click.pass_context
def login(ctx, cookie_source: str | None, as_json: bool, as_yaml: bool, use_qrcode: bool):
    """Log in by extracting cookies from browser, or via QR code."""

    if use_qrcode:
        def _login_with_qrcode() -> None:
            from ..qr_login import qrcode_login

            cookies = qrcode_login(prefer_browser_assisted=True)

            # Verify by fetching user info (may return guest=true briefly)
            import time
            time.sleep(1)  # brief delay for session propagation
            with XhsClient(cookies) as client:
                info = client.get_self_info()
            user = normalize_xhs_user_payload(info)

            if user["guest"]:
                # Session not yet propagated; still valid
                if not _emit_payload(
                    {"authenticated": True, "user": {"id": user["id"]}},
                    as_json=as_json,
                    as_yaml=as_yaml,
                ):
                    print_success("Logged in (session saved)")
            else:
                if not _emit_payload({"authenticated": True, "user": user}, as_json=as_json, as_yaml=as_yaml):
                    _print_login_success(user)

        handle_errors(
            _login_with_qrcode,
            as_json=as_json,
            as_yaml=as_yaml,
            prefix="QR login failed",
        )
        return

    # Browser cookie extraction (default)
    if cookie_source is None:
        cookie_source = ctx.obj.get("cookie_source", "auto") if ctx.obj else "auto"

    def _login_with_browser() -> None:
        browser, cookies = get_cookies(cookie_source, force_refresh=True)
        print_success(f"Cookies extracted from {browser}")

        user = _fetch_user(cookies)

        # The login session token (web_session) may still be buffered in the
        # browser's memory and not yet written to its on-disk cookie store.
        # For an explicit browser source, re-read it for a short while to catch
        # the periodic flush instead of failing immediately.
        if (
            not _is_valid_login(user)
            and not cookies.get("web_session")
            and cookie_source != "auto"
        ):
            console.print(
                f"[yellow]No login session on disk yet — waiting for {browser} "
                f"to flush cookies (up to {int(_SESSION_FLUSH_TIMEOUT_S)}s). "
                f"Tip: fully quitting {browser} (Cmd+Q) makes this instant.[/yellow]"
            )
            deadline = time.monotonic() + _SESSION_FLUSH_TIMEOUT_S
            while time.monotonic() < deadline and not cookies.get("web_session"):
                time.sleep(_SESSION_FLUSH_POLL_S)
                refreshed = extract_browser_cookies(cookie_source)
                if refreshed:
                    browser, cookies = refreshed
                    save_cookies(cookies)
            if cookies.get("web_session"):
                user = _fetch_user(cookies)
        elif not _is_valid_login(user):
            # Session token is present but rejected; allow brief propagation.
            time.sleep(2.5)
            user = _fetch_user(cookies)

        if not _is_valid_login(user):
            if not cookies.get("web_session"):
                raise XhsApiError(
                    f"Read cookies from {browser}, but no login session "
                    "(web_session) was saved to disk.\n"
                    f"• If you ARE logged in: fully quit {browser} (Cmd+Q) so it "
                    "writes the session to disk, then re-run this command.\n"
                    "• If you are NOT logged in: sign in at xiaohongshu.com in "
                    f"{browser} first.\n"
                    "• Or use: xhs login --qrcode"
                )
            raise XhsApiError(
                "Browser cookies were extracted, but the session is invalid "
                "(guest or incomplete profile) — it may have expired. "
                f"Re-log in at xiaohongshu.com in {browser}, or use: "
                "xhs login --qrcode"
            )

        if not _emit_payload({"authenticated": True, "user": user}, as_json=as_json, as_yaml=as_yaml):
            _print_login_success(user)

    handle_errors(
        _login_with_browser,
        as_json=as_json,
        as_yaml=as_yaml,
        prefix="Login verification failed",
    )


@click.command()
@structured_output_options
@click.pass_context
def status(ctx, as_json: bool, as_yaml: bool):
    """Check current login status and user info."""
    def _show_status() -> None:
        info = run_client_action(ctx, lambda client: client.get_self_info())
        user = normalize_xhs_user_payload(info)

        if not _emit_payload({"authenticated": True, "user": user}, as_json=as_json, as_yaml=as_yaml):
            _print_status_summary(user)

    handle_errors(_show_status, as_json=as_json, as_yaml=as_yaml, prefix="Status check failed")


@click.command()
@structured_output_options
@click.pass_context
def logout(ctx, as_json: bool, as_yaml: bool):
    """Clear saved cookies and log out."""
    clear_cookies()
    if not _emit_payload({"logged_out": True}, as_json=as_json, as_yaml=as_yaml):
        print_success("Logged out — cookies cleared")


@click.command()
@structured_output_options
@click.pass_context
def whoami(ctx, as_json: bool, as_yaml: bool):
    """Show detailed profile of current user (level, fans, likes)."""
    def _show_profile() -> None:
        info = run_client_action(ctx, lambda client: client.get_self_info())
        user = normalize_xhs_user_payload(info)

        if not _emit_payload({"user": user}, as_json=as_json, as_yaml=as_yaml):
            render_user_info(info)

    handle_errors(_show_profile, as_json=as_json, as_yaml=as_yaml, prefix="Failed to get profile")
