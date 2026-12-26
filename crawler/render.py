"""Optional JS rendering through a local headless Chrome/Chromium.

Zero Python dependencies: the renderer shells out to
``chrome --headless=new --dump-dom --virtual-time-budget=<ms>`` and feeds the
rendered DOM back into the normal HTTP parsing pipeline. When no browser is
installed the caller falls back to plain HTTP with a warning.
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import signal
import tempfile
import time
from dataclasses import dataclass

CHROME_CANDIDATES = (
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
    "ungoogled-chromium",
    "ungoogled-chromium-browser",
    "chromium-freeworld",
    "chrome",
    "microsoft-edge",
    "brave-browser",
    "brave",
)

_FLATPAK_EXPORT_DIRS = (
    "/var/lib/flatpak/exports/bin",
    "~/.local/share/flatpak/exports/bin",
    "/var/lib/snapd/desktop/commands",
)

_FLATPAK_APPS = (
    "io.github.ungoogled_software.ungoogled_chromium",
    "org.chromium.Chromium",
    "com.google.Chrome",
    "com.brave.Browser",
    "com.microsoft.Edge",
)

_TAG_RE = re.compile(r"<(script|style|noscript|template|svg)\b.*?</\1>", re.IGNORECASE | re.DOTALL)
_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_ANY_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")
_SHELL_MARKERS = (
    'id="app"',
    "id='app'",
    'id="root"',
    "id='root'",
    "__next",
    "ng-app",
    "ng-version",
    "data-reactroot",
    "<noscript",
)


def find_chrome(explicit: str | None = None) -> str | None:
    """Locate a Chrome/Chromium binary (explicit path, $CHROME_PATH, PATH, flatpak)."""
    if explicit:
        if os.path.isfile(explicit) or shutil.which(explicit):
            return explicit
        return None
    candidates: list[str] = []
    env = os.environ.get("CHROME_PATH")
    if env:
        candidates.append(env)
    for name in CHROME_CANDIDATES:
        found = shutil.which(name)
        if found:
            candidates.append(found)
    for base in _FLATPAK_EXPORT_DIRS:
        base = os.path.expanduser(base)
        for app in _FLATPAK_APPS:
            path = os.path.join(base, app)
            if os.path.isfile(path):
                candidates.append(path)
    for candidate in candidates:
        if candidate and (os.path.isfile(candidate) or shutil.which(candidate)):
            return candidate
    return None


async def _terminate_process(proc: asyncio.subprocess.Process) -> None:
    """Kill the browser and every child it spawned, then reap it with a bound."""
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except ProcessLookupError:
            pass
    try:
        await asyncio.wait_for(proc.communicate(), timeout=2.0)
    except Exception:
        transport = getattr(proc, "_transport", None)
        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass


async def capture_screenshot(
    url: str,
    path: str,
    *,
    chrome_path: str | None = None,
    width: int = 1280,
    height: int = 900,
    budget_ms: int = 3000,
    timeout: float = 20.0,
) -> tuple[bool, str | None]:
    """Capture a page screenshot with headless Chrome; returns ``(ok, error)``."""
    chrome = find_chrome(chrome_path)
    if not chrome:
        return False, "no_browser"
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    profile_dir = tempfile.mkdtemp(prefix="ck-shot-")
    args = [
        chrome,
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        "--disable-dev-shm-usage",
        "--hide-scrollbars",
        "--mute-audio",
        f"--user-data-dir={profile_dir}",
        f"--window-size={max(200, int(width))},{max(200, int(height))}",
        f"--virtual-time-budget={max(100, int(budget_ms))}",
        f"--screenshot={path}",
        url,
    ]
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        try:
            _stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=max(1.0, float(timeout)))
        except asyncio.TimeoutError:
            await _terminate_process(proc)
            return False, "screenshot_timeout"
        if proc.returncode != 0 or not os.path.isfile(path) or os.path.getsize(path) == 0:
            err = stderr.decode("utf-8", errors="replace").strip().splitlines()
            message = err[-1][:200] if err else f"exit_{proc.returncode}"
            return False, f"screenshot_error: {message}"
        return True, None
    except OSError as exc:
        return False, f"screenshot_error: {exc}"
    finally:
        shutil.rmtree(profile_dir, ignore_errors=True)


@dataclass
class RenderResult:
    url: str
    final_url: str = ""
    status: int | None = None
    html: str = ""
    error: str | None = None
    elapsed_ms: float = 0.0
    rendered: bool = False


def visible_text(html: str) -> str:
    text = _TAG_RE.sub(" ", html or "")
    text = _COMMENT_RE.sub(" ", text)
    text = _ANY_TAG_RE.sub(" ", text)
    return _WS_RE.sub(" ", text).strip()


def is_js_shell(html: str, text: str | None = None, links_count: int | None = None) -> bool:
    """Heuristic: a thin page with scripts and an SPA mount node or few links."""
    low = (html or "").lower()
    if "<script" not in low:
        return False
    if text is None:
        text = visible_text(html)
    words = len((text or "").split())
    if words >= 80:
        return False
    if links_count is not None and links_count >= 3:
        return False
    return any(marker in low for marker in _SHELL_MARKERS) or links_count is None or links_count < 3


async def render_url(
    url: str,
    *,
    chrome_path: str | None = None,
    budget_ms: int = 5000,
    timeout: float = 15.0,
    block_images: bool = True,
) -> RenderResult:
    started = time.monotonic()
    chrome = find_chrome(chrome_path)
    if not chrome:
        return RenderResult(url=url, final_url=url, error="no_browser", elapsed_ms=0.0)
    profile_dir = tempfile.mkdtemp(prefix="ck-chrome-")
    args = [
        chrome,
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        "--disable-dev-shm-usage",
        "--hide-scrollbars",
        "--mute-audio",
        f"--user-data-dir={profile_dir}",
        f"--virtual-time-budget={max(100, int(budget_ms))}",
    ]
    if block_images:
        args.append("--blink-settings=imagesEnabled=false")
    args += ["--dump-dom", url]
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=max(1.0, float(timeout)))
        except asyncio.TimeoutError:
            await _terminate_process(proc)
            return RenderResult(
                url=url,
                final_url=url,
                error="render_timeout",
                elapsed_ms=(time.monotonic() - started) * 1000.0,
            )
        html = stdout.decode("utf-8", errors="replace")
        if not html.strip():
            err = stderr.decode("utf-8", errors="replace").strip().splitlines()
            message = err[-1][:200] if err else "render_empty"
            return RenderResult(
                url=url,
                final_url=url,
                error=f"render_error: {message}",
                elapsed_ms=(time.monotonic() - started) * 1000.0,
            )
        return RenderResult(
            url=url,
            final_url=url,
            status=200,
            html=html,
            rendered=True,
            elapsed_ms=(time.monotonic() - started) * 1000.0,
        )
    except OSError as exc:
        return RenderResult(
            url=url,
            final_url=url,
            error=f"render_error: {exc}",
            elapsed_ms=(time.monotonic() - started) * 1000.0,
        )
    finally:
        shutil.rmtree(profile_dir, ignore_errors=True)
