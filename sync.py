"""NTUST Moodle (moodle2.ntust.edu.tw) course resource batch sync script.

Reads MOODLE_SESSION from a local .env file (or prompts interactively on a
new machine), resolves the current user's Desktop/Moodle_download directory
portably across Windows/macOS/Linux, and downloads new course materials into
per-course subdirectories while tracking per-PC state in .downloaded.json.
"""

from __future__ import annotations

import argparse
from datetime import datetime
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sys
import tempfile
import time
import warnings
from typing import Any
from urllib.parse import unquote, urljoin, urlparse

from bs4 import BeautifulSoup
from dotenv import load_dotenv
import requests

BASE_URL = "https://moodle2.ntust.edu.tw"
ALLOWED_HOST = "moodle2.ntust.edu.tw"
ALLOWED_CLASSIFICATIONS = {"inprogress", "past", "future", "all"}
AJAX_ENDPOINT = f"{BASE_URL}/lib/ajax/service.php"
REQUEST_TIMEOUT = 20
REQUEST_DELAY_SEC = 0.5
MAX_REDIRECTS = 5
DEFAULT_MAX_FILE_SIZE_MB = 512
# Anchor .env paths to the script directory to prevent untrusted CWD hijacking (CWE-426)
SCRIPT_DIR = Path(__file__).resolve().parent
ENV_FILE = SCRIPT_DIR / ".env"
ENV_EXAMPLE_FILE = SCRIPT_DIR / ".env.example"
STATE_FILENAME = ".downloaded.json"
DEFAULT_FOLDER_NAME = "Moodle_download"
PLACEHOLDER_SESSION = "paste_your_MoodleSession_cookie_here"
INVALID_WIN_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
INVALID_SESSION_CHARS = re.compile(r"[\r\n\x00-\x1f\x7f\s]")
WINDOWS_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
}


class SessionExpiredError(RuntimeError):
    """Raised when MOODLE_SESSION is missing, invalid, or expired."""


def get_desktop_dir() -> Path:
    """Resolve the current user's Desktop folder portably across OSes and PCs."""
    fallback = Path.home() / "Desktop"
    if sys.platform == "win32":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
            ) as key:
                raw_desktop, _ = winreg.QueryValueEx(key, "Desktop")
                expanded = Path(os.path.expandvars(str(raw_desktop)))
                if expanded.exists():
                    return expanded
        except OSError:
            pass
    return fallback


def get_default_download_dir() -> Path:
    """Return <Current User Desktop>/Moodle_download."""
    return get_desktop_dir() / DEFAULT_FOLDER_NAME


def is_allowed_moodle_url(url: str) -> bool:
    """Strictly allow only HTTPS URLs hosted on moodle2.ntust.edu.tw (prevents SSRF / external downloads)."""
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme != "https":
        return False
    if (parsed.hostname or "").lower() != ALLOWED_HOST:
        return False
    if port not in (None, 443):
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    return True


def validate_session_cookie(raw_value: str) -> str:
    """Validate the cookie before passing it to the HTTP session."""
    cleaned = raw_value.strip()
    if not cleaned or not cleaned.isascii() or ";" in cleaned or INVALID_SESSION_CHARS.search(cleaned):
        raise ValueError("Invalid MOODLE_SESSION value.")
    return cleaned


def protect_session(value: bytes, *, decrypt: bool = False) -> bytes:
    """Use Windows DPAPI under the current user, without showing a UI."""
    import ctypes

    class Blob(ctypes.Structure):
        _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.c_void_p)]

    crypt32 = ctypes.WinDLL("crypt32.dll", use_last_error=True)
    operation = crypt32.CryptUnprotectData if decrypt else crypt32.CryptProtectData
    buffer = ctypes.create_string_buffer(value)
    source = Blob(len(value), ctypes.addressof(buffer))
    result = Blob()
    # CRYPTPROTECT_UI_FORBIDDEN, no machine-wide access.
    if not operation(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(result)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        ctypes.memset(result.data, 0, result.size)
        ctypes.windll.kernel32.LocalFree(ctypes.c_void_p(result.data))


def ensure_env_and_session(*, dry_run: bool = False) -> str:
    """Keep legacy .env settings readable without writing a plaintext cookie."""
    if not dry_run and not ENV_FILE.exists():
        template = (
            ENV_EXAMPLE_FILE.read_text(encoding="utf-8")
            if ENV_EXAMPLE_FILE.exists()
            else f"MOODLE_SESSION={PLACEHOLDER_SESSION}\nCOURSE_CLASSIFICATION=inprogress\n"
        )
        with ENV_FILE.open("x", encoding="utf-8") as env:
            env.write(template)

    supplied = os.getenv("MOODLE_SESSION", "").strip()
    load_dotenv(dotenv_path=ENV_FILE, override=True)
    configured = os.getenv("MOODLE_SESSION", "").strip()
    if not configured or configured == PLACEHOLDER_SESSION:
        configured = supplied
    cache = ENV_FILE.with_name(".env.session.dpapi")
    try:
        if configured and configured != PLACEHOLDER_SESSION:
            return validate_session_cookie(configured)
        if sys.platform == "win32" and cache.is_file():
            try:
                return validate_session_cookie(protect_session(cache.read_bytes(), decrypt=True).decode())
            except (OSError, ValueError):
                print("[Warning] Cannot read the protected cookie. The existing file will be kept.", file=sys.stderr)
    except ValueError:
        print("[Error] Invalid configured cookie.", file=sys.stderr)
        return ""

    cookie = prompt_session()
    if cookie and not dry_run and sys.platform == "win32" and not cache.exists():
        try:
            encrypted = protect_session(cookie.encode())
            with cache.open("xb") as output:
                output.write(encrypted)
        except OSError:
            print("[Warning] Could not save the cookie securely. Using it for this run only.", file=sys.stderr)
    return cookie


def prompt_session() -> str:
    if not sys.stdin.isatty():
        return ""
    try:
        print("Log in to https://moodle2.ntust.edu.tw, press F12 -> Application -> Cookies, and copy MoodleSession.")
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            entered = getpass.getpass("Paste MoodleSession here (input hidden; press Enter to exit): ")
        if not entered:
            return ""
        return validate_session_cookie(entered)
    except (EOFError, OSError, ValueError, getpass.GetPassWarning):
        print("[Error] Invalid cookie or hidden input unavailable.", file=sys.stderr)
        return ""


def expired_cache(cookie: str) -> bytes | None:
    """Only offer renewal for a readable cache belonging to this Windows user."""
    if sys.platform != "win32" or not sys.stdin.isatty():
        return None
    if os.getenv("MOODLE_SESSION", "").strip() not in ("", PLACEHOLDER_SESSION):
        return None
    try:
        data = ENV_FILE.with_name(".env.session.dpapi").read_bytes()
        if protect_session(data, decrypt=True) == cookie.encode():
            return data
    except OSError:
        pass
    return None


def refresh_cache(previous: bytes, cookie: str) -> None:
    cache = ENV_FILE.with_name(".env.session.dpapi")
    tmp = None
    try:
        encrypted = protect_session(cookie.encode())
        with tempfile.NamedTemporaryFile(dir=cache.parent, prefix=cache.name, delete=False) as output:
            tmp = Path(output.name)
            output.write(encrypted)
        if cache.read_bytes() == previous:
            tmp.replace(cache)
            tmp = None
    except OSError:
        print("[Warning] Could not refresh the protected cookie. Using it for this run only.", file=sys.stderr)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


def sanitize_name(name: str, fallback: str = "untitled") -> str:
    """Return a Windows-safe file or folder name, blocking reserved device names (CWE-22)."""
    cleaned = INVALID_WIN_CHARS.sub("_", name).strip().strip(".")
    cleaned = re.sub(r"\s+", " ", cleaned)
    if not cleaned:
        return fallback
    base_upper = cleaned.split(".")[0].strip().upper()
    if base_upper in WINDOWS_RESERVED_NAMES:
        cleaned = f"_{cleaned}"
    return cleaned[:150]


def simplify_course_name(raw_name: str, fallback: str = "untitled") -> str:
    """Extract a concise course title (Chinese title, or English fallback)."""
    name = re.sub(r"\s+", " ", raw_name).strip()
    name = re.sub(r"^\d{2,3}\.\d+\s*", "", name)
    name = re.sub(r"^[\u3010\[][^\u3011\]]+[\u3011\]]\s*", "", name)
    name = re.sub(r"^[A-Za-z]{1,6}\d{3,}[A-Za-z0-9_-]*\s*", "", name)
    name = re.sub(r"\s*_?\s*[\u3010\[].*$", "", name).strip()
    name = re.sub(r"\s+_$", "", name).strip()

    if re.search(r"[\u4e00-\u9fff]", name):
        match = re.match(
            r"^(.+?[\u4e00-\u9fff](?:[\)）]|\s*[\(（][^\)）]{1,8}[\)）])*)\s+[A-Za-z][A-Za-z0-9\s:;,.\-&/'()+\u2013]*$",
            name,
        )
        if match:
            name = match.group(1).strip()

    return sanitize_name(name, fallback=fallback)


def is_login_url(url: str) -> bool:
    """Return True if a URL points to an SSO or Moodle login page."""
    lower = url.lower()
    return "sso" in lower or "/login/" in lower


def is_login_redirect(resp: requests.Response) -> bool:
    """Detect whether Moodle redirected the request to a login/SSO page."""
    if is_login_url(resp.url):
        return True
    content_type = resp.headers.get("Content-Type", "").lower()
    if "text/html" in content_type and "loginform" in resp.text.lower():
        return True
    return False


def safe_moodle_get(
    session: requests.Session,
    url: str,
    *,
    stream: bool = False,
    expired_msg: str = "MoodleSession is invalid or expired.",
    max_redirects: int = MAX_REDIRECTS,
) -> requests.Response | None:
    """Perform an HTTPS GET strictly pinned to moodle2.ntust.edu.tw, validating every 3xx hop BEFORE connecting (CWE-918)."""
    current_url = url
    for _ in range(max_redirects + 1):
        if not is_allowed_moodle_url(current_url):
            return None
        resp = session.get(
            current_url,
            stream=stream,
            allow_redirects=False,
            timeout=REQUEST_TIMEOUT,
        )
        if 300 <= resp.status_code < 400 and "Location" in resp.headers:
            next_url = urljoin(current_url, resp.headers["Location"])
            resp.close()
            if is_login_url(next_url):
                raise SessionExpiredError(expired_msg)
            if not is_allowed_moodle_url(next_url):
                return None
            current_url = next_url
            continue

        if is_login_redirect(resp):
            resp.close()
            raise SessionExpiredError(expired_msg)
        return resp

    return None


def create_http_session(moodle_session: str) -> requests.Session:
    """Create a requests.Session configured with the MoodleSession cookie."""
    session = requests.Session()
    session.headers.update(
        {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/131.0.0.0 Safari/537.36"
            )
        }
    )
    session.cookies.set(
        "MoodleSession",
        moodle_session.strip(),
        domain=ALLOWED_HOST,
        path="/",
        secure=True,
    )
    return session


def fetch_sesskey_and_dashboard(session: requests.Session) -> tuple[str, str]:
    """Fetch /my/courses.php, verify session validity, and extract sesskey."""
    expired_msg = (
        "MoodleSession is invalid or expired. Log in again and refresh the cookie as described in README.md."
    )
    resp = safe_moodle_get(session, f"{BASE_URL}/my/courses.php", expired_msg=expired_msg)
    if resp is None or resp.status_code >= 400:
        if resp is not None:
            resp.close()
        raise SessionExpiredError(expired_msg)

    html = resp.text
    resp.close()

    match = re.search(r'"sesskey"\s*:\s*"([A-Za-z0-9]+)"', html)
    if not match:
        match = re.search(r"sesskey=([A-Za-z0-9]+)", html)
    if not match:
        raise SessionExpiredError(
            "Could not extract sesskey from the page. MoodleSession may have expired or the page layout changed."
        )

    return match.group(1), html


def fetch_courses(
    session: requests.Session,
    sesskey: str,
    dashboard_html: str,
    classification: str = "inprogress",
) -> list[dict[str, str]]:
    """Fetch enrolled courses via Moodle AJAX API, with HTML link fallback."""
    payload = [
        {
            "index": 0,
            "methodname": "core_course_get_enrolled_courses_by_timeline_classification",
            "args": {
                "offset": 0,
                "limit": 0,
                "classification": classification,
                "sort": "fullname",
                "customfieldname": "",
                "customfieldvalue": "",
            },
        }
    ]
    params = {
        "sesskey": sesskey,
        "info": "core_course_get_enrolled_courses_by_timeline_classification",
    }

    courses: list[dict[str, str]] = []
    try:
        resp = session.post(
            AJAX_ENDPOINT,
            params=params,
            json=payload,
            allow_redirects=False,
            timeout=REQUEST_TIMEOUT,
        )
        data = resp.json()
        if isinstance(data, list) and data and not data[0].get("error"):
            raw_courses = data[0].get("data", {}).get("courses", [])
            for c in raw_courses:
                view_url = c.get("viewurl") or f"{BASE_URL}/course/view.php?id={c['id']}"
                resolved_course_url = urljoin(BASE_URL, view_url)
                if not is_allowed_moodle_url(resolved_course_url):
                    continue
                courses.append(
                    {
                        "id": str(c.get("id", "")),
                        "name": c.get("fullname") or c.get("shortname") or f"course_{c.get('id')}",
                        "url": resolved_course_url,
                    }
                )
            if courses:
                return courses
    except (requests.RequestException, ValueError, KeyError, TypeError):
        pass

    soup = BeautifulSoup(dashboard_html, "html.parser")
    seen_urls: set[str] = set()
    for anchor in soup.select('a[href*="course/view.php?id="]'):
        href = anchor.get("href", "")
        full_url = urljoin(BASE_URL, href).split("#")[0]
        if not is_allowed_moodle_url(full_url) or full_url in seen_urls:
            continue
        seen_urls.add(full_url)
        label = anchor.get_text(" ", strip=True) or full_url.split("id=")[-1]
        courses.append({"id": full_url.split("id=")[-1], "name": label, "url": full_url})

    return courses


def add_unique_resource(
    target: list[dict[str, str]],
    seen: set[str],
    raw_url: str,
    section: str,
) -> None:
    """Normalize and append a resource entry if its URL has not been seen."""
    clean_url = urljoin(BASE_URL, raw_url).split("#")[0]
    if clean_url not in seen:
        seen.add(clean_url)
        target.append({"url": clean_url, "section": section})


def add_unique_url(target: list[str], seen: set[str], raw_url: str) -> None:
    """Normalize and append a URL if not already seen."""
    clean_url = urljoin(BASE_URL, raw_url).split("#")[0]
    if clean_url not in seen:
        seen.add(clean_url)
        target.append(clean_url)


MONTH_NAME_TO_NUM = {
    "january": 1,
    "february": 2,
    "march": 3,
    "april": 4,
    "may": 5,
    "june": 6,
    "july": 7,
    "august": 8,
    "september": 9,
    "october": 10,
    "november": 11,
    "december": 12,
}


def _is_hidden_or_control(tag: Any) -> bool:
    """Return True for screen-reader, hidden, badge, or bulk-select UI elements."""
    if not getattr(tag, "name", None):
        return False
    if tag.get("aria-hidden") == "true":
        return True
    classes = tag.get("class") or []
    if isinstance(classes, str):
        classes = classes.split()
    hidden_classes = {
        "accesshide",
        "sr-only",
        "visually-hidden",
        "hidden",
        "d-none",
        "bulkselect",
        "form-check-label",
        "badge",
    }
    return any(c in hidden_classes for c in classes)


def _format_section_dates(text: str) -> str:
    """Convert Moodle Chinese/English month-day tokens into zero-padded MM.DD."""
    formatted = re.sub(
        r"(\d{1,2})\s*\u6708\s*(\d{1,2})\s*\u65e5",
        lambda m: f"{int(m.group(1)):02d}.{int(m.group(2)):02d}",
        text,
    )
    month_pattern = "|".join(MONTH_NAME_TO_NUM.keys())
    formatted = re.sub(
        rf"\b(\d{{1,2}})\s+({month_pattern})\b",
        lambda m: f"{MONTH_NAME_TO_NUM[m.group(2).lower()]:02d}.{int(m.group(1)):02d}",
        formatted,
        flags=re.IGNORECASE,
    )
    return formatted


def _clean_section_title(raw_title: str) -> str:
    """Remove bulk-select/current-week labels, collapse duplicates, and normalize dates."""
    collapsed = re.sub(r"\s+", " ", raw_title).strip()
    collapsed = re.sub(
        r"^(?:\u9078\u53d6\u55ae\u5143|Select section)\s*",
        "",
        collapsed,
        flags=re.IGNORECASE,
    ).strip()
    collapsed = re.sub(
        r"\s*(?:\u672c\u9031|\u672c\u5468|Current|This week)$",
        "",
        collapsed,
        flags=re.IGNORECASE,
    ).strip()
    dup_match = re.match(r"^(.+?)\s+\1$", collapsed)
    if dup_match:
        collapsed = dup_match.group(1).strip()
        collapsed = re.sub(
            r"\s*(?:\u672c\u9031|\u672c\u5468|Current|This week)$",
            "",
            collapsed,
            flags=re.IGNORECASE,
        ).strip()
    return _format_section_dates(collapsed)


def extract_section_folder_name(section_el: Any, index: int) -> str:
    """Extract a clean, Windows-safe folder name for a Moodle course section."""
    raw_num = section_el.get("data-number")
    if raw_num is None:
        id_attr = section_el.get("id", "")
        num_match = re.search(r"(\d+)$", id_attr)
        num = int(num_match.group(1)) if num_match else index
    else:
        try:
            num = int(raw_num)
        except ValueError:
            num = index

    title_el = section_el.select_one(
        '.sectionname, [data-for="section_title"], h3.sectionname, h2, h3'
    )
    title_text = ""
    if title_el is not None:
        parts = [
            text.strip()
            for text in title_el.find_all(string=True)
            if text.strip() and not any(_is_hidden_or_control(p) for p in text.parents)
        ]
        title_text = _clean_section_title(" ".join(parts))

    return sanitize_name(title_text, fallback=f"Section_{num}")


def is_downloadable_pluginfile(url: str) -> bool:
    """Allow only HTTPS moodle2.ntust.edu.tw pluginfile attachments, filtering UI icons/avatars."""
    if not is_allowed_moodle_url(url):
        return False
    lower = url.lower()
    if "/pluginfile.php/" not in lower:
        return False
    ignored_markers = ("/user/icon/", "/theme/", "/course/overviewfiles/")
    return not any(marker in lower for marker in ignored_markers)


def extract_subpage_pluginfiles(session: requests.Session, subpage_url: str) -> list[str]:
    """Fetch a folder or assignment subpage on Moodle and extract attached pluginfile URLs."""
    if not is_allowed_moodle_url(subpage_url):
        return []
    time.sleep(REQUEST_DELAY_SEC)
    resp = safe_moodle_get(
        session,
        subpage_url,
        expired_msg="MoodleSession expired while scanning subpage.",
    )
    if resp is None or resp.status_code >= 400:
        if resp is not None:
            resp.close()
        return []

    html = resp.text
    resp.close()

    soup = BeautifulSoup(html, "html.parser")
    found: list[str] = []
    seen: set[str] = set()
    for tag in soup.select("a[href]"):
        href = tag.get("href", "")
        full = urljoin(BASE_URL, href)
        if is_downloadable_pluginfile(full):
            add_unique_url(found, seen, full)
    return found


def scan_container_resources(
    session: requests.Session,
    container: Any,
    section_name: str,
    resources: list[dict[str, str]],
    seen: set[str],
) -> None:
    """Extract direct and subpage resources inside a single section or page container."""
    subpages: list[str] = []
    seen_subpages: set[str] = set()

    for tag in container.select("a[href]"):
        href = tag.get("href", "")
        full = urljoin(BASE_URL, href)
        if not is_allowed_moodle_url(full):
            continue
        if "/mod/resource/view.php" in full:
            add_unique_resource(resources, seen, full, section_name)
        elif "/mod/folder/view.php" in full or "/mod/assign/view.php" in full:
            add_unique_url(subpages, seen_subpages, full)
        elif is_downloadable_pluginfile(full):
            add_unique_resource(resources, seen, full, section_name)

    for sub_url in subpages:
        for file_url in extract_subpage_pluginfiles(session, sub_url):
            add_unique_resource(resources, seen, file_url, section_name)


def collect_course_resources(session: requests.Session, course_url: str) -> list[dict[str, str]]:
    """Scan a course page by section (e.g., week dates) for downloadable resources."""
    if not is_allowed_moodle_url(course_url):
        return []
    time.sleep(REQUEST_DELAY_SEC)
    resp = safe_moodle_get(
        session,
        course_url,
        expired_msg="MoodleSession expired while scanning course page.",
    )
    if resp is None:
        return []
    try:
        resp.raise_for_status()
        html = resp.text
    finally:
        resp.close()

    soup = BeautifulSoup(html, "html.parser")
    resources: list[dict[str, str]] = []
    seen: set[str] = set()

    sections = soup.select("li.section")
    if not sections:
        sections = soup.select('[data-for="section"]')

    if sections:
        for index, section_el in enumerate(sections):
            section_name = extract_section_folder_name(section_el, index)
            scan_container_resources(session, section_el, section_name, resources, seen)
    else:
        scan_container_resources(session, soup, "", resources, seen)

    return resources


def parse_filename_from_response(resp: requests.Response, fallback_url: str) -> str:
    """Extract a clean filename from Content-Disposition header or URL path."""
    disposition = resp.headers.get("Content-Disposition", "")
    utf8_match = re.search(r"filename\*\s*=\s*UTF-8''([^;]+)", disposition, re.IGNORECASE)
    if utf8_match:
        return sanitize_name(unquote(utf8_match.group(1)))

    std_match = re.search(r'filename\s*=\s*"?([^";]+)"?', disposition, re.IGNORECASE)
    if std_match:
        raw_name = std_match.group(1).strip()
        try:
            raw_name = raw_name.encode("latin-1").decode("utf-8")
        except UnicodeError:
            pass
        return sanitize_name(unquote(raw_name))

    path_name = Path(urlparse(resp.url or fallback_url).path).name
    return sanitize_name(unquote(path_name), fallback="downloaded_file")


def find_embedded_file_url(html: str, page_url: str) -> str | None:
    """Find the actual pluginfile.php link when Moodle renders a wrapper HTML page."""
    soup = BeautifulSoup(html, "html.parser")
    selectors = [
        ".resourceworkaround a[href]",
        "object[data]",
        "iframe[src]",
        'a[href*="pluginfile.php"]',
    ]
    for selector in selectors:
        for node in soup.select(selector):
            candidate = node.get("href") or node.get("data") or node.get("src") or ""
            full = urljoin(page_url, candidate)
            if is_downloadable_pluginfile(full):
                return full
    return None


def unique_target_path(directory: Path, filename: str) -> Path:
    """Avoid overwriting distinct files with identical names in the same folder."""
    candidate = directory / filename
    if not candidate.exists():
        return candidate
    stem = candidate.stem
    suffix = candidate.suffix
    counter = 1
    while True:
        alt = directory / f"{stem}_{counter}{suffix}"
        if not alt.exists():
            return alt
        counter += 1


def ensure_within_directory(base_dir: Path, target_path: Path) -> Path:
    """Ensure target_path resolves strictly inside base_dir (defense-in-depth against path traversal, CWE-22)."""
    resolved_base = base_dir.resolve()
    resolved_target = target_path.resolve()
    try:
        resolved_target.relative_to(resolved_base)
    except ValueError as exc:
        raise ValueError(f"Blocked path traversal outside {resolved_base}: {resolved_target}") from exc
    return resolved_target


def download_resource(
    session: requests.Session,
    url: str,
    course_dir: Path,
    dry_run: bool = False,
    max_file_size_bytes: int = DEFAULT_MAX_FILE_SIZE_MB * 1024 * 1024,
) -> Path | None:
    """Resolve and stream-download a single Moodle resource into course_dir with host, path, and size guards."""
    if not is_allowed_moodle_url(url):
        return None
    time.sleep(REQUEST_DELAY_SEC)
    resp = safe_moodle_get(
        session,
        url,
        stream=True,
        expired_msg="MoodleSession expired while downloading file.",
    )
    if resp is None:
        return None
    try:
        resp.raise_for_status()

        content_type = resp.headers.get("Content-Type", "").lower()
        if "text/html" in content_type:
            html_body = resp.text
            page_url = resp.url
            resp.close()
            embedded_url = find_embedded_file_url(html_body, page_url)
            if not embedded_url or not is_allowed_moodle_url(embedded_url):
                return None
            time.sleep(REQUEST_DELAY_SEC)
            resp = safe_moodle_get(
                session,
                embedded_url,
                stream=True,
                expired_msg="MoodleSession expired while downloading file.",
            )
            if resp is None:
                return None
            resp.raise_for_status()
            if "text/html" in resp.headers.get("Content-Type", "").lower():
                return None

        raw_content_length = resp.headers.get("Content-Length", "").strip()
        if raw_content_length.isdigit() and int(raw_content_length) > max_file_size_bytes:
            print(f"  [Skipped] File exceeds size limit ({max_file_size_bytes // (1024 * 1024)} MB)")
            return None

        filename = parse_filename_from_response(resp, url)
        if dry_run:
            return ensure_within_directory(course_dir, course_dir / filename)

        course_dir.mkdir(parents=True, exist_ok=True)
        target_path = ensure_within_directory(course_dir, unique_target_path(course_dir, filename))
        temp_path = None

        downloaded_bytes = 0
        try:
            with tempfile.NamedTemporaryFile(dir=course_dir, suffix=".part", delete=False) as fh:
                temp_path = Path(fh.name)
                for chunk in resp.iter_content(chunk_size=65536):
                    if chunk:
                        downloaded_bytes += len(chunk)
                        if downloaded_bytes > max_file_size_bytes:
                            raise ValueError(
                                f"File exceeded maximum allowed size ({max_file_size_bytes // (1024 * 1024)} MB)."
                            )
                        fh.write(chunk)
            temp_path.replace(target_path)
            return target_path
        except BaseException:
            if temp_path is not None:
                try:
                    temp_path.unlink()
                except OSError:
                    pass
            raise
    finally:
        if resp is not None:
            resp.close()


def load_state(state_path: Path) -> dict[str, Any]:
    """Load previously downloaded resource records."""
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    if not isinstance(state, dict):
        raise ValueError("Invalid sync state.")
    return state


def backup_history(path: Path) -> None:
    """Preserve the original without parsing it before rebuilding history."""
    if path.is_symlink() or not path.is_file():
        raise OSError("Invalid state file")
    backup = path.with_name(f"{path.name}.{secrets.token_hex(8)}.bak")
    try:
        os.link(path, backup)
    except OSError:
        # Some removable drives and synced folders do not support hard links.
        with path.open("rb") as old:
            out = tempfile.NamedTemporaryFile(dir=path.parent, prefix=path.name + ".", suffix=".bak", delete=False)
            backup = Path(out.name)
            try:
                with out:
                    shutil.copyfileobj(old, out)
            except BaseException:
                backup.unlink(missing_ok=True)
                raise
    print(f"Previous history saved as {backup.name}")


def save_state(state_path: Path, state: dict[str, Any], *, rebuilding: bool = False) -> None:
    """Atomically persist downloaded resource records cleanly in UTF-8 JSON."""
    state_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=state_path.parent, suffix=".tmp", delete=False
        ) as tmp:
            tmp_path = Path(tmp.name)
            json.dump(state, tmp, ensure_ascii=False, indent=2)
        if rebuilding and state_path.exists():
            backup_history(state_path)
        tmp_path.replace(state_path)
    except BaseException:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise


def parse_args() -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description="Sync course materials from NTUST Moodle (moodle2.ntust.edu.tw)."
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Check which new files would be downloaded without writing to disk or updating state.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Ignore existing sync history and re-download all resources.",
    )
    return parser.parse_args()


def main() -> int:
    """Run the Moodle course resource sync workflow."""
    args = parse_args()
    moodle_session = ensure_env_and_session(dry_run=args.dry_run)
    if not moodle_session:
        print("[Error] Provide MOODLE_SESSION or run in a terminal that supports hidden input.", file=sys.stderr)
        return 1

    custom_dir = os.getenv("DOWNLOAD_DIR", "").strip()
    download_root = Path(custom_dir).expanduser() if custom_dir else get_default_download_dir()
    classification = os.getenv("COURSE_CLASSIFICATION", "inprogress").strip().lower() or "inprogress"
    if classification not in ALLOWED_CLASSIFICATIONS:
        print(
            "[Config Warning] Invalid COURSE_CLASSIFICATION; falling back to 'inprogress'.",
            file=sys.stderr,
        )
        classification = "inprogress"

    raw_max_mb = os.getenv("MAX_FILE_SIZE_MB", "").strip()
    try:
        max_file_size_mb = int(raw_max_mb) if raw_max_mb else DEFAULT_MAX_FILE_SIZE_MB
        if max_file_size_mb <= 0:
            max_file_size_mb = DEFAULT_MAX_FILE_SIZE_MB
    except ValueError:
        max_file_size_mb = DEFAULT_MAX_FILE_SIZE_MB
    max_file_size_bytes = max_file_size_mb * 1024 * 1024

    state_path = download_root / STATE_FILENAME

    if not args.dry_run:
        download_root.mkdir(parents=True, exist_ok=True)

    print(f"Target directory: {download_root.name}")

    session = create_http_session(moodle_session)
    try:
        ensure_within_directory(download_root, state_path)
        if state_path.is_symlink() or (state_path.exists() and not state_path.is_file()):
            raise ValueError("Invalid state path.")
    except (OSError, ValueError, RuntimeError):
        print("[Error] Unsafe history path. Check .downloaded.json.", file=sys.stderr)
        return 1

    rebuilding = args.force
    try:
        state = {} if args.force else load_state(state_path)
    except (OSError, ValueError, RecursionError):
        print("[Warning] Cannot read history. Checking all resources.", file=sys.stderr)
        state = {}
        rebuilding = True

    def persist() -> bool:
        if args.dry_run or (rebuilding and not state):
            return True
        try:
            save_state(state_path, state, rebuilding=rebuilding)
            return True
        except OSError:
            print("[Error] History was not replaced. Check file permissions and disk space.", file=sys.stderr)
            return False

    print("Verifying MOODLE_SESSION and fetching enrolled courses...")
    try:
        try:
            sesskey, dashboard_html = fetch_sesskey_and_dashboard(session)
        except SessionExpiredError:
            previous = expired_cache(moodle_session)
            if previous is None:
                raise
            print("The saved session was rejected. Paste a new cookie to continue.")
            replacement = prompt_session()
            if not replacement:
                return 1
            session.close()
            session = create_http_session(replacement)
            sesskey, dashboard_html = fetch_sesskey_and_dashboard(session)
            if not args.dry_run:
                refresh_cache(previous, replacement)
        courses = fetch_courses(session, sesskey, dashboard_html, classification)
    except SessionExpiredError as exc:
        print(f"[Auth Error] {exc}", file=sys.stderr)
        return 1
    except (requests.RequestException, ValueError) as exc:
        print(f"[Connection Error] Failed to reach moodle2.ntust.edu.tw: {type(exc).__name__}", file=sys.stderr)
        return 1

    if not courses:
        print("No courses found (check COURSE_CLASSIFICATION or your current enrollment).")
        return 0

    print(f"Found {len(courses)} course(s). Scanning resources...\n")
    new_count = 0
    skip_count = 0

    for course in courses:
        course_name = simplify_course_name(course["name"], fallback=f"course_{course['id']}")
        course_dir = download_root / course_name
        print(f"=== {course_name} ===")

        try:
            resources = collect_course_resources(session, course["url"])
        except SessionExpiredError as exc:
            print(f"\n[Aborted] {exc}", file=sys.stderr)
            persist()
            return 1
        except (requests.RequestException, ValueError) as exc:
            print(f"  [Skipped] Failed to load course page: {type(exc).__name__}")
            continue

        if not resources:
            print("  (No downloadable files found)")
            continue

        for item in resources:
            res_url = item["url"]
            # Match older URL keys while keeping new resource URLs out of local state.
            key = res_url if res_url in state else "sha256:" + hashlib.sha256(res_url.encode()).hexdigest()
            if not args.force and key in state:
                skip_count += 1
                continue

            target_dir = course_dir / item["section"] if item["section"] else course_dir

            try:
                ensure_within_directory(download_root, target_dir)
                saved_path = download_resource(
                    session,
                    res_url,
                    target_dir,
                    dry_run=args.dry_run,
                    max_file_size_bytes=max_file_size_bytes,
                )
            except SessionExpiredError as exc:
                print(f"\n[Aborted] {exc}", file=sys.stderr)
                persist()
                return 1
            except (requests.RequestException, ValueError, OSError) as exc:
                print(f"  [Failed] Could not download resource: {type(exc).__name__}")
                continue

            if saved_path is None:
                continue

            new_count += 1
            tag = "[Would Download]" if args.dry_run else "[Downloaded]"
            print(f"  {tag} {saved_path.relative_to(download_root.resolve())}")

            if not args.dry_run:
                state[key] = {
                    "course": course["name"],
                    "section": item["section"],
                    "filename": saved_path.name,
                    "downloaded_at": datetime.now().isoformat(timespec="seconds"),
                }

    if not persist():
        return 1

    print(f"\nDone! Downloaded {new_count} new file(s), skipped {skip_count} already-synced file(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
