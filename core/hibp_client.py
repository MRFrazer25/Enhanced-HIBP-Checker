"""
File for interacting with the Have I Been Pwned (HIBP) APIs.

Provides:
- Breached account lookups (requires an HIBP API key).
- Pwned Passwords lookups using the k-anonymity range API (free, no key). Only the
  first 5 characters of the password's SHA-1 hash ever leave the machine.
- Helpers for turning breach records into readable text.
"""
import datetime
import hashlib
import html
import re
import unicodedata
from urllib.parse import quote

import requests

HIBP_API_URL = "https://haveibeenpwned.com/api/v3/breachedaccount/{account}"
PWNED_PASSWORDS_URL = "https://api.pwnedpasswords.com/range/{prefix}"
USER_AGENT = "Enhanced-HIBP-Checker (Python)"
REQUEST_TIMEOUT = 30
# One line of a Pwned Passwords range response: the other 35 characters of a hash, then how often it was seen.
RANGE_LINE = re.compile(r"([0-9A-Fa-f]{35}):(\d+)")

# HIBP breach flags: (field, value that triggers it, short label for the UI, explanation for the AI advisor)
BREACH_FLAGS = [
    ("IsStealerLog", True, "stealer log",
     "This data came from info-stealing malware logs: a device used to log in was infected with malware "
     "that captured saved credentials. The first step must be scanning and cleaning that device; only then "
     "change passwords, otherwise the new passwords can be stolen too."),
    ("IsMalware", True, "malware",
     "This breach involved malware."),
    ("IsSpamList", True, "spam list",
     "This is a spam list: the email address is known to spammers, so expect more spam and phishing."),
    ("IsVerified", False, "unverified",
     "This breach is unverified: HIBP could not confirm it is genuine."),
    ("IsFabricated", True, "likely fabricated",
     "HIBP believes this breach data is likely fabricated."),
    ("IsSensitive", True, "sensitive",
     "HIBP marks this breach as sensitive (being in it may reveal something personal about the user)."),
]

class HibpError(Exception):
    """Custom exception for HIBP API errors."""
    pass

def check_hibp(account: str, api_key: str) -> list:
    """Checks the HIBP API for breaches associated with the given account.

    Args:
        account: The email address or username to check.
        api_key: The HIBP API key.

    Returns:
        A list of breach dictionaries (newest first) if found, an empty list if no breaches.

    Raises:
        HibpError: If there's an API or network error (such as rate limiting or an invalid key).
    """
    # Pasted text can carry invisible characters (category Cf: zero-width spaces, text direction marks). HIBP would
    # look up a different account and find nothing, which would look like good news.
    account = "".join(c for c in account or "" if unicodedata.category(c) != "Cf").strip()
    if not api_key:
        raise HibpError("HIBP API Key is missing. Please set it in Settings.")
    if not account:
        raise HibpError("Account cannot be empty.")

    headers = {
        "hibp-api-key": api_key,
        "User-Agent": USER_AGENT,
    }
    # The account must be URL encoded so characters like '/', '?' or '#' can't alter the request path.
    url = HIBP_API_URL.format(account=quote(account, safe=""))
    response = _get(url, headers=headers, params={"truncateResponse": "false"})

    if response.status_code == 200:
        try:
            payload = response.json()
        except ValueError as e:
            raise HibpError("Failed to decode HIBP API response.") from e
        if not isinstance(payload, list) or not all(isinstance(item, dict) for item in payload):
            raise HibpError("Failed to decode HIBP API response.")
        breaches = [normalize_breach(item) for item in payload]
        return sorted(breaches, key=lambda b: b.get("BreachDate") or "", reverse=True)
    if response.status_code == 404:
        return []
    if response.status_code == 400:
        raise HibpError("Bad Request: the account format is not valid.")
    if response.status_code == 401:
        raise HibpError("Unauthorized: the HIBP API key is invalid.")
    if response.status_code == 403:
        raise HibpError("Forbidden: HIBP rejected the request (check the User-Agent).")
    if response.status_code == 429:
        # Retry-After may be a number of seconds or an HTTP date; only quote it when it's seconds.
        retry_after = (response.headers.get("Retry-After") or "").strip()
        wait = f"{retry_after} seconds" if retry_after.isdigit() else "a little while"
        raise HibpError(f"Rate limited. Please wait {wait} before trying again.")
    if response.status_code == 503:
        raise HibpError("Service Unavailable. HIBP might be down or undergoing maintenance.")
    raise HibpError(f"HIBP API Error: unexpected response (HTTP {response.status_code}).")

def check_pwned_password(password: str) -> int:
    """Returns how many times a password appears in the Pwned Passwords corpus (0 if never).

    Uses the k-anonymity model: only the first 5 hex characters of the SHA-1 hash are sent.
    Padding is requested so the response size doesn't reveal anything about the prefix.

    Raises:
        HibpError: If the password is empty, there's an API or network error, or the answer
            isn't a valid hash list (so an unreadable answer is never reported as "not found").
    """
    if not password:
        raise HibpError("Password cannot be empty.")

    # SHA-1 is what the Pwned Passwords API uses for lookups; it isn't used to protect anything here.
    sha1 = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    response = _get(
        PWNED_PASSWORDS_URL.format(prefix=prefix),
        headers={"User-Agent": USER_AGENT, "Add-Padding": "true"},
    )
    if response.status_code != 200:
        raise HibpError(f"Pwned Passwords API Error: {response.status_code}")

    entries = [RANGE_LINE.fullmatch(line.strip()) for line in response.text.splitlines() if line.strip()]
    if not entries or None in entries:
        raise HibpError("Pwned Passwords sent an unreadable answer, so this password was not checked. Please try again.")
    # Padding entries have a count of 0, so they never produce a false positive.
    count = max((int(entry[2]) for entry in entries if entry[1].upper() == suffix), default=0)
    # requests notices a cut-off answer only if the server said where it ends, so without that "not found" isn't certain.
    if not count and not ("Content-Length" in response.headers or "Transfer-Encoding" in response.headers):
        raise HibpError("The answer from Pwned Passwords may be incomplete, so this password was not checked.")
    return count

def html_to_text(text: str) -> str:
    """Strips tags from HIBP's HTML breach descriptions and decodes entities."""
    return html.unescape(re.sub(r"<[^>]+>", "", text or "")).strip()

def _as_text(value, default=""):
    if value is None:
        return default
    return value if isinstance(value, str) else str(value)

def _as_int(value, default=0):
    if value is None:
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default

def _as_text_list(value):
    if not value:
        return []
    if isinstance(value, str):
        return [value]
    try:
        return [_as_text(item) for item in value if item is not None]
    except TypeError:
        return []

def normalize_breach(breach) -> dict:
    """Coerces a HIBP breach record to the field types the UI and AI formatter expect."""
    if not isinstance(breach, dict):
        breach = {}
    normalized = dict(breach)
    normalized["Title"] = _as_text(breach.get("Title"), "Unknown").strip() or "Unknown"
    normalized["Domain"] = _as_text(breach.get("Domain"))
    normalized["BreachDate"] = _as_text(breach.get("BreachDate"))
    normalized["PwnCount"] = _as_int(breach.get("PwnCount"))
    normalized["DataClasses"] = _as_text_list(breach.get("DataClasses"))
    normalized["Description"] = _as_text(breach.get("Description"))
    return normalized

def breach_flags(breach: dict) -> list:
    """Returns (label, explanation) pairs for the HIBP flags that apply to a breach."""
    return [(label, note) for field, value, label, note in BREACH_FLAGS if breach.get(field) is value]

def format_breaches_for_ai(account: str, breaches: list, today: datetime.date = None,
                           max_description_chars: int = None, total: int = None) -> str:
    """Builds a plain text summary of breaches to give the AI advisor as context.

    Descriptions are converted from HTML to text before being shortened, so a cut
    can never land inside an HTML tag. Pass total when breaches is only the newest part of a longer list.
    """
    today = today or datetime.date.today()
    count = str(len(breaches))
    if total and total > len(breaches):
        count = f"{total} (only the newest {len(breaches)} are listed here)"
    parts = [
        f"HIBP check results for account: {account}",
        f"Checked on: {today.isoformat()} (use this to judge how old each breach is)",
        f"Number of breaches: {count}",
    ]
    for breach in breaches:
        breach = normalize_breach(breach)
        parts.append("")
        parts.append(f"Breach: {breach['Title']}")
        parts.append(f"Domain: {breach['Domain'] or 'N/A'}")
        parts.append(f"Breach date: {breach['BreachDate'] or 'N/A'}")
        parts.append(f"Accounts affected: {breach['PwnCount']:,}")
        parts.append(f"Compromised data: {', '.join(breach['DataClasses']) or 'N/A'}")
        for _, note in breach_flags(breach):
            parts.append(f"Note: {note}")
        description = html_to_text(breach["Description"])
        if max_description_chars and len(description) > max_description_chars:
            description = description[:max_description_chars].rstrip() + "..."
        parts.append(f"Description: {description}")
    return "\n".join(parts)

def _get(url: str, headers: dict, params: dict = None) -> requests.Response:
    """Performs a GET request, converting network failures into HibpError.

    Redirects are not followed, because the API key header would be sent on to the new address.
    """
    try:
        return requests.get(url, headers=headers, params=params, timeout=REQUEST_TIMEOUT, allow_redirects=False)
    except requests.exceptions.InvalidHeader:
        # The original message quotes the header value, which is the API key, so it's left out of tracebacks too.
        raise HibpError(
            "The saved HIBP API key contains a line break or another character that isn't allowed. "
            "Please enter it again in Settings."
        ) from None
    except requests.exceptions.Timeout as e:
        raise HibpError("The request to HIBP timed out.") from e
    except requests.exceptions.SSLError as e:
        raise HibpError(
            "Secure connection to HIBP failed (certificate problem). "
            "Check for an intercepting proxy or outdated certificates."
        ) from e
    except requests.exceptions.ConnectionError as e:
        raise HibpError("Could not connect to HIBP. Check your internet connection.") from e
    except requests.exceptions.RequestException as e:
        raise HibpError(f"An unexpected network error occurred: {e}") from e
