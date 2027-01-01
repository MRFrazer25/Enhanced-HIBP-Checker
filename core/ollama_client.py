"""
Minimal client for a local Ollama server.

Uses the /api/chat endpoint so the AI advisor keeps conversation history,
and /api/tags to list the models that have been pulled locally.
"""
import ipaddress
import json
import re
import socket
import threading
from urllib.parse import urlsplit, urlunsplit

import requests
from requests.adapters import HTTPAdapter

# Ollama serves plain http on localhost by default. An address typed without a scheme gets http:// only
# when it points at this machine; any other host gets https:// so prompts and chats aren't sent over the
# network unencrypted. An explicit http:// URL is kept (e.g. a server on the LAN), and the UI warns about it.
DEFAULT_OLLAMA_URL = "http://localhost:11434"
# (connect, read) timeouts. Large models can take a while to load before the first token.
CHAT_TIMEOUT = (10, 300)
TAGS_TIMEOUT = 5
CHAT_TEMPERATURE = 0.3
# Ollama's default context window (often 4096 tokens) is too small for the system prompt plus a long
# breach list and chat history; when it overflows, Ollama silently drops the start of the conversation.
CHAT_CONTEXT_TOKENS = 8192
# Stops requests from using a proxy set in the environment.
NO_PROXIES = {"http": None, "https": None, "all": None}

# The original message quotes part of the address, which can be a login that wasn't encoded properly.
INVALID_URL_MESSAGE = "The Ollama server URL isn't valid. Check it in Settings."

class OllamaError(Exception):
    """Raised when Ollama can't be reached or returns an error."""
    pass

class CancellableRequest:
    """An in-flight Ollama HTTP request that the UI thread can abort.

    Stop and New Chat call close() so a blocked read ends immediately, including
    while the model is still loading and no tokens have arrived yet.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._aborted = False
        self._session = None
        self._response = None
        self._sockets = []

    def aborted(self) -> bool:
        return self._aborted

    def attach_session(self, session: requests.Session):
        with self._lock:
            self._session = session
            if self._aborted:
                self._close_locked()

    def attach_response(self, response: requests.Response):
        with self._lock:
            self._response = response
            raw = getattr(response, "raw", None)
            conn = getattr(raw, "_connection", None) or getattr(raw, "connection", None)
            sock = getattr(conn, "sock", None) if conn is not None else None
            if sock is not None:
                self._sockets.append(sock)
            if self._aborted:
                self._close_locked()

    def watch_pool(self, pool):
        """Tracks the socket of every connection the pool opens, as soon as it's connected."""
        track_socket = self._track_socket

        class TrackedConnection(pool.ConnectionCls):
            def connect(self):
                super().connect()
                track_socket(self.sock)

        pool.ConnectionCls = TrackedConnection

    def _track_socket(self, sock):
        with self._lock:
            if sock is not None:
                self._sockets.append(sock)
            if self._aborted:
                self._close_locked()

    def close(self):
        with self._lock:
            self._aborted = True
            self._close_locked()

    def _close_locked(self):
        # Closing the response waits for a read in progress, which would freeze the window. Once its socket is
        # shut down, that's left to the worker thread.
        response = None if self._sockets else self._response
        self._response = None
        for sock in self._sockets:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        self._sockets.clear()
        if response is not None:
            try:
                response.close()
            except Exception:
                pass
        if self._session is not None:
            try:
                self._session.close()
            except Exception:
                pass
            self._session = None

class _AbortableAdapter(HTTPAdapter):
    """Lets CancellableRequest see each connection so it can shut its socket down."""

    def __init__(self, tracker: CancellableRequest, **kwargs):
        self._tracker = tracker
        super().__init__(**kwargs)

    def get_connection(self, url, proxies=None):
        pool = super().get_connection(url, proxies)
        self._tracker.watch_pool(pool)
        return pool

    def get_connection_with_tls_context(self, request, verify, proxies=None, cert=None):
        pool = super().get_connection_with_tls_context(request, verify, proxies, cert)
        self._tracker.watch_pool(pool)
        return pool

LOCAL_HOSTNAMES = {"localhost", "host.docker.internal"}

def _hostname(url: str) -> str:
    """The host part of a URL, with or without a scheme. Empty if it can't be parsed."""
    try:
        return urlsplit(url if "://" in url else "//" + url).hostname or ""
    except ValueError:
        return ""

def is_local_host(host: str) -> bool:
    """True for addresses on this machine (localhost, 127.0.0.0/8, ::1, Docker's host alias)."""
    host = (host or "").strip("[]").lower()
    if host in LOCAL_HOSTNAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False

def is_unencrypted_remote(url: str) -> bool:
    """True when the URL sends traffic to another machine over plain http."""
    url = normalize_base_url(url)
    host = _hostname(url)  # Empty for an unfinished address, which can't be connected to
    return bool(host) and url.lower().startswith("http://") and not is_local_host(host)

def is_cloud_model(model: str) -> bool:
    """True for models that even a local Ollama server runs on Ollama's own servers.

    Ollama marks these with a "cloud" tag, such as glm-4.6:cloud or gpt-oss:120b-cloud.
    """
    _, _, tag = model.strip().lower().rpartition(":")
    return ":" in model and "/" not in tag and (tag == "cloud" or tag.endswith("-cloud"))

def has_login(url: str) -> bool:
    """True when the URL contains a username or password (https://user:password@host)."""
    return bool(LOGIN_PATTERN.match((url or "").strip()))

# The login at the start of an address. People also type spaces and other characters that should have been
# encoded, and a password with a "/", "?" or "#" in it can only be told apart from a port by not being a number.
LOGIN_PATTERN = re.compile(
    r"^(?P<scheme>(?:[^/?#:@]+://)?)(?:[^/?#]*|[^/?#:@\[]+:(?!\d*(?:[/?#]|$)).*)@", re.DOTALL,
)

def _without_login(url: str) -> str:
    """The server's base URL without the username and password, so messages never show them."""
    return normalize_base_url(LOGIN_PATTERN.sub(r"\g<scheme>", (url or "").strip()))

def _hide_login(text: str, url: str) -> str:
    """Removes the username and password from a message that quotes the server's URL."""
    # The address itself is replaced first, because a space in the password looks like the end of the URL.
    text = text.replace(normalize_base_url(url), _without_login(url))
    return re.sub(r"://[^/\s]*@", "://", text)

def _request_options(base_url: str) -> dict:
    """Options for every Ollama request, so chats only ever reach the server chosen in Settings.

    Redirects are not followed, and a proxy is never used for a server on this machine.
    """
    options = {"allow_redirects": False}
    if is_local_host(_hostname(base_url)):
        options["proxies"] = dict(NO_PROXIES)
    return options

def normalize_base_url(url: str) -> str:
    """Turns whatever the user entered into the Ollama server's base URL.

    Older versions of this app stored the full /api/generate endpoint, so any
    trailing /api/... path is stripped. Without a scheme, local addresses get
    http:// and everything else gets https://. An address that can't be parsed
    (such as a half-typed IPv6 address) is returned as it is, and connecting to it fails.
    """
    url = (url or "").strip()
    if not url:
        return DEFAULT_OLLAMA_URL
    if "://" not in url:
        try:
            # A bare IPv6 address such as ::1 needs brackets before a port or scheme can follow it
            url = f"[{ipaddress.IPv6Address(url)}]"
        except ValueError:
            pass
        url = ("http://" if is_local_host(_hostname(url)) else "https://") + url
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    path = parts.path
    api_index = path.find("/api/")
    if api_index != -1 or path.endswith("/api"):
        path = path[:api_index] if api_index != -1 else path[:-len("/api")]
    return urlunsplit((parts.scheme, parts.netloc, path.rstrip("/"), "", ""))

def is_usable_url(url: str) -> bool:
    """False when the address is incomplete or malformed, so no request could be sent to it."""
    url = normalize_base_url(url)
    try:
        requests.Request("GET", url).prepare()
        return urlsplit(url).scheme in ("http", "https")
    except (requests.exceptions.RequestException, ValueError):
        return False

def list_models(base_url: str) -> list:
    """Returns the names of the models available on the Ollama server."""
    try:
        base_url = normalize_base_url(base_url)
        response = requests.get(f"{base_url}/api/tags", timeout=TAGS_TIMEOUT, **_request_options(base_url))
        response.raise_for_status()
        if response.is_redirect:
            raise OllamaError(_error_from_response(response))
        return sorted(m["name"] for m in response.json().get("models", []))
    except requests.exceptions.SSLError as e:
        raise OllamaError(
            f"Secure connection to Ollama at {_without_login(base_url)} failed (certificate problem)."
        ) from e
    except requests.exceptions.ConnectionError as e:
        raise OllamaError(f"Could not connect to Ollama at {_without_login(base_url)}. Is Ollama running?") from e
    except requests.exceptions.InvalidURL as e:
        raise OllamaError(INVALID_URL_MESSAGE) from e
    except (requests.exceptions.RequestException, ValueError, KeyError) as e:
        raise OllamaError(_hide_login(f"Error fetching models: {e}", base_url)) from e

def stream_chat(base_url: str, model: str, messages: list, should_stop=lambda: False, cancel=None):
    """Streams a chat completion from Ollama, yielding text chunks as they arrive.

    Args:
        base_url: The Ollama server URL.
        model: The model name.
        messages: The conversation as a list of {"role": ..., "content": ...} dicts.
        should_stop: Called between chunks; returning True ends the stream early.
        cancel: Optional CancellableRequest. close() from another thread aborts
            the HTTP connection immediately, including before the first token.

    Raises:
        OllamaError: If Ollama can't be reached or reports an error.
    """
    base_url = normalize_base_url(base_url)
    url = f"{base_url}/api/chat"
    options = _request_options(base_url)
    # Thinking is turned off: on typical laptops (CPU only) a reasoning phase can add minutes
    # before the first word appears, and it isn't needed for this kind of advice.
    # A low temperature keeps advice consistent and makes the model follow its instructions more reliably.
    payload = {
        "model": model,
        "messages": messages,
        "stream": True,
        "think": False,
        "options": {"temperature": CHAT_TEMPERATURE, "num_ctx": CHAT_CONTEXT_TOKENS},
    }
    session = None
    try:
        if cancel is not None and cancel.aborted():
            return
        if cancel is None:
            context = requests.post(url, json=payload, timeout=CHAT_TIMEOUT, stream=True, **options)
        else:
            session = requests.Session()
            adapter = _AbortableAdapter(cancel)
            session.mount("http://", adapter)
            session.mount("https://", adapter)
            cancel.attach_session(session)
            if cancel.aborted():
                return
            context = session.post(url, json=payload, timeout=CHAT_TIMEOUT, stream=True, **options)
        with context as response:
            if cancel is not None:
                cancel.attach_response(response)
                if cancel.aborted():
                    return
            if response.status_code != 200:
                raise OllamaError(_error_from_response(response))
            for line in response.iter_lines():
                if _cancelled(should_stop, cancel):
                    return
                if not line:
                    continue
                try:
                    data = json.loads(line)
                except ValueError as e:
                    # Skipping it could drop a word such as "not" and change the meaning of the advice.
                    raise OllamaError("Part of Ollama's reply couldn't be read. Please try again.") from e
                if data.get("error"):
                    raise OllamaError(data["error"])
                content = data.get("message", {}).get("content", "")
                if content:
                    yield content
                if data.get("done"):
                    if data.get("done_reason") == "length":
                        raise OllamaError("The reply was cut off because it reached the model's length limit.")
                    return
            # The stream ended without Ollama's final "done" message, so the reply is incomplete.
            if _cancelled(should_stop, cancel):
                return
            raise OllamaError("Ollama stopped responding before the reply was finished. Please try again.")
    except requests.exceptions.SSLError as e:
        if _cancelled(should_stop, cancel):
            return
        raise OllamaError(
            f"Secure connection to Ollama at {_without_login(base_url)} failed (certificate problem)."
        ) from e
    except requests.exceptions.ConnectionError as e:
        if _cancelled(should_stop, cancel):
            return
        raise OllamaError(f"Could not connect to Ollama at {_without_login(base_url)}. Is Ollama running?") from e
    except requests.exceptions.Timeout as e:
        if _cancelled(should_stop, cancel):
            return
        raise OllamaError("The request to Ollama timed out.") from e
    except requests.exceptions.InvalidURL as e:
        raise OllamaError(INVALID_URL_MESSAGE) from e
    except requests.exceptions.RequestException as e:
        if _cancelled(should_stop, cancel):
            return
        raise OllamaError(_hide_login(f"An error occurred talking to Ollama: {e}", base_url)) from e
    finally:
        if session is not None:
            session.close()

def _cancelled(should_stop, cancel: CancellableRequest | None) -> bool:
    return bool(should_stop() or (cancel is not None and cancel.aborted()))

def _error_from_response(response: requests.Response) -> str:
    """Extracts Ollama's error message (such as 'model not found') from a failed response."""
    if 300 <= response.status_code < 400:
        return "The Ollama server redirected to another address. Enter that address in Settings if you trust it."
    try:
        message = response.json().get("error")
    except ValueError:
        message = None
    return f"Ollama error ({response.status_code}): {message or response.text[:200] or response.reason}"
