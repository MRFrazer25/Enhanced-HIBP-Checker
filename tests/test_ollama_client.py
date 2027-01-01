import io
import json
import socket
import threading
import time

import pytest
import requests

from core import ollama_client
from core.ollama_client import (
    CancellableRequest,
    OllamaError,
    has_login,
    is_cloud_model,
    is_unencrypted_remote,
    is_usable_url,
    list_models,
    normalize_base_url,
    stream_chat,
)

@pytest.mark.parametrize("value, expected", [
    ("", "http://localhost:11434"),
    ("http://localhost:11434/api/generate", "http://localhost:11434"),
    ("http://localhost:11434/api/generate/", "http://localhost:11434"),
    ("http://10.0.0.5:11434/", "http://10.0.0.5:11434"),
    ("localhost:11434", "http://localhost:11434"),
    ("http://apihost:11434", "http://apihost:11434"),
    ("https://example.com/ollama/api/chat", "https://example.com/ollama"),
    ("http://localhost:11434/api", "http://localhost:11434"),
])
def test_normalize_base_url(value, expected):
    assert normalize_base_url(value) == expected

# Addresses typed without a scheme get http:// only on this machine; any other host gets https://
@pytest.mark.parametrize("value, expected", [
    ("localhost", "http://localhost"),
    ("LOCALHOST:11434", "http://LOCALHOST:11434"),
    ("127.0.0.1:11434", "http://127.0.0.1:11434"),
    ("127.1.2.3:11434", "http://127.1.2.3:11434"),
    ("::1", "http://[::1]"),
    ("[::1]:11434", "http://[::1]:11434"),
    ("host.docker.internal:11434", "http://host.docker.internal:11434"),
    ("ollama.example.com:11434", "https://ollama.example.com:11434"),
    ("10.0.0.5:11434/api/chat", "https://10.0.0.5:11434"),
    ("localhost.example.com", "https://localhost.example.com"),
    ("128.0.0.1:11434", "https://128.0.0.1:11434"),
    ("[2001:db8::1]:11434", "https://[2001:db8::1]:11434"),
    # An explicit scheme is always kept, so a LAN server over plain http still works
    ("http://192.168.1.20:11434", "http://192.168.1.20:11434"),
    ("https://localhost:11434", "https://localhost:11434"),
])
def test_default_scheme(value, expected):
    assert normalize_base_url(value) == expected

@pytest.mark.parametrize("value, expected", [
    ("", False),
    ("http://localhost:11434", False),
    ("http://127.0.0.1:11434", False),
    ("http://[::1]:11434", False),
    ("192.168.1.20:11434", False),  # becomes https://
    ("https://192.168.1.20:11434", False),
    ("http://192.168.1.20:11434", True),
    ("http://ollama.example.com", True),
])
def test_is_unencrypted_remote(value, expected):
    assert is_unencrypted_remote(value) is expected

class FakeStream:
    def __init__(self, lines, status_code=200, json_data=None):
        self.lines = lines
        self.status_code = status_code
        self._json = json_data
        self.text = ""
        self.reason = "Error"

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def iter_lines(self):
        yield from self.lines

    def json(self):
        return self._json

def chunk(content, done=False):
    return json.dumps({"message": {"role": "assistant", "content": content}, "done": done}).encode()

def test_stream_chat_yields_content(monkeypatch):
    captured = {}

    def fake_post(url, json=None, timeout=None, stream=None, **options):
        captured.update(url=url, payload=json)
        return FakeStream([chunk("Hel"), b"", chunk("lo"), chunk("", done=True), chunk("ignored")])

    monkeypatch.setattr(ollama_client.requests, "post", fake_post)
    messages = [{"role": "user", "content": "hi"}]
    assert "".join(stream_chat("http://localhost:11434/api/generate", "gemma4:e4b", messages)) == "Hello"
    assert captured["url"] == "http://localhost:11434/api/chat"
    assert captured["payload"]["messages"] == messages
    assert captured["payload"]["think"] is False
    assert captured["payload"]["options"]["temperature"] == ollama_client.CHAT_TEMPERATURE
    assert captured["payload"]["options"]["num_ctx"] == ollama_client.CHAT_CONTEXT_TOKENS

def test_stream_chat_stops_early(monkeypatch):
    monkeypatch.setattr(ollama_client.requests, "post", lambda *a, **k: FakeStream([chunk("a"), chunk("b")]))
    stop = iter([False, True])
    assert list(stream_chat("", "m", [], should_stop=lambda: next(stop))) == ["a"]

def test_stream_chat_reports_ollama_error(monkeypatch):
    monkeypatch.setattr(
        ollama_client.requests, "post",
        lambda *a, **k: FakeStream([], status_code=404, json_data={"error": "model 'nope' not found"}),
    )
    with pytest.raises(OllamaError, match="not found"):
        list(stream_chat("", "nope", []))

@pytest.mark.parametrize("value", ["[", "http://[", "http://[::1", "https://[2001:db8"])
def test_half_typed_ipv6_address_is_accepted_but_cannot_connect(value):
    assert is_unencrypted_remote(value) is False
    with pytest.raises(OllamaError):
        list_models(value)
    with pytest.raises(OllamaError):
        list(stream_chat(value, "m", [], cancel=CancellableRequest()))

@pytest.fixture
def sent_requests(monkeypatch):
    """Records what would be sent. The first answer is a redirect if one is asked for."""
    sent = []

    def install(redirect_to=None):
        def fake_send(self, request, proxies=None, **kwargs):
            sent.append({"url": request.url, "body": request.body, "proxies": dict(proxies or {})})
            response = requests.Response()
            response.request, response.url = request, request.url
            response.status_code = 200
            response.raw = io.BytesIO(chunk("ok", done=True) + b"\n")
            if redirect_to and len(sent) == 1:
                response.status_code = 307
                response.headers["Location"] = redirect_to
            return response
        monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", fake_send)
        return sent
    return install

@pytest.mark.parametrize("cancel", [None, CancellableRequest()])
def test_chat_is_not_sent_on_to_a_redirect_target(sent_requests, cancel):
    sent = sent_requests(redirect_to="http://other.example/api/chat")
    with pytest.raises(OllamaError, match="redirected"):
        list(stream_chat("https://ollama.example", "m", [{"role": "user", "content": "private"}], cancel=cancel))
    assert [r["url"] for r in sent] == ["https://ollama.example/api/chat"]
    assert b"private" in sent[0]["body"]

@pytest.mark.parametrize("url, usable", [
    ("", True),
    ("localhost:11434", True),
    ("::1", True),
    ("http://192.168.1.20:11434", True),
    ("https://example.com/ollama", True),
    ("http://[::1", False),
    ("http://", False),
    ("http://localhost:port", False),
    ("http://localhost:99999", False),
    ("ftp://localhost", False),
])
def test_is_usable_url(url, usable):
    assert is_usable_url(url) == usable

def test_model_list_does_not_follow_redirects(sent_requests):
    sent = sent_requests(redirect_to="http://other.example/api/tags")
    with pytest.raises(OllamaError, match="redirected"):
        list_models("https://ollama.example")
    assert len(sent) == 1

@pytest.mark.parametrize("proxy_variable", ["HTTP_PROXY", "ALL_PROXY"])
@pytest.mark.parametrize("url, proxied", [
    ("http://localhost:11434", False),
    ("http://127.0.0.1:11434", False),
    ("http://ollama.example:11434", True),
])
def test_local_server_is_never_reached_through_a_proxy(sent_requests, monkeypatch, proxy_variable, url, proxied):
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    monkeypatch.setenv(proxy_variable, "http://proxy.example:8080")
    sent = sent_requests()
    list(stream_chat(url, "m", [], cancel=CancellableRequest()))
    list(stream_chat(url, "m", []))
    list_models(url)
    assert len(sent) == 3
    assert [any(r["proxies"].values()) for r in sent] == [proxied] * 3

@pytest.mark.parametrize("headers_first", [False, True])
def test_stop_disconnects_while_the_server_is_still_silent(headers_first):
    """A model that is still loading sends nothing back, not even the response headers."""
    server = socket.create_server(("127.0.0.1", 0))
    server.settimeout(5)
    cancel = CancellableRequest()
    url = f"http://127.0.0.1:{server.getsockname()[1]}"
    worker = threading.Thread(target=lambda: list(stream_chat(url, "m", [], cancel=cancel)), daemon=True)
    with server:
        worker.start()
        connection, _ = server.accept()
        with connection:
            connection.settimeout(5)
            received = b""
            while not received.endswith(b"}"):  # The whole request has arrived
                chunk = connection.recv(65536)
                assert chunk, "The client disconnected before the whole request arrived"
                received += chunk
            if headers_first:
                connection.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            worker.join(0.3)
            assert worker.is_alive()
            closer = threading.Thread(target=cancel.close, daemon=True)
            closer.start()
            closer.join(2)
            assert not closer.is_alive()  # Stop runs on the UI thread, so it must not wait for the server
            try:
                assert connection.recv(1) == b""  # The server is told, so it can stop the model
            except ConnectionError:
                pass  # Also a disconnect
        worker.join(5)
        assert not worker.is_alive()

def test_stream_chat_ssl_error_is_not_generic_connection_message(monkeypatch):
    def boom(*a, **k):
        raise requests.exceptions.SSLError("bad cert")
    monkeypatch.setattr(ollama_client.requests, "post", boom)
    with pytest.raises(OllamaError, match="certificate") as excinfo:
        list(stream_chat("", "m", []))
    assert isinstance(excinfo.value.__cause__, requests.exceptions.SSLError)
    assert "Is Ollama running" not in str(excinfo.value)

def test_stream_chat_errors_chain_cause(monkeypatch):
    monkeypatch.setattr(
        ollama_client.requests, "post",
        lambda *a, **k: (_ for _ in ()).throw(requests.exceptions.ConnectionError("boom")),
    )
    with pytest.raises(OllamaError, match="connect") as excinfo:
        list(stream_chat("", "m", []))
    assert isinstance(excinfo.value.__cause__, requests.exceptions.ConnectionError)

def test_list_models_ssl_error(monkeypatch):
    monkeypatch.setattr(
        ollama_client.requests, "get",
        lambda *a, **k: (_ for _ in ()).throw(requests.exceptions.SSLError("bad cert")),
    )
    with pytest.raises(OllamaError, match="certificate") as excinfo:
        list_models("https://ollama.example")
    assert isinstance(excinfo.value.__cause__, requests.exceptions.SSLError)

def test_cancellable_request_close_unblocks_before_first_token(monkeypatch):
    started = threading.Event()
    released = threading.Event()

    class BlockingStream:
        def __init__(self):
            self.status_code = 200
            self.closed = False

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def close(self):
            self.closed = True
            released.set()

        def iter_lines(self):
            started.set()
            if not released.wait(2):
                raise AssertionError("close() was not called")
            raise requests.exceptions.ConnectionError("read aborted")

    stream = BlockingStream()
    cancel = CancellableRequest()

    class FakeSession:
        def mount(self, *a, **k):
            pass

        def post(self, *a, **k):
            cancel.attach_response(stream)
            return stream

        def close(self):
            stream.close()

    monkeypatch.setattr(ollama_client.requests, "Session", FakeSession)

    def closer():
        started.wait(2)
        cancel.close()

    threading.Thread(target=closer, daemon=True).start()
    assert list(stream_chat("", "m", [], cancel=cancel)) == []
    assert cancel.aborted()
    assert stream.closed


def test_stream_that_ends_without_done_is_an_error(monkeypatch):
    monkeypatch.setattr(ollama_client.requests, "post", lambda *a, **k: FakeStream([chunk("Half an ans")]))
    received = []
    with pytest.raises(OllamaError, match="before the reply was finished"):
        for part in stream_chat("", "m", []):
            received.append(part)
    assert received == ["Half an ans"]

def test_unreadable_part_of_a_reply_is_an_error(monkeypatch):
    lines = [chunk("Do "), b'{"message": {"content": "not ', chunk("share your password."), chunk("", done=True)]
    monkeypatch.setattr(ollama_client.requests, "post", lambda *a, **k: FakeStream(lines))
    received = []
    with pytest.raises(OllamaError, match="couldn't be read"):
        for part in stream_chat("", "m", []):
            received.append(part)
    assert received == ["Do "]

@pytest.mark.parametrize("reason, cut_off", [("length", True), ("stop", False), (None, False)])
def test_reply_cut_off_by_the_length_limit_is_an_error(monkeypatch, reason, cut_off):
    last = json.dumps({"message": {"content": "half"}, "done": True, "done_reason": reason}).encode()
    monkeypatch.setattr(ollama_client.requests, "post", lambda *a, **k: FakeStream([last]))
    received = []
    if cut_off:
        with pytest.raises(OllamaError, match="length limit"):
            received.extend(stream_chat("", "m", []))
        return
    received.extend(stream_chat("", "m", []))
    assert received == ["half"]

@pytest.mark.parametrize("error", [
    requests.exceptions.ConnectionError("x"), requests.exceptions.SSLError("x"),
    requests.exceptions.HTTPError("401 Client Error for url: https://alice:s@cret@ollama.example/api/tags"),
])
def test_errors_do_not_show_the_password_in_the_server_url(monkeypatch, error):
    def fail(*args, **kwargs):
        raise error
    monkeypatch.setattr(ollama_client.requests, "get", fail)
    monkeypatch.setattr(ollama_client.requests, "post", fail)
    url = "https://alice:s@cret@ollama.example"
    for call in (lambda: list_models(url), lambda: list(stream_chat(url, "m", []))):
        with pytest.raises(OllamaError) as excinfo:
            call()
        assert "cret" not in str(excinfo.value) and "alice" not in str(excinfo.value)
        assert "ollama.example" in str(excinfo.value)

@pytest.mark.parametrize("model, cloud", [
    ("gpt-oss:120b-cloud", True),
    ("glm-4.6:cloud", True),
    (" GPT-OSS:120B-Cloud ", True),
    ("gemma4:e4b", False),
    ("gemma4", False),
    ("my-cloud", False),
    ("cloud", False),
    ("registry:5000/my-cloud", False),
    ("", False),
])
def test_is_cloud_model(model, cloud):
    assert is_cloud_model(model) is cloud

@pytest.mark.parametrize("url, expected", [
    ("https://alice:made-up@ollama.example", True),
    ("https://alice:made up@ollama.example", True),
    ("alice:made up@localhost:11434", True),
    ("https://alice:made\u00a0up@ollama.example", True),
    ("https://alice:made/up@ollama.example", True),
    ("https://alice:made?up@ollama.example", True),
    ("https://alice:made#up@ollama.example", True),
    ("https://alice:made[up@ollama.example", True),
    ("", False),
    ("localhost:11434", False),
    ("http://[::1]:11434/team@home", False),
    ("https://ollama.example/team@home", False),
    ("https://ollama.example:8443/team@home", False),
    ("https://ollama.example?contact=me@home", False),
])
def test_has_login(url, expected):
    assert has_login(url) is expected

@pytest.mark.parametrize("password", [
    "made up", "made\u00a0up", "made@ up", "made'up\"", "made\\up", "made%up", "made[up", "made/up", "made?up", "made#up",
])
def test_connection_errors_hide_unusual_passwords(monkeypatch, password):
    def refuse(self, request, **kwargs):
        raise requests.exceptions.ConnectionError("refused")
    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", refuse)
    url = f"https://alice:{password}@ollama.example"
    for call in (lambda: list_models(url), lambda: list(stream_chat(url, "m", []))):
        with pytest.raises(OllamaError) as excinfo:
            call()
        message = str(excinfo.value)
        assert "alice" not in message and "made" not in message and "up@" not in message
        assert "ollama.example" in message or "isn't valid" in message

@pytest.mark.parametrize("url", ["https://alice:made up@ollama.example", "https://ollama.example"])
def test_text_after_the_url_in_an_error_is_kept(monkeypatch, url):
    def fail(*args, **kwargs):
        raise requests.exceptions.HTTPError(f"401 for url: {url}/api/tags (ask admin@ollama.example)")
    monkeypatch.setattr(ollama_client.requests, "get", fail)
    with pytest.raises(OllamaError) as excinfo:
        list_models(url)
    assert str(excinfo.value).endswith("401 for url: https://ollama.example/api/tags (ask admin@ollama.example)")

@pytest.mark.parametrize("url", ["https://ollama.example/team@home", "https://alice:made up@ollama.example/team@home"])
def test_connection_errors_show_an_address_with_an_at_sign_in_its_path(monkeypatch, url):
    def refuse(*args, **kwargs):
        raise requests.exceptions.ConnectionError("refused")
    monkeypatch.setattr(ollama_client.requests, "get", refuse)
    with pytest.raises(OllamaError, match="at https://ollama.example/team@home. Is"):
        list_models(url)
