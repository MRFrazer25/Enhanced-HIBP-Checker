import os
import queue
import threading
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("QTWEBENGINE_CHROMIUM_FLAGS", "--disable-gpu --no-sandbox")

# QtWebEngine must be imported before any QApplication is created.
from PyQt6.QtWebEngineWidgets import QWebEngineView  # noqa: F401
from PyQt6.QtCore import QEvent, QSettings, Qt
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication, QMessageBox

import pytest
from keyring.errors import PasswordDeleteError

from core.ollama_client import CancellableRequest
from ui.main_window import MainWindow

run_in_background = MainWindow._run_in_background  # The window fixture replaces it


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance() or QApplication(["enhanced-hibp-checker-tests"])
    return app


def destroy(win):
    """Closes a window and removes it now. Qt can crash if Python cleans it up later, from another thread or at exit."""
    win.close()
    win.deleteLater()
    QApplication.sendPostedEvents(win, QEvent.Type.DeferredDelete)


@pytest.fixture
def window(qapp, monkeypatch, tmp_path):
    monkeypatch.setattr("ui.main_window.get_api_key", lambda: None)
    monkeypatch.setattr("ui.main_window.list_models", lambda url: [])
    monkeypatch.setattr(
        "ui.main_window.QSettings",
        lambda *a, **k: QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat),
    )
    monkeypatch.setattr(QMessageBox, "exec", lambda self: int(QMessageBox.StandardButton.Ok))

    from ui.main_window import MainWindow

    def run_inline(self, func, callback, *args):
        try:
            result = func(*args)
        except Exception as e:
            result = e
        callback(result)

    monkeypatch.setattr(MainWindow, "_run_in_background", run_inline)
    win = MainWindow()
    yield win
    destroy(win)


def test_task_finished_shows_callback_errors(window, monkeypatch):
    shown = []
    monkeypatch.setattr(window, "_show_error", lambda title, text: shown.append((title, text)))

    def boom(_result):
        raise TypeError("null title")

    window._on_task_finished(boom, {"Title": None})
    assert shown
    assert shown[0][0] == "Error"
    assert "null title" in shown[0][1]


def test_malformed_hibp_result_renders_instead_of_crashing(window):
    window._on_hibp_result("user@example.com", [{
        "Title": None,
        "Domain": None,
        "BreachDate": None,
        "PwnCount": "99",
        "DataClasses": None,
        "Description": None,
        "IsVerified": True,
    }])
    text = window.hibp_results_area.toPlainText()
    assert "Unknown" in text
    assert "99" in text
    assert window.hibp_ai_advice_button.isEnabled()
    assert window.hibp_context_for_ai
    assert "Breach: Unknown" in window.hibp_context_for_ai


def test_stop_and_new_chat_abort_in_flight_request(window):
    cancel = CancellableRequest()
    window.chat_stop_event = threading.Event()
    window.chat_request = cancel
    window.current_ai_message_id = "ai-message-1"
    window.current_ai_text = "partial"
    window.ai_send_button.setEnabled(True)
    window.ai_send_button.setText("Stop")

    window.ai_send_button.click()
    assert cancel.aborted()
    assert window.chat_stop_event is None
    assert window.ai_send_button.text() == "Send"

    window.ai_clear_button.click()
    assert window.chat_history == []


def test_picking_a_model_also_saves_the_server_url(window):
    window.ollama_endpoint_input.setText("http://10.0.0.5:11434/api/generate")
    window.ollama_model_combo.addItems(["aaa:latest", "gemma4:e4b"])
    window.ollama_model_combo.setCurrentIndex(-1)
    window.ollama_model_combo.textActivated.emit("gemma4:e4b")
    assert window.settings.value("ollama/model") == "gemma4:e4b"
    assert window.settings.value("ollama/endpoint") == "http://10.0.0.5:11434"


def test_plain_http_to_a_remote_server_shows_a_warning(window):
    window.ollama_endpoint_input.setText("http://localhost:11434")
    assert window.ollama_insecure_label.isHidden()
    window.ollama_endpoint_input.setText("http://192.168.1.20:11434")
    assert not window.ollama_insecure_label.isHidden()
    assert "isn't encrypted" in window.ollama_insecure_label.text()
    window.ollama_endpoint_input.setText("https://192.168.1.20:11434")
    assert window.ollama_insecure_label.isHidden()


def test_half_typed_ipv6_server_url_does_not_raise(window):
    window._update_ollama_insecure_warning("http://[")
    window.ollama_model_combo.setEditText("m")
    window.ollama_endpoint_input.setText("http://[::1")
    window._save_ollama_settings()
    window._populate_ollama_models()


@pytest.fixture
def pending(window, monkeypatch):
    """Holds background work back, so a test can decide when each result arrives."""
    callbacks = []
    monkeypatch.setattr(window, "_run_in_background", lambda func, callback, *args: callbacks.append(callback))
    return callbacks


def test_password_verdict_goes_away_when_the_password_is_edited(window, pending):
    window.password_input.setText("made-up-one")
    window._run_password_check()
    pending[0](0)
    assert "not found" in window.password_result_label.text()
    window.password_input.setText("made-up-two")
    assert window.password_result_label.text() == ""


def test_late_password_verdict_is_not_shown_for_another_password(window, pending):
    window.password_input.setText("made-up-one")
    window._run_password_check()
    window.password_input.setText("made-up-two")
    pending[0](0)
    assert window.password_result_label.text() == ""
    assert window.password_check_button.isEnabled()


def test_models_from_another_server_cannot_be_picked(window, pending):
    window.ollama_endpoint_input.setText("http://localhost:1111")
    window._populate_ollama_models()
    window.ollama_endpoint_input.setText("http://localhost:2222")
    pending[0](["only-on-1111"])
    assert window.ollama_model_combo.count() == 0
    assert "Refresh Models" in window.ollama_settings_status_label.text()
    assert window.refresh_models_button.isEnabled()

    window._populate_ollama_models()
    pending[1](["only-on-2222"])
    assert window.ollama_model_combo.itemText(0) == "only-on-2222"
    window.ollama_model_combo.setEditText("typed-name")
    window.ollama_endpoint_input.setText("http://localhost:3333")
    assert window.ollama_model_combo.count() == 0
    assert window.ollama_model_combo.currentText() == "typed-name"


def test_refresh_does_not_claim_an_unsaved_server_is_in_use(window, pending):
    window.ollama_model_combo.setEditText("m")
    window._save_ollama_settings()
    window._populate_ollama_models()
    pending[0](["m"])
    assert "Using m" in window.ollama_settings_status_label.text()

    window.ollama_endpoint_input.setText("http://localhost:2222")
    window._populate_ollama_models()
    pending[1](["m"])
    assert "Using m" not in window.ollama_settings_status_label.text()
    assert "isn't saved" in window.ollama_settings_status_label.text()


def test_saving_another_server_starts_a_new_chat(window):
    history = [{"role": "user", "content": "private"}, {"role": "assistant", "content": "ok"}]
    window.chat_history = list(history)
    window.ollama_model_combo.setEditText("m")
    window._save_ollama_settings()  # Same server as before
    assert window.chat_history == history

    window.ollama_endpoint_input.setText("https://ollama.example")
    window._save_ollama_settings()
    assert window.chat_history == []
    assert "new chat" in window.ollama_settings_status_label.text()


def test_unusable_server_url_is_not_saved_and_keeps_the_chat(window):
    window.ollama_model_combo.setEditText("m")
    window._save_ollama_settings()
    window.chat_history = [{"role": "user", "content": "private"}]
    window.ollama_endpoint_input.setText("http://[::1")
    window._save_ollama_settings()
    assert window.chat_history
    assert window.settings.value("ollama/endpoint") == "http://localhost:11434"
    assert "valid" in window.ollama_settings_status_label.text()


def test_server_saved_in_another_window_does_not_receive_this_chat(window, monkeypatch):
    sent = queue.Queue()

    def fake_stream(base_url, model, messages, **kwargs):
        sent.put((base_url, model, [m["content"] for m in messages[1:]]))
        return iter(())

    monkeypatch.setattr("ui.main_window.stream_chat", fake_stream)
    window.chat_view_ready = True
    monkeypatch.setattr(window, "_call_chat_js", lambda *args: None)
    window.ollama_model_combo.setEditText("m")
    window._save_ollama_settings()
    window.chat_history = [{"role": "user", "content": "private"}]

    other = type(window)()
    try:
        other.ollama_endpoint_input.setText("https://ollama.example")
        other.ollama_model_combo.setEditText("other-model")
        other._save_ollama_settings()
        window.settings.sync()
        assert window.settings.value("ollama/endpoint") == "https://ollama.example"

        window._send_to_ai("next")
        assert sent.get(timeout=5) == ("http://localhost:11434", "m", ["private", "next"])
    finally:
        destroy(other)

    # Choosing the server in this window does use it, with a new chat
    window._clear_chat()
    window.chat_history = [{"role": "user", "content": "private"}]
    window.ollama_endpoint_input.setText("https://ollama.example")
    window._save_ollama_settings()
    window._send_to_ai("next")
    assert sent.get(timeout=5) == ("https://ollama.example", "m", ["next"])


def test_removing_the_key_does_not_block_the_window(window, monkeypatch):
    started, release = threading.Event(), threading.Event()

    def slow(*args):
        started.set()
        release.wait(5)

    monkeypatch.setattr("ui.main_window.delete_api_key", slow)
    monkeypatch.setattr(type(window), "_run_in_background", run_in_background)
    window.api_key_input.setText("made-up-key")
    try:
        window._remove_hibp_api_key()
        assert started.wait(5)
        assert not release.is_set()
        assert window.api_key_input.text() == "made-up-key"  # Not removed yet
        assert not window.remove_api_key_button.isEnabled()
        assert not window.save_api_key_button.isEnabled()
    finally:
        release.set()
    deadline = time.monotonic() + 5
    while not window.remove_api_key_button.isEnabled() and time.monotonic() < deadline:
        QApplication.processEvents()
        time.sleep(0.01)
    assert window.remove_api_key_button.isEnabled() and window.save_api_key_button.isEnabled()
    assert window.api_key_input.text() == ""
    assert "removed" in window.api_key_status_label.text()


def test_key_typed_while_the_old_one_is_removed_is_kept(window, pending):
    window.api_key_input.setText("made-up-key")
    window._remove_hibp_api_key()
    window.api_key_input.setText("made-up-new-key")
    pending[0](None)
    assert window.api_key_input.text() == "made-up-new-key"


def test_failed_key_removal_is_not_reported_as_removed(window, monkeypatch):
    def refuse(*args):
        raise PasswordDeleteError("denied")
    monkeypatch.setattr("core.secure_storage.keyring.delete_password", refuse)
    monkeypatch.setattr("core.secure_storage.keyring.get_password", lambda *args: "made-up-key")
    window.api_key_input.setText("made-up-key")
    window._remove_hibp_api_key()
    assert "Error" in window.api_key_status_label.text()
    assert window.api_key_input.text() == "made-up-key"


@pytest.mark.parametrize("text, kept", [("Change your password", True), ("", False), ("<think>hm", False)])
def test_error_during_an_answer_keeps_the_part_that_arrived(window, monkeypatch, text, kept):
    calls = []
    monkeypatch.setattr(window, "_call_chat_js", lambda *args: calls.append(args))
    window.chat_stop_event = threading.Event()
    window.current_ai_message_id = "ai-message-1"
    window.current_ai_text = text
    window.pending_user_message = {"role": "user", "content": "q"}
    window._on_chat_event(window.chat_request_id, "error", "connection lost")
    if kept:
        assert calls[-1] == ("finishAIMessage", "ai-message-1", "Error: connection lost")
        assert [m["content"] for m in window.chat_history] == ["q", text]
    else:
        assert calls == [("showAIError", "ai-message-1", "connection lost")]
        assert window.chat_history == []
    assert not window._chat_busy()


def test_clean_result_says_sensitive_breaches_are_left_out(window):
    window._on_hibp_result("user@example.com", [])
    text = window.hibp_results_area.toPlainText()
    assert "no breaches found" in text
    assert "sensitive" in text


def test_long_breach_list_tells_the_ai_the_real_total(window):
    breaches = [{"Title": str(i)} for i in range(42)]
    assert "Number of breaches: 30\n" in window._build_ai_breach_context("me", breaches[:30])
    assert "Number of breaches: 42 (only the newest 30" in window._build_ai_breach_context("me", breaches)


def test_chat_calls_are_dropped_after_the_page_fails_to_load(window, monkeypatch):
    monkeypatch.setattr(QMessageBox, "critical", lambda *a, **k: None)
    window.chat_view_ready = False
    window._on_chat_view_load_finished(False)
    window._call_chat_js("clearChat")
    window._call_chat_js("addUserMessage", "hi")
    assert window.pending_js_calls == []


def test_breach_context_strips_html_before_shortening(window):
    long_html = '<p>' + 'x' * 420 + ' <a href="http://www.example.com/very/long/path">read more</a></p>'
    context = window._build_ai_breach_context("user@example.com", [{"Title": "Adobe", "Description": long_html}])
    assert "<a" not in context and "href" not in context
    assert "..." in context


def test_saved_api_key_is_loaded_into_settings(qapp, monkeypatch, tmp_path):
    monkeypatch.setattr("ui.main_window.get_api_key", lambda: "stored-key")
    monkeypatch.setattr("ui.main_window.list_models", lambda url: [])
    monkeypatch.setattr(
        "ui.main_window.QSettings",
        lambda *a, **k: QSettings(str(tmp_path / "settings.ini"), QSettings.Format.IniFormat),
    )
    from ui.main_window import MainWindow

    def run_inline(self, func, callback, *args):
        callback(func(*args))

    monkeypatch.setattr(MainWindow, "_run_in_background", run_inline)
    win = MainWindow()
    try:
        assert win.api_key_input.text() == "stored-key"
    finally:
        destroy(win)


def test_desktop_app_exercise(window, capsys):
    """Headless walk through the window the way a user would hit the fixed paths."""
    print("constructed MainWindow offscreen")
    print("send button:", window.ai_send_button.text(), "enabled=", window.ai_send_button.isEnabled())
    print("new chat button:", window.ai_clear_button.text(), "enabled=", window.ai_clear_button.isEnabled())
    print("tabs:", [window.tabs.tabText(i) for i in range(window.tabs.count())])
    print("chat view ready:", window.chat_view_ready)

    window._on_task_finished(lambda result: window._on_hibp_result("bad-fields@example.com", result), [{
        "Title": None,
        "PwnCount": "7",
        "DataClasses": None,
    }])
    rendered = window.hibp_results_area.toPlainText()
    print("hibp rendered:", rendered.replace("\n", " | "))
    assert "Unknown" in rendered
    assert "7" in rendered

    cancel = CancellableRequest()
    window.chat_stop_event = threading.Event()
    window.chat_request = cancel
    window.current_ai_message_id = "ai-message-exercise"
    window.current_ai_text = ""
    window.ai_send_button.setEnabled(True)
    window.ai_send_button.setText("Stop")
    window.ai_send_button.click()
    print("after Stop: aborted=", cancel.aborted(), "button=", window.ai_send_button.text())
    assert cancel.aborted()

    window.ai_clear_button.click()
    print("after New Chat: history=", window.chat_history)
    window.close()
    print("window closed")


def test_switching_to_a_cloud_model_starts_a_new_chat(window):
    history = [{"role": "user", "content": "private"}, {"role": "assistant", "content": "ok"}]

    def switch_to(model):
        window.chat_history = list(history)
        window.ollama_model_combo.setEditText(model)
        window._save_ollama_settings()
        return window.chat_history

    assert switch_to("gemma4:e4b") == history
    assert switch_to("phi4-mini") == history
    assert switch_to("gpt-oss:120b-cloud") == []
    assert "new chat" in window.ollama_settings_status_label.text()
    assert switch_to("glm-4.6:cloud") == history  # Those messages were already sent to the cloud
    assert switch_to("gemma4:e4b") == history


@pytest.fixture
def sent(window, monkeypatch):
    """The messages of each request to the AI, without the system prompt."""
    requests_sent = queue.Queue()

    def fake_stream(base_url, model, messages, **kwargs):
        requests_sent.put(messages[1:])
        return iter(())

    monkeypatch.setattr("ui.main_window.stream_chat", fake_stream)
    monkeypatch.setattr(window, "_call_chat_js", lambda *args: None)
    window.chat_view_ready = True
    window.ollama_model = "m"
    return requests_sent


def heavy_breaches(count):
    return [{
        "Title": f"Breach-{i}", "Domain": "example.com", "BreachDate": "2020-01-01", "PwnCount": 1234567,
        "DataClasses": ["Email addresses", "Passwords", "Phone numbers", "Physical addresses"],
        "Description": "d" * 600, "IsStealerLog": True,
    } for i in range(count)]


def test_breach_list_stays_available_for_follow_up_questions(window, sent):
    from ui.main_window import SYSTEM_PROMPT, build_advice_prompt
    from core.ollama_client import CHAT_CONTEXT_TOKENS

    breach_message = build_advice_prompt(window._build_ai_breach_context("me@example.com", heavy_breaches(40)))
    assert "Breach-0" in breach_message
    window.chat_history = [{"role": "user", "content": breach_message}, {"role": "assistant", "content": "a" * 3000}]
    for i in range(15):
        window.chat_history += [
            {"role": "user", "content": f"question {i}"}, {"role": "assistant", "content": f"answer {i} " + "a" * 1500},
        ]
    window._send_to_ai("which of these first?")
    contents = [m["content"] for m in sent.get(timeout=5)]
    assert contents[0] == breach_message
    assert contents[-1] == "which of these first?"
    assert contents[-2].startswith("answer 14")
    # At about 3 characters per token, the request leaves room for a reply.
    assert (len(SYSTEM_PROMPT) + sum(map(len, contents))) / 3 < CHAT_CONTEXT_TOKENS - 1000


def test_short_conversation_is_sent_whole(window, sent):
    window.chat_history = [
        {"role": role, "content": f"{role} {i}"} for i in range(10) for role in ("user", "assistant")
    ]
    window._send_to_ai("next")
    assert sent.get(timeout=5) == window.chat_history + [{"role": "user", "content": "next"}]


def test_breach_context_is_only_shortened_when_it_is_too_long(window):
    few = window._build_ai_breach_context("me", heavy_breaches(3))
    assert few.count("d" * 400 + "...") == 3
    many = window._build_ai_breach_context("me", heavy_breaches(40))
    listed = many.count("Breach: ")
    assert 1 <= listed <= 30
    assert f"Number of breaches: 40 (only the newest {listed} " in many
    assert f"({40 - listed} older breaches omitted" in many


def wait_until(condition):
    deadline = time.monotonic() + 5
    while not condition() and time.monotonic() < deadline:
        QApplication.processEvents()
        time.sleep(0.01)
    assert condition()


def test_unreadable_keyring_is_not_reported_as_a_missing_key(window, monkeypatch):
    shown, warnings = [], []

    def locked():
        raise RuntimeError("keyring is locked")

    monkeypatch.setattr(window, "_show_error", lambda title, text: shown.append(text))
    monkeypatch.setattr(QMessageBox, "warning", lambda *args: warnings.append(args[1]))
    window.hibp_input.setText("user@example.com")
    monkeypatch.setattr("ui.main_window.get_api_key", locked)
    window._run_hibp_check()
    assert warnings == []
    assert "keyring is locked" in shown[0]
    assert window.hibp_check_button.isEnabled()

    window._on_api_key_loaded(RuntimeError("keyring is locked"))
    assert "keyring is locked" in window.api_key_status_label.text()

    monkeypatch.setattr("ui.main_window.get_api_key", lambda: None)
    window._run_hibp_check()
    assert warnings == ["API Key Missing"]
    assert window.tabs.currentWidget() is window.settings_tab
    assert window.hibp_check_button.isEnabled()


def test_breach_check_does_not_block_while_the_keyring_is_locked(window, monkeypatch):
    release, checked = threading.Event(), []

    def slow_key():
        release.wait(3)
        return "made-up-key"

    monkeypatch.setattr("ui.main_window.get_api_key", slow_key)
    monkeypatch.setattr("ui.main_window.check_hibp", lambda account, key: checked.append((account, key)) or [])
    monkeypatch.setattr(type(window), "_run_in_background", run_in_background)
    window.hibp_input.setText("user@example.com")
    started = time.monotonic()
    try:
        window._run_hibp_check()
        assert time.monotonic() - started < 2
        assert not window.hibp_check_button.isEnabled()
        window.hibp_input.setText("someone-else@example.com")
    finally:
        release.set()
    wait_until(window.hibp_check_button.isEnabled)
    assert checked == [("user@example.com", "made-up-key")]
    assert "no breaches found" in window.hibp_results_area.toPlainText()


def test_saving_the_key_does_not_block_while_the_keyring_is_locked(window, monkeypatch):
    release, saved = threading.Event(), []

    def slow_save(key):
        release.wait(3)
        saved.append(key)

    monkeypatch.setattr("ui.main_window.set_api_key", slow_save)
    monkeypatch.setattr(type(window), "_run_in_background", run_in_background)
    window.api_key_input.setText(" made-up-key ")
    started = time.monotonic()
    try:
        window._save_hibp_api_key()
        assert time.monotonic() - started < 2
        assert "saved" not in window.api_key_status_label.text()
        assert not window.save_api_key_button.isEnabled()
        assert not window.remove_api_key_button.isEnabled()
    finally:
        release.set()
    wait_until(window.save_api_key_button.isEnabled)
    assert window.remove_api_key_button.isEnabled()
    assert saved == ["made-up-key"]
    assert "saved" in window.api_key_status_label.text()


def test_failed_key_save_is_reported(window, monkeypatch):
    shown = []

    def refuse(key):
        raise RuntimeError("denied")

    monkeypatch.setattr("ui.main_window.set_api_key", refuse)
    monkeypatch.setattr(window, "_show_error", lambda title, text: shown.append(text))
    window.api_key_input.setText("made-up-key")
    window._save_hibp_api_key()
    assert "Error" in window.api_key_status_label.text()
    assert "denied" in shown[0]
    assert window.save_api_key_button.isEnabled()


@pytest.mark.parametrize("loaded_first", [True, False])
def test_removed_key_is_not_shown_by_a_late_startup_read(window, pending, loaded_first):
    window._remove_hibp_api_key()
    if loaded_first:
        window._on_api_key_loaded("made-up-old-key")
        pending[0](None)
    else:
        pending[0](None)
        window._on_api_key_loaded("made-up-old-key")
    assert window.api_key_input.text() == ""
    assert "removed" in window.api_key_status_label.text()


@pytest.mark.parametrize("result", [RuntimeError("offline"), [], ["other"], ["saved", "other"]])
def test_refresh_keeps_a_typed_model_name(window, pending, result):
    window.ollama_model_combo.setEditText("saved")
    window._save_ollama_settings()
    window._populate_ollama_models()
    window.ollama_model_combo.setEditText("typed-name")
    pending[0](result)
    assert window.ollama_model_combo.currentText() == "typed-name"
    window._save_ollama_settings()
    assert window.ollama_model == "typed-name"


@pytest.mark.parametrize("result, shown", [
    (RuntimeError("offline"), "saved"), ([], ""), (["other"], ""), (["other", "saved:latest"], "saved:latest"),
])
def test_refresh_without_a_typed_name_shows_the_saved_model(window, pending, result, shown):
    window.ollama_model = "saved"
    for refresh in range(2):
        window._populate_ollama_models()
        pending[refresh](result)
        assert window.ollama_model_combo.currentText() == shown


def test_settings_that_cannot_be_written_are_not_reported_as_saved(window, monkeypatch, tmp_path):
    blocker = tmp_path / "blocker"
    blocker.write_text("")  # A file where the settings folder should be
    unwritable = str(blocker / "settings.ini")
    window.settings = QSettings(unwritable, QSettings.Format.IniFormat)
    window.ollama_model_combo.setEditText("m")
    window._save_ollama_settings()
    assert "couldn't be saved" in window.ollama_settings_status_label.text()
    assert window.ollama_model == "m"  # Still used until the app is closed

    window._save_ollama_settings()  # The problem is gone, so the next attempt works
    assert window.ollama_settings_status_label.text().startswith("Saved.")
    window.settings.sync()
    assert window.settings.value("ollama/model") == "m"


def test_password_in_the_server_url_shows_a_warning(window):
    window.ollama_endpoint_input.setText("https://alice:made-up@ollama.example")
    assert not window.ollama_insecure_label.isHidden()
    assert "password" in window.ollama_insecure_label.text()
    assert "isn't encrypted" not in window.ollama_insecure_label.text()
    window.ollama_endpoint_input.setText("http://alice:made-up@ollama.example")
    assert "password" in window.ollama_insecure_label.text()
    assert "isn't encrypted" in window.ollama_insecure_label.text()
    window.ollama_endpoint_input.setText("https://ollama.example")
    assert window.ollama_insecure_label.isHidden()


@pytest.mark.parametrize("model, cloud", [("gpt-oss:120b-cloud", True), ("glm-4.6:cloud", True), ("gemma4:e4b", False)])
def test_choosing_a_cloud_model_says_where_messages_go(window, model, cloud):
    assert window.chat_history == []
    window._on_model_chosen(model)
    status = window.ollama_settings_status_label.text()
    assert status.startswith("Saved.")
    assert ("Ollama's servers" in status and "breach details" in status) is cloud


def advice_for(window, account):
    window._on_hibp_result(account, [{"Title": f"Breach of {account}"}])
    window._request_ai_advice_on_hibp()


def answer(window, kind, text=""):
    """Ends the current request as if the worker thread had reported it."""
    if kind == "stop":
        window._stop_ai_response()
    else:
        window._on_chat_event(window.chat_request_id, kind, text)


@pytest.fixture
def held_chat(window, monkeypatch):
    """Requests to the AI stay open until the test ends them. Returns the messages of each request."""
    requests_sent = queue.Queue()
    release = threading.Event()

    def fake_stream(base_url, model, messages, **kwargs):
        requests_sent.put([m["content"] for m in messages[1:]])
        release.wait(5)
        return iter(())

    monkeypatch.setattr("ui.main_window.stream_chat", fake_stream)
    monkeypatch.setattr(window, "_call_chat_js", lambda *args: None)
    window.chat_view_ready = True
    window.ollama_model = "m"
    yield requests_sent
    window._clear_chat()
    release.set()


@pytest.mark.parametrize("ending", ["stop", "error", "done"])
def test_unanswered_advice_request_replaces_the_older_breach_list(window, held_chat, ending):
    advice_for(window, "first@example.com")
    answer(window, "chunk", "Advice for first")
    answer(window, "done")
    advice_for(window, "second@example.com")
    answer(window, ending, "offline")

    window._send_to_ai("question")
    held_chat.get(timeout=5)
    held_chat.get(timeout=5)
    contents = held_chat.get(timeout=5)
    breach_lists = [text for text in contents if "HIBP check results" in text]
    assert "second@example.com" in breach_lists[-1]


def test_latest_breach_list_is_the_one_kept_when_only_one_fits(window, held_chat):
    from ui.main_window import build_advice_prompt

    window.chat_history = [
        {"role": "user", "content": build_advice_prompt("first " + "x" * 9000)},
        {"role": "assistant", "content": "Advice for first"},
    ]
    window._send_to_ai(build_advice_prompt("second " + "x" * 9000))
    answer(window, "error", "offline")
    window._send_to_ai("question")
    held_chat.get(timeout=5)
    contents = held_chat.get(timeout=5)
    assert any("second xxx" in text for text in contents)
    assert not any("first xxx" in text for text in contents)


def test_repeating_a_failed_advice_request_keeps_one_copy(window, held_chat):
    for _ in range(3):
        advice_for(window, "me@example.com")
        answer(window, "error", "offline")
    advice_for(window, "me@example.com")
    answer(window, "chunk", "Advice")
    answer(window, "done")
    assert [m["role"] for m in window.chat_history] == ["user", "assistant"]


def test_failed_question_is_not_kept(window, held_chat):
    window._send_to_ai("question")
    answer(window, "error", "offline")
    assert window.chat_history == []


@pytest.mark.parametrize("breaches, expected", [
    ([{"Title": str(i)} for i in range(45)], "Give me advice on the newest 30 of 45 breaches found for me."),
    ([{"Title": str(i)} for i in range(30)], "Give me advice on the 30 breaches found for me."),
    ([{"Title": "only"}], "Give me advice on the 1 breach found for me."),
])
def test_chat_bubble_says_how_many_breaches_were_sent(window, monkeypatch, breaches, expected):
    shown = []
    monkeypatch.setattr(window, "_send_to_ai", lambda prompt, display: shown.append(display))
    window.ollama_model = "m"
    window._on_hibp_result("me", breaches)
    window._request_ai_advice_on_hibp()
    assert shown == [expected]


def test_chat_bubble_counts_breaches_left_out_for_size(window, monkeypatch):
    shown = []
    monkeypatch.setattr(window, "_send_to_ai", lambda prompt, display: shown.append((prompt, display)))
    window.ollama_model = "m"
    breaches = heavy_breaches(28)
    for breach in breaches:
        breach["DataClasses"] = ["Email addresses"] * 30
    window._on_hibp_result("me", breaches)
    window._request_ai_advice_on_hibp()
    prompt, display = shown[0]
    listed = prompt.count("Breach: ")
    assert listed < 28
    assert f"the newest {listed} of 28 breaches" in display


def visit_model_box(window):
    """Moves the keyboard focus into the Model box and out again, without changing anything."""
    window.show()
    window.activateWindow()
    window.tabs.setCurrentWidget(window.settings_tab)
    window.ollama_model_combo.setFocus()
    wait_until(window.ollama_model_combo.lineEdit().hasFocus)
    window.ollama_endpoint_input.setFocus()
    wait_until(window.ollama_endpoint_input.hasFocus)


@pytest.mark.parametrize("typed", [None, "zeta", "Zeta", "not-listed"])
def test_visiting_the_model_box_does_not_save_an_unsaved_server(window, pending, typed):
    window.ollama_model_combo.setEditText("saved")
    window._save_ollama_settings()
    window.chat_history = [{"role": "user", "content": "private"}]
    window.ollama_endpoint_input.setText("http://localhost:2222")
    if typed:
        window.ollama_model_combo.setEditText(typed)
    window._populate_ollama_models()
    pending[0](["another", "saved", "zeta"])
    combo = window.ollama_model_combo
    shown = combo.currentText()

    visit_model_box(window)
    assert window.ollama_url == "http://localhost:11434"
    assert window.ollama_model == "saved"
    assert window.settings.value("ollama/endpoint") == "http://localhost:11434"
    assert window.chat_history
    assert combo.currentText() == shown
    assert combo.currentIndex() == combo.findText(shown)


def test_arrow_key_moves_from_the_model_shown(window, pending):
    window.ollama_model = "saved"
    window._populate_ollama_models()
    pending[0](["another", "other", "saved", "zeta"])
    window.show()
    window.tabs.setCurrentWidget(window.settings_tab)
    QTest.keyClick(window.ollama_model_combo, Qt.Key.Key_Down)
    assert window.ollama_model == "zeta"
