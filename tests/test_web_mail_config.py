import pytest

from secureconnect.enterprise_config import MailSettings, web_origin


def no_existing_config(monkeypatch, tmp_path):
    monkeypatch.setenv("SECURECONNECT_ENV_FILE", str(tmp_path / ".env"))
    for key in ("EMAIL_PROVIDER", "SMTP_HOST", "SMTP_PORT", "SMTP_STARTTLS", "SMTP_USERNAME", "SMTP_PASSWORD",
                "SMTP_FROM_EMAIL", "PUBLIC_BASE_URL", "SECURECONNECT_WEB_MODE", "SC_WEB_DOMAIN"):
        monkeypatch.delenv(key, raising=False)


def test_dotenv_gmail_configuration_and_local_origin(monkeypatch, tmp_path):
    no_existing_config(monkeypatch, tmp_path)
    (tmp_path / ".env").write_text("SMTP_HOST=smtp.gmail.com\nSMTP_PORT=587\nSMTP_STARTTLS=true\nSMTP_USERNAME=\nSMTP_PASSWORD=\n", encoding="utf-8")
    value = MailSettings.load(default_base_url="http://localhost:3050", allow_local_http=True)
    assert value.public_url == "http://localhost:3050"
    assert value.uses_starttls and not value.configured
    monkeypatch.setenv("SMTP_USERNAME", "sender@example.test")
    monkeypatch.setenv("SMTP_PASSWORD", "aaaa bbbb cccc dddd")
    value = MailSettings.load(default_base_url="http://localhost:3050", allow_local_http=True)
    assert value.configured and value.uses_starttls and value.port == 587
    assert value.sender == value.username
    assert value.password == "aaaabbbbccccdddd"


def test_mail_origin_public_never_uses_localhost(monkeypatch, tmp_path):
    no_existing_config(monkeypatch, tmp_path)
    monkeypatch.setenv("SECURECONNECT_WEB_MODE", "public")
    monkeypatch.setenv("PUBLIC_BASE_URL", "http://localhost:3000")
    with pytest.raises(ValueError, match="public HTTPS"):
        web_origin("http://localhost:3000")
    monkeypatch.setenv("SC_WEB_DOMAIN", "chat.example.test")
    assert web_origin("http://localhost:3000") == "https://chat.example.test"
    monkeypatch.delenv("SC_WEB_DOMAIN")
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://chat.example.test")
    assert web_origin("http://localhost:3000") == "https://chat.example.test"
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://192.168.1.2:3443")
    with pytest.raises(ValueError, match="publicly reachable"):
        web_origin("http://localhost:3000")
