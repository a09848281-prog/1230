from urllib.request import urlopen

from awareness import AwarenessPortal, build_training_email, send_to_local_mail_sink


def test_training_email_has_training_marker_and_local_url():
    msg = build_training_email("tester@example.test", "http://127.0.0.1:12345/demo")
    assert msg["X-Lab-Training"] == "authorized-awareness-exercise"
    assert "127.0.0.1" in msg.get_content()


def test_training_email_rejects_non_loopback_url():
    try:
        build_training_email("tester@example.test", "http://192.168.1.10/login")
    except ValueError:
        pass
    else:
        raise AssertionError("non-loopback training URL must be rejected")


def test_local_portal_serves_training_content_and_logs_click():
    events = []
    portal = AwarenessPortal(lambda category, detail: events.append((category, detail)))
    try:
        url = portal.start()
        with urlopen(url, timeout=3) as response:
            body = response.read().decode("utf-8")
        assert response.status == 200
        assert "訓練用デモ" in body
        with urlopen(url + "/complete", timeout=3) as response:
            done = response.read().decode("utf-8")
        assert "訓練完了" in done
        assert any("completed" in detail for _, detail in events)
    finally:
        portal.stop()


def test_mail_sender_rejects_remote_smtp_host():
    try:
        send_to_local_mail_sink(build_training_email("tester@example.test", "http://127.0.0.1:12345/x"),
                                host="mail.example.com")
    except ValueError:
        pass
    else:
        raise AssertionError("remote SMTP must be rejected")
