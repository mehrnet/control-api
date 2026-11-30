from o3_controller.notifications import NotificationService, TelegramClient


def test_fallback_emoji_is_delivered_with_warning():
    class Store:
        def notification_destinations(self, *args, **kwargs):
            return [{"id": 1, "panel_id": "p", "provider": "telegram", "recipient": "-1001",
                     "label": "channel", "secret": "token", "config": {},
                     "template": '<tg-emoji emoji-id="5456140674028019486">⚡</tg-emoji>'}]

        def record_notification_delivery(self, destination, event, status, payload, **kwargs):
            return {"status": status, **kwargs}

    client = TelegramClient("token", transport=lambda method, payload: {
        "message_id": 7, "chat": {"id": -1001, "type": "channel"},
    })
    result = NotificationService(Store(), telegram_factory=lambda token: client).publish("p", "test", {})
    delivery = result["deliveries"][0]
    assert delivery["status"] == "success"
    assert delivery["provider_message_id"] == "7"
    assert "fallback emoji" in delivery["error"]
