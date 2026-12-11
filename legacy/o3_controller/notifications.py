from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from html import escape
from html.parser import HTMLParser
from typing import Any, Callable

from .proxy import build_proxy_opener, normalize_proxy_url
from .store import Store


VERSION_EVENT = "subscription.version.updated"
BACKEND_EVENT = "backend.provision.updated"
SYSTEM_EVENT = "system.*"
SYSTEM_PANEL_ID = "__system__"
ALL_EVENTS = "*"
DEFAULT_TEMPLATE = (
    "🔄 {panel_name}\n"
    "Version {old_version} → {new_version}\n\n"
    "{changes}\n\n"
    "Updated: {updated_at}"
)
TEMPLATE_VARIABLES = {
    "panel_name", "panel_id", "old_version", "new_version", "changes",
    "change_count", "scan_id", "updated_at", "event_type", "revision_kind",
    "message", "event_title", "zone_name", "zone_id", "step", "status", "details",
}
TOKEN_RE = re.compile(r"^\d+:[A-Za-z0-9_-]{20,}$")
USERNAME_RE = re.compile(r"^@[A-Za-z][A-Za-z0-9_]{3,31}$")
CUSTOM_EMOJI_RE = re.compile(
    r'<tg-emoji\s+emoji-id=["\'](?P<id>\d{5,30})["\']\s*>'
    r'(?P<fallback>.*?)</tg-emoji>',
    re.IGNORECASE | re.DOTALL,
)
TELEGRAM_HTML_TAGS = {
    "b", "strong", "i", "em", "u", "ins", "s", "strike", "del",
    "span", "tg-spoiler", "a", "tg-emoji", "code", "pre", "blockquote",
}


class NotificationError(RuntimeError):
    pass


class TelegramError(NotificationError):
    pass


class TelegramDeliveredWarning(TelegramError):
    def __init__(self, message: str, chat_id: str, message_id: str):
        super().__init__(message)
        self.chat_id = chat_id
        self.message_id = message_id


def validate_destination(data: dict[str, Any], *, require_token: bool = True) -> dict[str, Any]:
    provider = str(data.get("provider") or "telegram").strip().lower()
    if provider != "telegram":
        raise NotificationError("only the telegram provider is currently supported")
    label = str(data.get("label") or "").strip()
    if not label or len(label) > 80:
        raise NotificationError("a destination label between 1 and 80 characters is required")
    recipient = str(data.get("chat_id") or data.get("recipient") or "").strip()
    if not recipient or not (recipient.lstrip("-").isdigit() or USERNAME_RE.fullmatch(recipient)):
        raise NotificationError("recipient must be a numeric chat ID or @username")
    token = str(data.get("bot_token") or data.get("secret") or "").strip()
    if token and not TOKEN_RE.fullmatch(token):
        raise NotificationError("sender bot token does not look like a BotFather API token")
    if require_token and not token:
        raise NotificationError("sender bot token is required")
    template = str(data.get("template") or DEFAULT_TEMPLATE)
    if not template.strip() or len(template) > 16384:
        raise NotificationError(
            "announcement template must contain 1–16384 source characters"
        )
    unknown = {
        match.group(1) for match in re.finditer(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", template)
        if match.group(1) not in TEMPLATE_VARIABLES
    }
    if unknown:
        raise NotificationError("unknown template variables: " + ", ".join(sorted(unknown)))
    validate_telegram_html(template)
    event_scope = str(data.get("event_scope") or data.get("event_type") or "subscription").strip().lower()
    event_type = {
        "all": ALL_EVENTS, "both": ALL_EVENTS, ALL_EVENTS: ALL_EVENTS,
        "subscription": VERSION_EVENT, VERSION_EVENT: VERSION_EVENT,
        "backend": BACKEND_EVENT, BACKEND_EVENT: BACKEND_EVENT,
        "system": SYSTEM_EVENT, SYSTEM_EVENT: SYSTEM_EVENT,
    }.get(event_scope)
    if event_type is None:
        raise NotificationError("event scope must be subscription, backend, system, or all")
    raw_thread_id = data.get("message_thread_id", data.get("topic_id"))
    message_thread_id = None
    if raw_thread_id not in (None, ""):
        if isinstance(raw_thread_id, bool):
            raise NotificationError("Telegram topic ID must be a positive integer")
        try:
            message_thread_id = int(raw_thread_id)
        except (TypeError, ValueError) as exc:
            raise NotificationError("Telegram topic ID must be a positive integer") from exc
        if message_thread_id <= 0 or str(raw_thread_id).strip() != str(message_thread_id):
            raise NotificationError("Telegram topic ID must be a positive integer")
        # Telegram's General forum topic has internal ID 1, but Bot API sends to
        # General by omitting message_thread_id. Passing 1 can return
        # "message thread not found" depending on the supergroup.
        if message_thread_id == 1:
            message_thread_id = None
    return {
        "provider": provider,
        "event_type": event_type,
        "label": label,
        "recipient": recipient,
        "secret": token,
        "template": template,
        "enabled": bool(data.get("enabled", True)),
        "config": ({"message_thread_id": message_thread_id}
                   if message_thread_id is not None else {}),
    }


def _template_values(payload: dict[str, Any]) -> dict[str, str]:
    changes = payload.get("changes") or []
    return {
        "panel_name": str(payload.get("panel_name") or payload.get("panel_id") or "Panel"),
        "panel_id": str(payload.get("panel_id") or ""),
        "old_version": str(payload.get("old_version") or "—"),
        "new_version": str(payload.get("new_version") or "—"),
        "changes": "\n".join(f"• {value}" for value in changes) if changes else "• Manual revision update",
        "change_count": str(len(changes)),
        "scan_id": str(payload.get("scan_id") or "—"),
        "updated_at": str(payload.get("updated_at") or datetime.now(timezone.utc).isoformat()),
        "event_type": str(payload.get("event_type") or VERSION_EVENT),
        "revision_kind": str(payload.get("revision_kind") or "Subscription revision"),
        "message": str(payload.get("message") or ""),
        "event_title": str(payload.get("event_title") or "O³ system event"),
        "zone_name": str(payload.get("zone_name") or payload.get("zone_id") or "—"),
        "zone_id": str(payload.get("zone_id") or "—"),
        "step": str(payload.get("step") or "—"),
        "status": str(payload.get("status") or "—"),
        "details": str(payload.get("details") or "—"),
    }


def render_template(template: str, payload: dict[str, Any]) -> str:
    values = _template_values(payload)
    rendered = template
    for key, value in values.items():
        rendered = rendered.replace("{" + key + "}", value)
    if len(rendered) > 4096:
        raise NotificationError("rendered Telegram announcement exceeds 4096 characters")
    return rendered


def _utf16_length(value: str) -> int:
    return len(value.encode("utf-16-le")) // 2


class _TelegramHTMLValidator(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.stack: list[str] = []
        self.custom_emoji_ids: list[str] = []
        self.text_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        if tag not in TELEGRAM_HTML_TAGS:
            raise NotificationError(f"unsupported Telegram HTML tag: <{tag}>")
        values = {str(key).lower(): value for key, value in attrs}
        allowed: set[str] = set()
        if tag == "a":
            allowed = {"href"}
            if not values.get("href"):
                raise NotificationError("Telegram <a> tags require href")
        elif tag == "span":
            allowed = {"class"}
            if values.get("class") != "tg-spoiler":
                raise NotificationError('Telegram <span> supports only class="tg-spoiler"')
        elif tag == "code" and self.stack and self.stack[-1] == "pre":
            allowed = {"class"}
            language = values.get("class") or ""
            if language and not language.startswith("language-"):
                raise NotificationError('nested <code> class must start with "language-"')
        elif tag == "tg-emoji":
            allowed = {"emoji-id"}
            emoji_id = str(values.get("emoji-id") or "")
            if not re.fullmatch(r"\d{5,30}", emoji_id):
                raise NotificationError("Telegram <tg-emoji> requires a numeric emoji-id")
            self.custom_emoji_ids.append(emoji_id)
        elif tag == "blockquote":
            allowed = {"expandable"}
            if values.get("expandable") not in (None, ""):
                raise NotificationError("blockquote expandable does not accept a value")
        if set(values) - allowed:
            raise NotificationError(
                f"unsupported attribute on Telegram <{tag}>: "
                + ", ".join(sorted(set(values) - allowed))
            )
        self.stack.append(tag)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        raise NotificationError(f"Telegram HTML tag <{tag}/> must have closing content")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if not self.stack or self.stack[-1] != tag:
            raise NotificationError(f"mismatched Telegram HTML closing tag: </{tag}>")
        self.stack.pop()

    def handle_data(self, data: str) -> None:
        self.text_parts.append(data)

    def handle_entityref(self, name: str) -> None:
        if name not in {"lt", "gt", "amp", "quot"}:
            raise NotificationError(f"unsupported Telegram HTML entity: &{name};")
        self.text_parts.append("x")

    def handle_charref(self, name: str) -> None:
        self.text_parts.append("x")

    def close(self) -> None:
        super().close()
        if self.stack:
            raise NotificationError(f"unclosed Telegram HTML tag: <{self.stack[-1]}>")


def validate_telegram_html(text: str) -> tuple[str, ...]:
    validator = _TelegramHTMLValidator()
    try:
        validator.feed(text)
        validator.close()
    except NotificationError:
        raise
    except Exception as exc:
        raise NotificationError(f"invalid Telegram HTML: {exc}") from exc
    if len("".join(validator.text_parts)) > 4096:
        raise NotificationError("rendered Telegram announcement exceeds 4096 characters")
    return tuple(validator.custom_emoji_ids)


def parse_custom_emojis(text: str) -> tuple[str, list[dict[str, Any]]]:
    """Convert safe tg-emoji template tags into Bot API message entities.

    Parsing the one supported tag ourselves keeps all other template text plain,
    so user-provided changes cannot accidentally become Telegram HTML.
    """
    output: list[str] = []
    entities: list[dict[str, Any]] = []
    cursor = 0
    offset = 0
    for match in CUSTOM_EMOJI_RE.finditer(text):
        prefix = text[cursor:match.start()]
        fallback = match.group("fallback")
        if (not fallback or fallback != fallback.strip() or "<" in fallback
                or ">" in fallback or _utf16_length(fallback) > 16
                or not any(ord(char) > 127 for char in fallback)):
            raise NotificationError(
                "custom emoji tags require one regular emoji as their fallback"
            )
        output.extend((prefix, fallback))
        offset += _utf16_length(prefix)
        length = _utf16_length(fallback)
        entities.append({
            "type": "custom_emoji",
            "offset": offset,
            "length": length,
            "custom_emoji_id": match.group("id"),
        })
        offset += length
        cursor = match.end()
    suffix = text[cursor:]
    output.append(suffix)
    plain = "".join(output)
    if "<tg-emoji" in plain.lower() or "</tg-emoji>" in plain.lower():
        raise NotificationError(
            "invalid custom emoji tag; use <tg-emoji emoji-id=\"ID\">😀</tg-emoji>"
        )
    if len(plain) > 4096:
        raise NotificationError("rendered Telegram announcement exceeds 4096 characters")
    return plain, entities


def render_telegram_template(template: str, payload: dict[str, Any]) -> tuple[str, tuple[str, ...]]:
    rendered = template
    for key, value in _template_values(payload).items():
        rendered = rendered.replace("{" + key + "}", escape(value, quote=False))
    custom_emoji_ids = validate_telegram_html(rendered)
    return rendered, custom_emoji_ids


class TelegramClient:
    def __init__(self, token: str,
                 transport: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
                 *, proxy_url: str | None = None):
        self.token = token
        self.proxy_url = normalize_proxy_url(proxy_url)
        self.opener = build_proxy_opener(self.proxy_url)
        self.transport = transport or self._request

    def _request(self, method: str, payload: dict[str, Any]) -> dict[str, Any]:
        if isinstance(payload.get("photo"), (bytes, bytearray)):
            return self._request_multipart(method, payload)
        request = urllib.request.Request(
            f"https://api.telegram.org/bot{self.token}/{method}",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        try:
            with self.opener.open(request, timeout=15) as response:
                value = json.load(response)
        except urllib.error.HTTPError as exc:
            try:
                value = json.loads(exc.read())
                detail = value.get("description") or f"Telegram HTTP {exc.code}"
            except Exception:
                detail = f"Telegram HTTP {exc.code}"
            raise TelegramError(str(detail)) from exc
        except Exception as exc:
            # Never include urllib's token-bearing request URL in a persisted error.
            raise TelegramError(f"Telegram request failed: {type(exc).__name__}") from exc
        if not value.get("ok"):
            raise TelegramError(str(value.get("description") or "Telegram rejected the request"))
        return value.get("result")

    def _request_multipart(self, method: str,
                           payload: dict[str, Any]) -> dict[str, Any]:
        boundary = f"----o3-{uuid.uuid4().hex}"
        chunks: list[bytes] = []
        for key, value in payload.items():
            chunks.append(f"--{boundary}\r\n".encode())
            if key == "photo" and isinstance(value, (bytes, bytearray)):
                chunks.append(
                    b'Content-Disposition: form-data; name="photo"; filename="route-impact.png"\r\n'
                    b"Content-Type: image/png\r\n\r\n"
                )
                chunks.extend((bytes(value), b"\r\n"))
                continue
            chunks.append(
                f'Content-Disposition: form-data; name="{key}"\r\n\r\n'.encode()
            )
            if isinstance(value, bool):
                value = "true" if value else "false"
            chunks.extend((str(value).encode(), b"\r\n"))
        chunks.append(f"--{boundary}--\r\n".encode())
        request = urllib.request.Request(
            f"https://api.telegram.org/bot{self.token}/{method}",
            data=b"".join(chunks),
            headers={
                "Content-Type": f"multipart/form-data; boundary={boundary}",
                "Accept": "application/json",
            },
            method="POST",
        )
        try:
            with self.opener.open(request, timeout=30) as response:
                value = json.load(response)
        except urllib.error.HTTPError as exc:
            try:
                value = json.loads(exc.read())
                detail = value.get("description") or f"Telegram HTTP {exc.code}"
            except Exception:
                detail = f"Telegram HTTP {exc.code}"
            raise TelegramError(str(detail)) from exc
        except Exception as exc:
            raise TelegramError(f"Telegram request failed: {type(exc).__name__}") from exc
        if not value.get("ok"):
            raise TelegramError(str(value.get("description") or "Telegram rejected the request"))
        return value.get("result")

    def send(self, recipient: str, text: str,
             entities: list[dict[str, Any]] | None = None, *,
             parse_mode: str | None = None,
             message_thread_id: int | None = None,
             disable_notification: bool = False,
             expected_custom_emoji_ids: tuple[str, ...] = ()) -> tuple[str, str]:
        payload: dict[str, Any] = {
            "chat_id": recipient,
            "text": text,
            "disable_web_page_preview": True,
            "disable_notification": bool(disable_notification),
        }
        if entities:
            payload["entities"] = entities
        if parse_mode:
            payload["parse_mode"] = parse_mode
        if message_thread_id is not None:
            payload["message_thread_id"] = int(message_thread_id)
        message = self.transport("sendMessage", payload)
        if not isinstance(message, dict) or message.get("message_id") is None:
            raise TelegramError("Telegram returned an invalid sendMessage response")
        requested_custom = set(expected_custom_emoji_ids) | {
            str(entity.get("custom_emoji_id")) for entity in (entities or [])
            if entity.get("type") == "custom_emoji" and entity.get("custom_emoji_id")
        }
        if requested_custom:
            delivered_custom = {
                str(entity.get("custom_emoji_id"))
                for entity in (message.get("entities") or [])
                if entity.get("type") == "custom_emoji" and entity.get("custom_emoji_id")
            }
            if not requested_custom.issubset(delivered_custom):
                raise TelegramDeliveredWarning(
                    "Telegram sent the message with fallback emoji but stripped its custom "
                    "emoji entities; channel posts require the bot to own an additional "
                    "username purchased on Fragment",
                    str((message.get("chat") or {}).get("id") or recipient),
                    str(message["message_id"]),
                )
        chat = message.get("chat") or {}
        return str(chat.get("id") or recipient), str(message["message_id"])

    def delete(self, chat_id: str, message_id: str) -> None:
        deleted = self.transport("deleteMessage", {
            "chat_id": chat_id,
            "message_id": int(message_id),
        })
        if deleted is not True:
            raise TelegramError("Telegram did not confirm deletion of the test message")

    def send_photo(self, recipient: str, photo: bytes, caption: str = "", *,
                   parse_mode: str | None = None,
                   message_thread_id: int | None = None,
                   disable_notification: bool = False) -> tuple[str, str]:
        if not photo.startswith(b"\x89PNG\r\n\x1a\n"):
            raise TelegramError("route impact photo is not a PNG")
        payload: dict[str, Any] = {
            "chat_id": recipient, "photo": photo, "caption": caption[:1024],
            "disable_notification": disable_notification,
        }
        if parse_mode:
            payload["parse_mode"] = parse_mode
        if message_thread_id is not None:
            payload["message_thread_id"] = int(message_thread_id)
        message = self.transport("sendPhoto", payload)
        if not isinstance(message, dict) or message.get("message_id") is None:
            raise TelegramError("Telegram returned an invalid sendPhoto response")
        chat = message.get("chat") or {}
        return str(chat.get("id") or recipient), str(message["message_id"])


class NotificationService:
    def __init__(self, store: Store,
                 telegram_factory: Callable[[str], TelegramClient] = TelegramClient):
        self.store = store
        self.telegram_factory = telegram_factory

    def _operation_event(self, payload: dict[str, Any], stage: str, message: str,
                         *, level: str = "info",
                         details: dict[str, Any] | None = None) -> None:
        operation_id = str(payload.get("operation_id") or "")
        if not operation_id:
            return
        try:
            self.store.record_operation_event(
                operation_id, stage, message, level=level, details=details
            )
        except Exception:
            # Observability must never turn a successful provider delivery into
            # a failed announcement when SQLite is briefly contended.
            pass

    def publish(self, panel_id: str, event_type: str,
                payload: dict[str, Any]) -> dict[str, Any]:
        results = []
        destinations = self.store.notification_destinations(
            panel_id, event_type, include_secret=True, enabled_only=True,
            include_wildcard=True,
        )
        for destination in destinations:
            context = {
                "destination_id": destination["id"],
                "label": destination.get("label"),
                "recipient": destination.get("recipient"),
                "event_type": event_type,
            }
            self._operation_event(
                payload, "notification.send", "Sending Telegram announcement",
                details=context,
            )
            try:
                text, custom_emoji_ids = render_telegram_template(destination["template"], payload)
                _, message_id = self.telegram_factory(destination["secret"]).send(
                    destination["recipient"], text, parse_mode="HTML",
                    message_thread_id=destination.get("config", {}).get("message_thread_id"),
                    expected_custom_emoji_ids=custom_emoji_ids,
                )
                log = self.store.record_notification_delivery(
                    destination, event_type, "success", payload,
                    provider_message_id=message_id,
                )
                self._operation_event(
                    payload, "notification.sent", "Telegram announcement delivered",
                    details={**context, "provider_message_id": message_id},
                )
            except TelegramDeliveredWarning as exc:
                log = self.store.record_notification_delivery(
                    destination, event_type, "success", payload,
                    error=str(exc), provider_message_id=exc.message_id,
                )
                self._operation_event(
                    payload, "notification.sent", "Telegram announcement delivered with a formatting warning",
                    level="warning", details={**context, "provider_message_id": exc.message_id, "warning": str(exc)},
                )
            except Exception as exc:
                log = self.store.record_notification_delivery(
                    destination, event_type, "failed", payload, error=str(exc)
                )
                self._operation_event(
                    payload, "notification.failed", "Telegram announcement failed",
                    level="error", details={**context, "error": str(exc)},
                )
            results.append(log)
        return {"event_type": event_type, "deliveries": results}

    def publish_system(self, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Publish a controller/fleet event through the global ops channel."""
        results = []
        destinations = self.store.notification_destinations(
            SYSTEM_PANEL_ID, event_type, include_secret=True, enabled_only=True,
            include_wildcard=True,
        )
        photo = payload.get("_telegram_photo_png")
        caption = str(payload.get("_telegram_caption") or "")
        public_payload = {
            key: value for key, value in payload.items()
            if not key.startswith("_telegram_")
        }
        enriched = {
            **public_payload,
            "panel_id": SYSTEM_PANEL_ID,
            "event_type": event_type,
            "updated_at": payload.get("updated_at") or datetime.now(timezone.utc).isoformat(),
        }
        for destination in destinations:
            try:
                text, custom_emoji_ids = render_telegram_template(destination["template"], enriched)
                client = self.telegram_factory(destination["secret"])
                if isinstance(photo, (bytes, bytearray)):
                    rendered_caption = caption or text
                    validate_telegram_html(rendered_caption)
                    _, message_id = client.send_photo(
                        destination["recipient"], bytes(photo), rendered_caption,
                        parse_mode="HTML",
                        message_thread_id=destination.get("config", {}).get("message_thread_id"),
                        disable_notification=bool(payload.get("_telegram_silent")),
                    )
                else:
                    _, message_id = client.send(
                        destination["recipient"], text, parse_mode="HTML",
                        message_thread_id=destination.get("config", {}).get("message_thread_id"),
                        expected_custom_emoji_ids=custom_emoji_ids,
                    )
                log = self.store.record_notification_delivery(
                    destination, event_type, "success", enriched,
                    provider_message_id=message_id,
                )
            except TelegramDeliveredWarning as exc:
                log = self.store.record_notification_delivery(
                    destination, event_type, "success", enriched,
                    error=str(exc), provider_message_id=exc.message_id,
                )
            except Exception as exc:
                log = self.store.record_notification_delivery(
                    destination, event_type, "failed", enriched, error=str(exc)
                )
            results.append(log)
        return {"event_type": event_type, "deliveries": results}

    def test(self, panel_id: str, destination_id: int) -> dict[str, Any]:
        destination = self.store.notification_destination(
            panel_id, destination_id, include_secret=True
        )
        if not destination:
            raise KeyError(destination_id)
        payload = {"panel_id": panel_id, "test": True}
        chat_id = None
        message_id = None
        try:
            client = self.telegram_factory(destination["secret"])
            chat_id, message_id = client.send(
                destination["recipient"],
                f"✅ O³ destination test succeeded for {destination['label']}.\n"
                "This temporary message will now be deleted.",
                message_thread_id=destination.get("config", {}).get("message_thread_id"),
            )
            client.delete(chat_id, message_id)
            return self.store.record_notification_delivery(
                destination, "notification.test", "success", payload,
                provider_message_id=message_id, message_deleted=True, is_test=True,
            )
        except Exception as exc:
            self.store.record_notification_delivery(
                destination, "notification.test", "failed", payload,
                error=str(exc), provider_message_id=message_id,
                message_deleted=False if message_id is not None else None,
                is_test=True,
            )
            raise NotificationError(str(exc)) from exc

    def send_message(
        self, panel_id: str, destination_id: int, text: str, *,
        parse_mode: str = "HTML", disable_notification: bool = False,
    ) -> dict[str, Any]:
        destination = self.store.notification_destination(
            panel_id, destination_id, include_secret=True,
        )
        if not destination:
            raise KeyError(destination_id)
        message = str(text or "")
        if not message.strip() or len(message) > 4096:
            raise NotificationError("message must contain 1 to 4096 characters")
        selected_mode = str(parse_mode or "HTML")
        if selected_mode not in {"HTML", "plain"}:
            raise NotificationError("message parse mode must be HTML or plain")
        if selected_mode == "HTML":
            validate_telegram_html(message)
        payload = {
            "panel_id": panel_id, "destination_id": int(destination_id),
            "message": message, "parse_mode": selected_mode,
            "disable_notification": bool(disable_notification),
        }
        try:
            _, message_id = self.telegram_factory(destination["secret"]).send(
                destination["recipient"], message,
                parse_mode="HTML" if selected_mode == "HTML" else None,
                message_thread_id=destination.get("config", {}).get("message_thread_id"),
                disable_notification=bool(disable_notification),
            )
            return self.store.record_notification_delivery(
                destination, "notification.message", "success", payload,
                provider_message_id=message_id,
            )
        except Exception as exc:
            self.store.record_notification_delivery(
                destination, "notification.message", "failed", payload,
                error=str(exc),
            )
            raise NotificationError(str(exc)) from exc

    def replay(self, panel_id: str, delivery_id: int) -> dict[str, Any]:
        source = self.store.notification_delivery(
            panel_id, delivery_id, include_payload=True
        )
        if not source:
            raise KeyError(delivery_id)
        if str(source.get("event_type") or "").endswith(".test"):
            raise NotificationError("temporary test messages cannot be replayed")
        destination_id = source.get("destination_id")
        destination = self.store.notification_destination(
            panel_id, int(destination_id), include_secret=True
        ) if destination_id is not None else None
        if not destination:
            raise NotificationError("the original destination no longer exists")
        payload = dict(source["event_payload"])
        payload["replayed_from_delivery_id"] = int(delivery_id)
        try:
            text, custom_emoji_ids = render_telegram_template(
                destination["template"], payload
            )
            _, message_id = self.telegram_factory(destination["secret"]).send(
                destination["recipient"], text, parse_mode="HTML",
                message_thread_id=destination.get("config", {}).get("message_thread_id"),
                expected_custom_emoji_ids=custom_emoji_ids,
            )
            return self.store.record_notification_delivery(
                destination, source["event_type"], "success", payload,
                provider_message_id=message_id,
            )
        except TelegramDeliveredWarning as exc:
            return self.store.record_notification_delivery(
                destination, source["event_type"], "success", payload,
                error=str(exc), provider_message_id=exc.message_id,
            )
        except Exception as exc:
            self.store.record_notification_delivery(
                destination, source["event_type"], "failed", payload, error=str(exc)
            )
            raise NotificationError(str(exc)) from exc
