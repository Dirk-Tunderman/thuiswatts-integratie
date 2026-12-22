"""Dutch radio on a speaker of the house (DIR-2248).

A member taps a station in the app; our server looks up the broadcaster's own
stream and sends it here with the speaker. Home Assistant gets one command,
media_player.play_media, and the speaker fetches the stream itself.

Checked again here, whatever the server sends: only an existing, reachable media
player of an integration that takes a plain audio stream (read in Home
Assistant's own source, 2026.12.x), never one on the same device as a lock,
alarm panel or camera, and only an https address of a public host: never an
address inside the house, a port of its own or a login in the address.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er

from .bediening import _on_security_device  # one check for every command (DIR-2082-2)

COMMAND_RADIO = "radio"
MEDIA_DOMAIN = "media_player"
PLAY_MEDIA = 512  # MediaPlayerEntityFeature.PLAY_MEDIA
MIME = "audio/mpeg"
# Per integration the content type it wants for such a stream. Sonos refuses a mime type; Cast hands it to the
# receiver on the speaker, which needs one; DLNA takes any.
CONTENT_TYPE = {"cast": MIME, "dlna_dmr": MIME, "sonos": "music"}
URL_MAX = 300
NAME_MAX = 60
_HOST = re.compile(r"(?=.{4,253}\Z)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\Z")
_INSIDE = (".local", ".lan", ".home", ".internal", ".localdomain", ".localhost", ".arpa", ".invalid", ".test")


def stream_refusal(url: Any) -> str | None:
    """Why this address is no public https stream, or None."""
    if not isinstance(url, str) or not 12 <= len(url) <= URL_MAX or not url.isascii() or not url.isprintable() or " " in url or "\\" in url:
        return "no valid address"
    try:
        parts = urlsplit(url)
        host, port = parts.hostname or "", parts.port
    except ValueError:
        return "no valid address"
    if parts.scheme != "https":
        return "address is not https"
    if parts.username is not None or parts.password is not None or port not in (None, 443):
        return "address with a login or a port"
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return "address is a number"
    if not _HOST.match(host) or host.endswith(_INSIDE):
        return "address is not public"
    return None


def _platform(hass: HomeAssistant, entity_id: str) -> str | None:
    entry = er.async_get(hass).async_get(entity_id)
    return entry.platform if entry is not None else None


def radio_refusal(hass: HomeAssistant, entity_id: Any, url: Any, name: Any) -> str | None:
    """Why this station is not put on this speaker, or None when it may play."""
    if not isinstance(entity_id, str) or not re.fullmatch(r"media_player\.[a-z0-9_]{1,200}", entity_id):
        return "not a media player"
    state = hass.states.get(entity_id)
    if state is None:
        return "entity does not exist"
    if state.state == "unavailable":
        return "speaker is unavailable"
    if _platform(hass, entity_id) not in CONTENT_TYPE:
        return "this kind of speaker takes no stream"
    features = state.attributes.get("supported_features")
    if isinstance(features, bool) or not isinstance(features, int) or not int(features) & PLAY_MEDIA:
        return "speaker cannot play media"
    if _on_security_device(hass, entity_id):
        return "part of a lock, alarm or camera"
    if not isinstance(name, str) or not 1 <= len(name) <= NAME_MAX or not name.isprintable():
        return "no valid name"
    return stream_refusal(url)


def radio_data(hass: HomeAssistant, entity_id: str, url: str, name: str) -> dict[str, Any]:
    """The data of media_player.play_media for this speaker; the name is what the speaker and Home Assistant show."""
    platform = _platform(hass, entity_id)
    data: dict[str, Any] = {"entity_id": entity_id, "media_content_id": url, "media_content_type": CONTENT_TYPE[platform]}
    if platform == "cast":
        # metadataType 3 is a music track (Home Assistant's Cast docs, a live radio as the example)
        data["extra"] = {"stream_type": "LIVE", "metadata": {"metadataType": 3, "title": name, "artist": "Live radio"}}
    elif platform == "dlna_dmr":
        data["extra"] = {"title": name}
    return data
