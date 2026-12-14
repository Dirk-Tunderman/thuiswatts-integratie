#!/usr/bin/with-contenv bash
# Installs the Thuiswatts integration: backup, copy, restart. Runs once, then stops.
set -euo pipefail

# TEST ONLY: these two let the script run in a plain container against a stub.
CONFIG_DIR="${TW_CONFIG_DIR:-/homeassistant}"
SUPERVISOR="${TW_SUPERVISOR:-http://supervisor}"

BUNDLE=/thuiswatts/custom_components/thuiswatts
TARGET="$CONFIG_DIR/custom_components/thuiswatts"
AUTH="Authorization: Bearer ${SUPERVISOR_TOKEN:-}"

log() { echo "[Thuiswatts] $*"; }

# 1. Backup first; without a backup we change nothing.
log "Stap 1 van 3: ik maak eerst een back-up van je instellingen."
answer=$(curl -sS --max-time 1800 -X POST -H "$AUTH" -H "Content-Type: application/json" \
  -d '{"name":"Voor Thuiswatts","homeassistant":true}' \
  "$SUPERVISOR/backups/new/partial" || true)
if [ "$(echo "$answer" | jq -r '.result' 2>/dev/null)" != "ok" ]; then
  log "De back-up is mislukt. Ik stop en verander niets."
  exit 1
fi
log "Back-up klaar: $(echo "$answer" | jq -r '.data.slug // "zonder naam"')."

# 2. Copy to a temp dir on the same disk, then swap it in, so there is never a half copy.
log "Stap 2 van 3: ik zet de Thuiswatts-koppeling klaar."
mkdir -p "$CONFIG_DIR/custom_components"
TMP="$CONFIG_DIR/.thuiswatts-installatie"
rm -rf "$TMP"
mkdir -p "$TMP"
cp -R "$BUNDLE" "$TMP/new"
if [ -d "$TARGET" ]; then
  mv "$TARGET" "$TMP/old"
fi
mv "$TMP/new" "$TARGET"
rm -rf "$TMP"
log "De koppeling staat klaar."

# 3. Restart, so the new integration loads.
log "Stap 3 van 3: ik herstart je systeem. Dat duurt een paar minuten."
# The Supervisor's own restart answers when Home Assistant is back. Asking Home Assistant itself first (the old order)
# dropped the answer mid-restart and made the second ask a 400, so the add-on ended in Error (DIR-2056-3, real HAOS).
code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 600 -X POST -H "$AUTH" \
  "$SUPERVISOR/core/restart" || true)
if [ "$code" != "200" ]; then
  log "Herstarten lukte niet (code $code). Herstart je systeem zelf."
  exit 1
fi
log "Klaar. Na de herstart kies je in de Thuiswatts-app Inloggen met Thuiswatts."
exit 0
