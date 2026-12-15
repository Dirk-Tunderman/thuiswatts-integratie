#!/usr/bin/with-contenv bash
# Installs the Thuiswatts integration: backup, copy, restart. Runs once, then stops.
#
# Idempotent (DIR-2067-4): at a customer the add-on was started again and again (11:45 on 15-12, four times in two
# minutes), and every start made a backup and restarted Home Assistant, so the Koppel link hit a restarting HA (404).
# Now a start does nothing when the integration on disk is already this version and Home Assistant knows it; a restart
# happens at most once per version (a mark in /data, written before the restart); and at the end the add-on switches
# its own "start at boot" off, so nothing starts it again by itself.
set -euo pipefail

# TEST ONLY: these let the script run in a plain container against a stub.
CONFIG_DIR="${TW_CONFIG_DIR:-/homeassistant}"
SUPERVISOR="${TW_SUPERVISOR:-http://supervisor}"
DATA_DIR="${TW_DATA_DIR:-/data}"
BUNDLE="${TW_BUNDLE:-/thuiswatts/custom_components/thuiswatts}"

TARGET="$CONFIG_DIR/custom_components/thuiswatts"
MARK="$DATA_DIR/herstart-versie"
AUTH="Authorization: Bearer ${SUPERVISOR_TOKEN:-}"

log() { echo "[Thuiswatts] $*"; }
version_of() { jq -r '.version // empty' "$1/manifest.json" 2>/dev/null || true; }

# The add-on never starts itself again: "start at boot" off (a failure here changes nothing else).
stop_for_good() {
  curl -sS -o /dev/null --max-time 20 -X POST -H "$AUTH" -H "Content-Type: application/json" \
    -d '{"boot":"manual"}' "$SUPERVISOR/addons/self/options" || true
}

# Does the running Home Assistant know the integration? No answer counts as yes: never restart on a guess.
ha_knows_it() {
  local list
  list=$(curl -sS --max-time 20 -H "$AUTH" "$SUPERVISOR/core/api/config/config_entries/flow_handlers" 2>/dev/null) || return 0
  echo "$list" | jq -e 'type == "array"' >/dev/null 2>&1 || return 0
  echo "$list" | jq -e 'index("thuiswatts") != null' >/dev/null 2>&1
}

# At most one restart per version: the mark is written before the restart, so a second start never restarts again.
restart_once() {
  local version="$1" code
  if [ "$(cat "$MARK" 2>/dev/null || true)" = "$version" ]; then
    log "Ik heb je systeem voor versie $version al een keer herstart. Ik herstart niet nog eens."
    return 0
  fi
  mkdir -p "$DATA_DIR"
  echo "$version" > "$MARK"
  log "Ik herstart je systeem, een keer. Dat duurt een paar minuten."
  # The Supervisor's own restart answers when Home Assistant is back (DIR-2056-3, real HAOS).
  code=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 600 -X POST -H "$AUTH" \
    "$SUPERVISOR/core/restart" || true)
  if [ "$code" != "200" ]; then
    log "Herstarten lukte niet (code $code). Herstart je systeem zelf."
    return 1
  fi
}

BUNDLED=$(version_of "$BUNDLE")
INSTALLED=$(version_of "$TARGET")
log "Thuiswatts-koppeling: in deze add-on versie ${BUNDLED:-?}, op je systeem versie ${INSTALLED:-geen}."

# 0. Already in place: no backup, no copy; a restart only if Home Assistant never loaded it, and then at most once.
if [ -n "$BUNDLED" ] && [ "$INSTALLED" = "$BUNDLED" ]; then
  if ha_knows_it; then
    log "De koppeling staat er al en je systeem kent hem. Ik doe niets."
    stop_for_good
    log "Klaar. Kies in de Thuiswatts-app Koppel."
    exit 0
  fi
  restart_once "$BUNDLED" || { stop_for_good; exit 1; }
  stop_for_good
  log "Klaar. Na de herstart kies je in de Thuiswatts-app Koppel."
  exit 0
fi

# 1. Backup first; without a backup we change nothing.
log "Stap 1 van 3: ik maak eerst een back-up van je instellingen."
answer=$(curl -sS --max-time 1800 -X POST -H "$AUTH" -H "Content-Type: application/json" \
  -d '{"name":"Voor Thuiswatts","homeassistant":true}' \
  "$SUPERVISOR/backups/new/partial" || true)
if [ "$(echo "$answer" | jq -r '.result' 2>/dev/null)" != "ok" ]; then
  log "De back-up is mislukt. Ik stop en verander niets."
  stop_for_good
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

# 3. Restart, so the new integration loads: once.
log "Stap 3 van 3: herstarten."
restart_once "${BUNDLED:-onbekend}" || { stop_for_good; exit 1; }
stop_for_good
log "Klaar. Na de herstart kies je in de Thuiswatts-app Koppel."
exit 0
