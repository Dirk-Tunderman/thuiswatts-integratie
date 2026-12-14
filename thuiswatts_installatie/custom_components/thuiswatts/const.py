"""Constants for the Thuiswatts integration."""

DOMAIN = "thuiswatts"

# Our server. Only the test hook in configuration.yaml changes it (see __init__.py).
DEFAULT_SERVER = "https://app.thuiswatts.nl"
CONF_SERVER = "server"

# OAuth2: a public client with PKCE, so no client secret exists anywhere.
CLIENT_ID = "thuiswatts-ha"
PATH_AUTHORIZE = "/api/assistent/ha/oauth/authorize"
PATH_TOKEN = "/api/assistent/ha/oauth/token"

# The long poll and the answer after a command.
PATH_OPHALEN = "/api/assistent/ha/ophalen"
PATH_KLAAR = "/api/assistent/ha/klaar"

REPORT_VERSION = 2
POLL_TIMEOUT = 40  # seconds; the server holds a request up to 25 s
RETRY_DELAY = 20  # seconds after a network error, 5xx or bad JSON
IDLE_CHECK = 5  # seconds between checks while the off-switch is off
MAX_COMMANDS = 10  # per response
MAX_ANDER = 300  # view-only items per report
SERVICE_TIMEOUT = 10  # seconds for one light service call
STATE_WAIT = 3  # seconds to wait for the light to reach the expected state
KLAAR_TIMEOUT = 10  # seconds for the answer to the server

# Commands: lights only. The refusal set is checked first, whatever the server sends.
REFUSED_DOMAINS = frozenset({"lock", "alarm_control_panel", "camera"})
COMMAND_DOMAIN = "light"
COMMAND_SERVICES = frozenset({"turn_on", "turn_off", "toggle"})
# A washing machine or dryer (DIR-2065): its own select (run, pause, stop) or its
# start/pause/stop button, and only on a machine machine.py recognises.
MACHINE_SERVICES = {"select": "select_option", "button": "press"}

# Reported view only. Never lock, alarm_control_panel or camera.
ANDER_DOMAINS = frozenset({"switch", "media_player", "vacuum", "climate", "cover", "fan"})
ENERGY_DEVICE_CLASSES = frozenset({"power", "energy", "battery"})
ENERGY_UNITS = frozenset({"W", "kW", "Wh", "kWh", "MWh"})
OTHER_SENSOR_DEVICE_CLASSES = frozenset({"temperature", "humidity"})
OTHER_SENSOR_UNITS = frozenset({"%"})
