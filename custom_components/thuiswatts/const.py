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
# DIR-2351: "may this command still run?", asked right before running it (a command with "vraag")
PATH_MAG = "/api/assistent/ha/mag"

REPORT_VERSION = 3
POLL_TIMEOUT = 40  # seconds; the server holds a request up to 25 s
RETRY_DELAY = 20  # seconds: the longest wait after a network error, 5xx or bad JSON
# DIR-2132 (Huis Joost 19-12: silent in stretches of ~15.5 min): after a failure try again soon, a little later each
# time in a row, never longer than RETRY_DELAY; every try on a new connection (aiohttp drops one that failed).
RETRY_DELAYS = (2, 5, 10, RETRY_DELAY)
CONNECT_TIMEOUT = 10  # seconds to reach the server
# The server sends a space every 5 s while it holds the poll (when it says so in X-Thuiswatts-Adem): a connection that
# sends nothing for this long is dead, and is given up long before the poll's whole time-out.
ADEM_READ_TIMEOUT = 15
ADEM_BEWEZEN = 3  # seconds between head and end of an answer that prove the server's spaces reach us one by one
STILTE_MELD = 60  # seconds without a good report after which the next report says how long, how often and why
SUPERVISOR_KIJK = 30  # seconds between two looks at the Supervisor's own state for the report (DIR-2190; a choice)
IDLE_CHECK = 5  # seconds between checks while the off-switch is off
PUSH_DELAY = 1.0  # seconds after a change before the report goes out (several changes, one report)
# DIR-2127: a device switched by our own command is reported sooner (the app shows the tap and waits for this report)
PUSH_DELAY_TIK = 0.2
TIK_RECENT = 15  # seconds after a command in which a change of that device counts as its result
PUSH_TIMEOUT = 10  # seconds for a report sent on a change; the server answers it at once
# A change of state in these domains is reported at once (DIR-2069): a wall switch shows in the app within seconds,
# not after the long poll's 25 s. Sensors are left to the long poll: a power reading changes every few seconds.
# From 0.3.0 (DIR-2082-2) also every table domain whose state changes on a command (bediening.py).
PUSH_DOMAINS = frozenset({
    "light", "switch", "media_player", "vacuum", "cover", "fan", "climate", "select",
    "humidifier", "water_heater", "number", "input_boolean", "input_number", "input_select", "valve", "lawn_mower",
})
MAX_COMMANDS = 10  # per response
MAX_RUIMTES = 100  # areas per report
MAX_APPARATEN = 200  # devices per report
MAX_UITGEZET = 300  # switched-off entities per report
# DIR-2078: a member may let Home Assistant read a sensor it had switched off
COMMAND_AANZETTEN = "aanzetten"
AANZETTEN_DOMAINS = frozenset({"sensor", "binary_sensor"})
AANZETTEN_DISABLED_BY = frozenset({"integration", "user"})
# DIR-2256: the one control a member may switch on: the strategy of a HomeWizard battery
BATTERY_MODE_UNIQUE_ID = "_battery_group_mode"
MAX_ANDER = 500  # view-only items per report
SERVICE_TIMEOUT = 10  # seconds for one light service call
STATE_WAIT = 3  # seconds to wait for the light to reach the expected state
KLAAR_TIMEOUT = 10  # seconds for the answer to the server
MAG_TIMEOUT = 5  # seconds for "may this command still run?"

# Commands: lights, a washing machine or dryer (machine.py), a media player (media.py, DIR-2082), and from 0.3.0 any
# controllable device through the table in bediening.py (which adds siren and update to the never-domains). The
# refusal set is checked first, whatever the server sends.
REFUSED_DOMAINS = frozenset({"lock", "alarm_control_panel", "camera"})
COMMAND_DOMAIN = "light"
COMMAND_SERVICES = frozenset({"turn_on", "turn_off", "toggle"})
# A washing machine or dryer (DIR-2065): its own select (run, pause, stop) or its
# start/pause/stop button, and only on a machine machine.py recognises.
MACHINE_SERVICES = {"select": "select_option", "button": "press"}
# Bijwerken (DIR-2067-2): our add-on updated and started, on a member's tap in the app (bijwerken.py).
SERVICE_UPDATE = "bijwerken"
# Samsung washer/dryer over the local network (DIR-2075): the machine is not an HA entity,
# so a command names the machine by its own id and carries one of three actions. The
# allowlist is checked first, whatever the server sends; control also needs Smart Control on.
COMMAND_SAMSUNG = "samsung"
SAMSUNG_ACTIONS = frozenset({"start", "pauze", "stop"})

# Reported view only. Never lock, alarm_control_panel or camera.
ANDER_DOMAINS = frozenset({"switch", "media_player", "vacuum", "climate", "cover", "fan"})
ENERGY_DEVICE_CLASSES = frozenset({"power", "energy", "battery"})
ENERGY_UNITS = frozenset({"W", "kW", "Wh", "kWh", "MWh"})
OTHER_SENSOR_DEVICE_CLASSES = frozenset({"temperature", "humidity"})
OTHER_SENSOR_UNITS = frozenset({"%"})

# Eufy (DIR-2207): log in from our app (sealed for the house), list the devices, a ring with its photo. Show only: the
# command type "eufy" carries only the login steps; nothing in eufy/ operates a camera, doorbell, lock or alarm.
COMMAND_EUFY = "eufy"
PATH_EUFY_FOTO = "/api/assistent/ha/eufy/foto"
PATH_EUFY_LIVE = "/api/assistent/ha/eufy/live"  # DIR-2223: the WebRTC answer and candidates of a live view
EUFY_FOTO_TIMEOUT = 20  # seconds per part
# TEST ONLY: `thuiswatts: eufy_cloud: http://127.0.0.1:5998` points Eufy at the fake cloud (tests/eufy_fake.py)
CONF_EUFY_CLOUD = "eufy_cloud"

# Jeep (DIR-2250): the car of this house, read only, kept in this house (jeep/manager.py). The command type "jeep" knows
# only inloggen (the login sealed for the house), uitloggen and verversen; nothing is ever sent to a car.
COMMAND_JEEP = "jeep"
# TEST ONLY: `thuiswatts: jeep_cloud: http://127.0.0.1:5997` points Jeep at the fake cloud (tests/jeep_fake.py)
CONF_JEEP_CLOUD = "jeep_cloud"
