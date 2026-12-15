"""Samsung washers and dryers over the local network (OCF: CoAP over DTLS).

Our own implementation (P8), built from how localthings (MIT) and SmartThings-Local
(MIT) describe it; no foreign code runs. Only the automatic client certificate is
used: no OwnerPSK, no backup, no onboarding or reset, no reading anything but the
operating state, and writing only run / pause / stop on the resident's request.
"""
