# Thuiswatts

Deze integratie verbindt je eigen huis met de Thuiswatts-app.

## Wat het doet

- **Lampen op afstand.** De Thuiswatts-app kan je lampen aan- en uitzetten en dimmen.
- **Wasmachine en droger.** De app ziet wat hij doet, hoe lang hij nog bezig is en wanneer hij klaar is. Op jouw verzoek kan de app hem starten, pauzeren of stoppen. Meer niet: geen programma, temperatuur of centrifuge.
- **Elk bedienbaar apparaat (vanaf 0.3.0).** Schakelaars, mediaspelers, stofzuigers, klimaat, zonwering, kranen, ventilatoren, luchtbevochtigers, boilers, maaiers, keuzelijsten, getallen, knoppen, scènes en scripts bedien je in de app met de knoppen die Home Assistant er zelf voor heeft. De integratie toetst elke opdracht opnieuw tegen wat het apparaat kan en zijn grenzen van dat moment.
- **Calex koppelen (DIR-2094).** Vanuit de app start de integratie de eigen Tuya-login van Home Assistant: eerst een back-up, dan de User Code uit de Calex-app en een QR die je met de Calex-app scant. Een Tuya-koppeling die er al is blijft staan; er komt er nooit een tweede.
- **Radio op een speaker (DIR-2248).** De bewoner tikt in de app op een zender; Home Assistant krijgt één opdracht, `media_player.play_media`, met de eigen stream van de zender. Alleen op een speaker van Google Cast, DLNA of Sonos, alleen een publiek https-adres, nooit op een apparaat met een slot, alarm of camera (`radio.py`).
- **Meters alleen zien.** Stroom, energie, batterij, temperatuur en vochtigheid zie je in de app.
- **Nooit sloten, alarm, camera's, sirenes of updates.** Ook niets op een apparaat met een slot, alarm of camera (de robotstofzuiger zelf uitgezonderd), geen scène die zoiets noemt, en geen script dat zoiets noemt, een ander script of een automatisering aanroept of niet te lezen is. Die voert de integratie niet uit, wat de server ook vraagt.

De integratie belt zelf naar Thuiswatts. Er gaat geen poort open en Thuiswatts krijgt geen toegang tot je systeem.

## Installeren

Open in de Thuiswatts-app **Instellingen > Koppelingen**. Daar staan twee knoppen:

- **Installeer via add-on**: voor wie geen HACS heeft. De add-on maakt eerst een back-up, zet de koppeling klaar en herstart je systeem.
- **Installeer via HACS**: voor wie HACS al gebruikt.

Daarna kies je **Inloggen met Thuiswatts**. Je hoeft geen code over te typen.

## Wat er naar Thuiswatts gaat

Bij elke vraag om werk stuurt de integratie een overzicht van:

- elke lamp: naam, aan of uit, helderheid, de kamer, merk en model van het apparaat, en welke integratie het levert;
- de overige apparaten: dezelfde gegevens, plus het soort meting, de eenheid en de soort telling; van een bedienbaar apparaat ook wat het kan (supported_features) en de keuzes en grenzen die de knoppen nodig hebben;
- van een wasmachine of droger: de stand, de eindtijd, de voortgang, het programma als hij dat meldt, en de keuzes van zijn eigen bediening;
- of er een Calex- of Tuya-koppeling is, met het aantal apparaten en de stap van het koppelen (nooit de User Code of een token);
- de versie van deze integratie.

Na een opdracht meldt de integratie of het gelukt is en hoe het apparaat nu staat.

## Uitzetten

- Zet de schakelaar **Thuiswatts op afstand** uit. Dan praat de integratie niet meer met Thuiswatts tot je hem weer aanzet.
- Of verwijder de integratie.
