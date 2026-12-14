# Thuiswatts

Deze integratie verbindt je eigen huis met de Thuiswatts-app.

## Wat het doet

- **Lampen op afstand.** De Thuiswatts-app kan je lampen aan- en uitzetten en dimmen.
- **Wasmachine en droger.** De app ziet wat hij doet, hoe lang hij nog bezig is en wanneer hij klaar is. Op jouw verzoek kan de app hem starten, pauzeren of stoppen. Meer niet: geen programma, temperatuur of centrifuge.
- **De rest alleen zien.** Schakelaars, mediaspelers, stofzuigers, klimaat, zonwering, ventilatoren en meters voor stroom, energie, batterij, temperatuur en vochtigheid zie je in de app. Bedienen kan daar niet.
- **Nooit sloten, alarm of camera's.** Die stuurt de integratie niet door en voert ze niet uit, wat de server ook vraagt.

De integratie belt zelf naar Thuiswatts. Er gaat geen poort open en Thuiswatts krijgt geen toegang tot je systeem.

## Installeren

Open in de Thuiswatts-app **Instellingen > Koppelingen**. Daar staan twee knoppen:

- **Installeer via add-on**: voor wie geen HACS heeft. De add-on maakt eerst een back-up, zet de koppeling klaar en herstart je systeem.
- **Installeer via HACS**: voor wie HACS al gebruikt.

Daarna kies je **Inloggen met Thuiswatts**. Je hoeft geen code over te typen.

## Wat er naar Thuiswatts gaat

Bij elke vraag om werk stuurt de integratie een overzicht van:

- elke lamp: naam, aan of uit, helderheid, de kamer, merk en model van het apparaat, en welke integratie het levert;
- de apparaten die je alleen ziet (zie boven): dezelfde gegevens, plus het soort meting, de eenheid en de soort telling;
- van een wasmachine of droger: de stand, de eindtijd, de voortgang, het programma als hij dat meldt, en de keuzes van zijn eigen bediening;
- de versie van deze integratie.

Na een opdracht meldt de integratie of het gelukt is en hoe de lamp nu staat.

## Uitzetten

- Zet de schakelaar **Thuiswatts op afstand** uit. Dan praat de integratie niet meer met Thuiswatts tot je hem weer aanzet.
- Of verwijder de integratie.
