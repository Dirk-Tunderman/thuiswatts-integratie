# Thuiswatts installatie

Deze add-on zet de Thuiswatts-koppeling op je systeem. Je opent hem met de knop **Installeer** in de Thuiswatts-app.

Als je hem start, kijkt hij eerst of de koppeling er al in deze versie staat:

- **Staat hij er al:** hij doet niets. Geen back-up en geen herstart.
- **Staat hij er niet, of in een oudere versie:**
  1. Hij maakt een back-up van je instellingen, met de naam "Voor Thuiswatts". Lukt dat niet, dan stopt hij en verandert hij niets.
  2. Hij zet de Thuiswatts-koppeling in je instellingenmap. Een oudere versie vervangt hij.
  3. Hij herstart je systeem, één keer per versie.

Daarna stopt hij, en zet hij "Bij opstarten starten" zelf uit, zodat niets hem opnieuw start. Kies dan in de Thuiswatts-app **Koppel**.

Is Home Assistant na de herstart klaar (de pagina Koppel antwoordt), dan meldt de add-on dat één keer aan Thuiswatts. In die melding staat alleen het versienummer: geen huis, geen sleutel en niets van je systeem. Zo zet de app Koppel pas klaar als Home Assistant echt klaar is, en krijg je geen foutpagina.
