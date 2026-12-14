# Changelog

Toutes les modifications notables de LenScout sont documentées ici (EN/FR).
All notable changes to LenScout are documented here (EN/FR).

Le format suit [Keep a Changelog](https://keepachangelog.com/), avec une section
`### English` et `### Français` par version. SemVer.

## [0.2.11] - 2026-12-14

### English

- **New: the NVR view now handles Dahua and Uniview recorders, and any other brand through ONVIF.** The brand is detected automatically when you add or open a recorder and is remembered. These three paths were written from the manufacturers' documentation and have not yet been tried on real hardware; the view says so next to the brand.
- **New: a "Test" button** on each NVR of the account sheet shows the brand, the model and one image, with very few requests, before you open the mosaic.
- Every brand gets the same care as Hikvision: one request at a time on a single connection, automatic pause when the recorder stops answering, and everything stops at the first refused password.
- **Fixed:** a login that is accepted but has no right to a channel's image no longer sends a refused request at every opening.

### Français

- **Nouveau : la vue NVR gère les enregistreurs Dahua et Uniview, et toute autre marque par ONVIF.** La marque est détectée automatiquement à l'ajout ou à l'ouverture d'un enregistreur, puis retenue. Ces trois chemins ont été écrits d'après la documentation des fabricants et n'ont pas encore été essayés sur du vrai matériel ; la vue le signale à côté de la marque.
- **Nouveau : un bouton « Tester »** sur chaque NVR de la fiche du compte affiche la marque, le modèle et une image, avec très peu de requêtes, avant d'ouvrir la mosaïque.
- Toutes les marques sont ménagées comme Hikvision : une requête à la fois sur une seule connexion, pause automatique quand l'enregistreur ne répond plus, et arrêt au premier mot de passe refusé.
- **Corrigé :** un identifiant accepté mais sans droit sur l'image d'un canal n'envoie plus une demande refusée à chaque ouverture.

## [0.2.10] - 2026-12-14

### English

- **New: when a recorder cannot produce a still image for a channel, LenScout takes it straight from the camera.** Some recent cameras recorded on their sub stream make the recorder answer "Device Error". LenScout then reads the camera address from the recorder and fetches the image from the camera with the account credentials; the thumbnail is marked "direct". This only works where your computer can reach the cameras (on site). Hikvision and Axis cameras.
- The direct path is as careful as the rest: one request at a time per camera, it stops at the first refused password, and an unreachable camera does not slow the others.
- A channel without image now reads "No image", and its name is no longer squeezed.

### Français

- **Nouveau : quand l'enregistreur ne sait pas fournir d'image fixe pour un canal, LenScout la prend directement sur la caméra.** Certaines caméras récentes enregistrées sur leur flux secondaire font répondre « Device Error » à l'enregistreur. LenScout lit alors l'adresse de la caméra dans l'enregistreur et prend l'image sur la caméra avec les identifiants du compte ; la vignette porte la mention « direct ». Cela ne marche que là où votre poste voit les caméras (sur place). Caméras Hikvision et Axis.
- Ce chemin direct est aussi prudent que le reste : une demande à la fois par caméra, arrêt au premier mot de passe refusé, et une caméra injoignable ne ralentit pas les autres.
- Un canal sans image affiche maintenant « Pas d'image », et son nom n'est plus écrasé.

## [0.2.9] - 2026-12-13

### English

- **Fixed: the NVR view no longer overloads the recorder.** On an old recorder the mosaic could saturate its web server after a few seconds. LenScout now asks for one image at a time on a single kept-alive connection (about 7 times fewer requests, no new connection per image), and the enlarged camera refreshes once a second.
- **New: automatic pause.** If the recorder stops answering, LenScout stops all requests for 30 seconds, then makes a single attempt, and waits longer if it fails again. Thumbnails keep their last image meanwhile.
- **Fixed: cameras recorded on their sub stream now show an image** (the main stream is tried first, then the sub stream).
- **Fixed: a channel is shown offline only when the recorder says so**; a channel whose image cannot be fetched is marked "Image unavailable".
- Security updates of dependencies.

### Français

- **Corrigé : la vue NVR ne surcharge plus l'enregistreur.** Sur un vieil enregistreur, la mosaïque pouvait saturer son serveur web au bout de quelques secondes. LenScout demande maintenant une image à la fois sur une seule connexion gardée ouverte (environ 7 fois moins de requêtes, plus de nouvelle connexion par image), et la caméra agrandie se rafraîchit une fois par seconde.
- **Nouveau : pause automatique.** Si l'enregistreur ne répond plus, LenScout arrête toutes les requêtes pendant 30 secondes, puis fait un seul essai, et attend plus longtemps en cas de nouvel échec. Les vignettes gardent leur dernière image entre-temps.
- **Corrigé : les caméras enregistrées sur leur flux secondaire affichent une image** (le flux principal est essayé d'abord, puis le secondaire).
- **Corrigé : un canal n'est montré hors ligne que si l'enregistreur le dit** ; un canal dont l'image ne peut pas être obtenue est marqué « Image impossible ».
- Mises à jour de sécurité des dépendances.

## [0.2.8] - 2026-12-13

### English

- **New: view a recorder's cameras from LenScout.** Add a Hikvision NVR to an account (address, login, password) under a new "NVR" section of the account sheet, then open Framing > NVR to see a mosaic of its channels with their name and state; click a camera to enlarge it. Works on old recorders that no longer open in a browser.
- The view is read-only and gentle on the recorder: slow refresh on the mosaic, faster on the enlarged camera, and everything stops when you leave the screen.
- A device recognised as a recorder in Network and Site now offers "View cameras".

### Français

- **Nouveau : voir les caméras d'un enregistreur depuis LenScout.** Ajoutez un NVR Hikvision à un compte (adresse, identifiant, mot de passe) dans la nouvelle section « NVR » de la fiche du compte, puis ouvrez Cadrage > NVR pour voir la mosaïque de ses canaux avec leur nom et leur état ; un clic agrandit une caméra. Fonctionne sur les vieux enregistreurs qui ne s'ouvrent plus dans un navigateur.
- La vue est en lecture seule et ménage l'enregistreur : rafraîchissement lent en mosaïque, plus rapide sur la caméra agrandie, et tout s'arrête quand on quitte l'écran.
- Un appareil reconnu comme enregistreur dans Réseau et Site propose « Voir les caméras ».

## [0.2.7] - 2026-11-20

### English

- **New "Reset & rescan" button on the Site tab**: clears the account's whole surveyed inventory in one click (instead of forgetting each device by hand), then relaunches a survey. Two-click confirmation; manual IP reservations are kept.

### Français

- **Nouveau bouton « Repartir à zéro » dans l'onglet Site** : vide d'un coup tout l'inventaire relevé du compte (au lieu d'oublier chaque appareil à la main), puis relance un relevé. Confirmation en deux clics ; les réservations d'IP manuelles sont conservées.

## [0.2.6] - 2026-11-19

### English

- **Fixed: a camera plugged in directly on 169.254 is now read** (serial, firmware, state) through a temporary address.
- **Fixed: scanning and applying an account work on an interface without an IP address.**
- **Fixed: "Ping is not possible" no longer shows after a temporary refusal.**
- **Fixed: the Rescan button no longer slides under the tabs when the search is empty.**

### Français

- **Corrigé : une caméra branchée en direct en 169.254 est lue** (série, firmware, état) via une adresse temporaire.
- **Corrigé : scan et pose d'un compte fonctionnent sur une interface sans adresse IP.**
- **Corrigé : « Ping impossible » ne s'affiche plus après un refus passager.**
- **Corrigé : le bouton Rescan ne glisse plus sous les onglets quand la recherche est vide.**

## [0.2.5] - 2026-11-17

### English

- **Excel export of operations**: once an operation is done, Export saves a formatted .xlsx: OK / KO with details, "Change in NVR" (Yes / No, listed first), old and new IP, brand, model, MAC, serial, plus a summary sheet. Filterable table, coloured rows. No password is written.
- **Settings: check for updates** next to the version, with Install when a new version is out.

### Français

- **Export Excel des opérations** : une fois l'opération terminée, Exporter enregistre un .xlsx mis en forme : OK / KO avec le détail, « À changer dans le NVR » (Oui / Non, en tête), ancienne et nouvelle IP, marque, modèle, MAC, n° de série, et une feuille de synthèse. Tableau filtrable, lignes colorées. Aucun mot de passe n'est écrit.
- **Réglages : rechercher une mise à jour** à côté de la version, avec Installer quand une version est sortie.

## [0.2.4] - 2026-11-17

### English

- **Fixed: free IP search when the network card already has an address in the account's network.** LenScout no longer asks to switch to the account and scans right away.
- **Fixed: free IP search in Operations** never started.

### Français

- **Corrigé : recherche d'IP libres quand la carte a déjà une adresse dans le réseau du compte.** LenScout ne demande plus de basculer sur le compte et balaie directement.
- **Corrigé : la recherche d'IP libres dans Opérations** ne démarrait jamais.

## [0.2.3] - 2026-11-17

### English

- **New Site tab**: pick a client to see its whole network: occupancy bar, surveyed devices listed in the page, known cameras. A click on a camera opens it in Framing. The account sheet keeps only its settings, with a "View site" button.
- **Free and reserved IPs**: the Site tab lists every free address of the account's network. An address can be reserved, with an optional label, for a camera set up behind a switch that is not configured yet. A reserved address is taken everywhere: network bar, free IP search, address sheets. The reservation goes away by itself once the device shows up in a survey.
- **Devices unseen for six months free their address**: they stay in the list, dimmed, and can still be forgotten.

### Français

- **Nouvel onglet Site** : on choisit le client et on voit tout son réseau : barre d'occupation, appareils relevés listés dans la page, caméras connues. Un clic sur une caméra l'ouvre dans le Cadrage. La fiche du compte ne garde que ses réglages, avec un bouton « Voir le site ».
- **IP libres et réservées** : l'onglet Site liste toutes les adresses libres du réseau du compte. Une adresse se réserve, avec un libellé facultatif, pour une caméra configurée derrière un switch qui ne l'est pas encore. Une adresse réservée est prise partout : barre du réseau, recherche d'IP libres, feuilles d'adresses. La réservation saute d'elle-même dès que l'appareil apparaît dans un relevé.
- **Un appareil absent des relevés depuis six mois libère son adresse** : il reste dans la liste, atténué, et « Oublier » reste possible.

## [0.2.2] - 2026-11-17

### English

- **Fixed: Framing on older Hikvision cameras.** Firmwares without an HTTP stream (e.g. V5.3) now show still images about three times a second, instead of a misleading "Authentication denied".
- **Fixed: Framing no longer retries after a refused password.** The retries could lock a Hikvision camera for 30 minutes, the right password included.
- **Fixed: the survey colours the cameras it recognises in green** in the network bar, with their count in the legend.
- **Fixed (Windows): MAC addresses and vendors are read again** when the account's address is added on top of the network card's own.

### Français

- **Corrigé : le Cadrage sur les anciennes Hikvision.** Les firmwares sans flux HTTP (ex. V5.3) affichent des images fixes, environ trois par seconde, au lieu d'un « Authentification refusée » trompeur.
- **Corrigé : le Cadrage ne réessaie plus après un mot de passe refusé.** Ces essais pouvaient verrouiller une Hikvision 30 min, bon mot de passe compris.
- **Corrigé : le relevé met en vert les caméras qu'il reconnaît** dans la barre du réseau, avec leur nombre dans la légende.
- **Corrigé (Windows) : les adresses MAC et les constructeurs sont de nouveau lus** quand l'adresse du compte est ajoutée en plus de celle de la carte réseau.

## [0.2.1] - 2026-11-16

### English

- **Operations — Login test**: tries the chosen account on the checked cameras, read-only, and lists OK, denied, unreachable, not activated or another device. A camera refused twice in 30 minutes is not tried again. CSV export.
- **Accounts — Survey**: lists every device on the account's network (type, vendor, name), keeps it until forgotten, counts it as taken in the network bar and in the address sheets, and suggests a wider mask above 80 % use. CSV export.
- **Fixed: the IP sheets no longer suggest free addresses from another network.** When the chosen account is not the one set on this computer, the sheet says so and offers to switch to it.
- **Fixed: Framing offers to switch to the account's network** when the camera is outside this computer's network.

### Français

- **Opérations — Test de login** : essaie le compte choisi sur les caméras cochées, en lecture seule, et liste OK, refusé, injoignable, non activée ou autre appareil. Une caméra refusée deux fois en 30 min n'est plus essayée. Export CSV.
- **Comptes — Relever** : liste les appareils du réseau du compte (type, constructeur, nom), les garde jusqu'à « Oublier », les compte pris dans la barre du réseau et les feuilles d'adresses, et propose un masque plus large au-delà de 80 % d'occupation. Export CSV.
- **Corrigé : les feuilles IP ne proposent plus d'adresses libres d'un autre réseau.** Si le compte choisi n'est pas celui posé sur ce PC, la feuille le dit et propose de passer dessus.
- **Corrigé : le Cadrage propose de passer sur le réseau du compte** quand la caméra est hors du réseau de ce PC.

## [0.2.0] - 2026-11-16

### English

- **Accounts**: passwords live only in the app's accounts file; the system keychain is no longer used. Accounts saved by the very first builds open without their password: type it again once.
- **Signed macOS builds**: the macOS app and installer are signed and notarised, and update themselves like on Windows and Linux.

### Français

- **Comptes** : les mots de passe ne sont plus que dans le fichier des comptes de l'app ; le trousseau du système n'est plus utilisé. Les comptes enregistrés par les toutes premières versions s'ouvrent sans leur mot de passe : ressaisissez-le une fois.
- **Versions macOS signées** : l'app et l'installeur macOS sont signés et notarisés, et se mettent à jour comme sous Windows et Linux.

## [0.1.0] - 2026-11-15

### English

- **First release of LenScout** — a desktop app (Tauri) to discover and configure network cameras on an installation site.
- **Four tabs: Network, Framing, Accounts, Operations**, with the list of active interfaces and French / English / Spanish.
- **Operations**: keep IPs, renumber, set time or change credentials (Axis) on every checked camera, with a before / after preview that flags conflicts, confirmation, camera-by-camera apply with Stop, and a report.
- **Axis — full support**: discovery (layer-2 + routed scan + mDNS/WSD), activation, IP configuration (DHCP / static), credentials, time / NTP, and framing (multi-sensor views, zoom, focus).
- **Hikvision / LTS**: SADP discovery and ISAPI identification; recognised on a routed scan, with LTS told apart from Hikvision. Activation and IP change over SADP are not yet enabled (no reliable public source for the SADP password encoding).
- **Accounts**: optional PC IP (with prefix), network and gateway; stored and carried by export / import. A chosen account adds its PC IP to the interface and rescans.
- **Automatic updates**: the installer is downloaded from the project's GitHub releases and launched only if its minisign signature is valid and its version is newer.

### Français

- **Première version de LenScout** — une application de bureau (Tauri) pour découvrir et configurer les caméras réseau sur un site d'installation.
- **Quatre onglets : Réseau, Cadrage, Comptes, Opérations**, avec la liste des interfaces actives et le français / anglais / espagnol.
- **Opérations** : garder les IP, renuméroter, régler l’heure ou changer les identifiants (Axis) sur toutes les caméras cochées, avec un aperçu avant / après qui signale les conflits, une confirmation, une application caméra par caméra avec Arrêter, et un rapport.
- **Axis — prise en charge complète** : découverte (couche 2 + balayage routé + mDNS/WSD), activation, configuration IP (DHCP / fixe), identifiants, heure / NTP, et cadrage (vues multicapteur, zoom, mise au point).
- **Hikvision / LTS** : découverte SADP et identification ISAPI ; reconnues au balayage routé, LTS distinguée de Hikvision. L'activation et le changement d'IP par SADP ne sont pas encore activés (pas de source publique fiable pour le chiffrement du mot de passe SADP).
- **Comptes** : IP du PC facultative (avec préfixe), réseau et passerelle ; conservés et transportés par l'export / import. Choisir un compte ajoute son IP PC à l'interface et relance le balayage.
- **Mises à jour automatiques** : l'installeur est téléchargé depuis les releases GitHub du projet et lancé seulement si sa signature minisign est valide et sa version plus récente.
