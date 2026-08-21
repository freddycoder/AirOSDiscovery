# AirOSDiscovery

Outil de terrain qui balaie une plage IPv4, repère les équipements Ubiquiti exécutant **AirOS**
et conserve pour chaque hôte les preuves ayant mené à la détection.

> À n'utiliser que sur des réseaux dont vous avez la responsabilité ou pour lesquels vous
> disposez d'une autorisation explicite.

---

## Installation

### Pour un technicien

1. Téléchargez l'archive de votre plateforme depuis la
   [page des versions](https://github.com/freddycoder/AirOSDiscovery/releases) :
   `AirOSDiscovery-win-x64.zip` sous Windows.
2. Décompressez-la où vous voulez.
3. Double-cliquez sur `AirOSDiscovery.exe`.

Le navigateur s'ouvre seul sur la page de scan. **Aucun runtime .NET à installer** : tout est
contenu dans l'exécutable. Aucun privilège administrateur n'est nécessaire, et l'application
n'écoute que sur `127.0.0.1` — elle n'est pas accessible depuis le réseau.

Pour arrêter l'outil, fermez la fenêtre de console qui l'accompagne.

### Pour développer

Le [SDK .NET 10](https://dotnet.microsoft.com/download) suffit ; aucune dépendance NuGet externe,
tout repose sur la bibliothèque standard. Bootstrap est déjà présent dans `wwwroot/lib/`.

```bash
git clone https://github.com/freddycoder/AirOSDiscovery.git
cd AirOSDiscovery
dotnet run
```

| Profil  | Commande                            | Adresse                             |
| ------- | ----------------------------------- | ----------------------------------- |
| `http`  | `dotnet run`                        | <http://localhost:5123/airos-scan>  |
| `https` | `dotnet run --launch-profile https` | <https://localhost:7184/airos-scan> |

## Utilisation

La plage proposée au démarrage est celle de l'interface réseau du poste ; la liste déroulante
**Sous-réseaux de ce poste** permet d'en choisir une autre. Une plage mal formée est signalée
immédiatement sous le champ, et le nombre d'adresses à interroger est affiché avant de lancer
quoi que ce soit.

Cliquez sur **Démarrer**. Les hôtes s'affichent **au fur et à mesure**, sans attendre la fin du
balayage. **Annuler** interrompt à tout moment : le rapport reste exploitable et porte la mention
« partiel ».

| Paramètre         | Défaut | Rôle                                                     |
| ----------------- | ------ | -------------------------------------------------------- |
| Ping (ms)         | `750`  | Délai d'attente de la réponse ICMP.                       |
| TCP (ms)          | `700`  | Délai d'attente de chaque connexion TCP.                  |
| HTTP (ms)         | `1500` | Délai d'attente de chaque requête HTTP et HTTPS.          |
| Concurrence       | `64`   | Nombre maximal d'hôtes interrogés simultanément.          |
| Découverte (ms)   | `2000` | Durée d'écoute des réponses au protocole Ubiquiti.        |

Au-delà de 4 096 adresses, une confirmation est demandée ; au-delà de 65 536 (`/16`), la plage
est refusée. À titre indicatif, un `/24` complet se balaie en environ cinq secondes.

Le tableau se filtre par **Ayant répondu**, **Reconnus** ou **Tous**, et la zone de recherche
accepte une IP, une MAC, un modèle ou une annotation. Chaque ligne offre **Ouvrir** (l'interface
d'administration de l'équipement, dans un nouvel onglet), **Copier** (l'adresse IP) et
**Détails** (le diagnostic complet).

## Comment se déroule un balayage

1. **Découverte Ubiquiti.** Un datagramme est diffusé sur le port UDP 10001. Les équipements
   Ubiquiti y répondent avec leur adresse MAC, leur nom d'hôte, leur modèle et leur version de
   firmware — sans authentification, et sans dépendre ni de l'ICMP ni de l'interface web. C'est
   le mécanisme employé par l'outil de découverte officiel du constructeur.
2. **Ping**, pour chaque adresse de la plage.
3. **Sonde TCP** sur les ports 80, 443 et 22. Elle sert de test d'atteignabilité, plus fiable que
   l'ICMP, et évite deux délais d'attente HTTP complets sur chaque adresse inoccupée.
4. **Requêtes HTTP et HTTPS**, lorsque le port correspondant est ouvert. Le diagnostic HTTPS est
   retenu en priorité dès qu'il produit un code de statut.
5. **Résolution de l'adresse MAC** des hôtes ayant donné signe de vie, via la table ARP du
   système. Le préfixe OUI identifie le fabricant même quand l'interface web est inaccessible.
6. **Confrontation aux signatures.**

Deux choix volontaires méritent d'être signalés : les **certificats auto-signés sont acceptés**
(c'est la norme sur ces équipements, et TLS 1.0 reste accepté pour les AirOS 5.x) et les
**redirections ne sont pas suivies**, car la redirection est elle-même un indice de détection.

Un équipement découvert **hors** de la plage balayée est ajouté au rapport avec la mention
correspondante : c'est souvent une antenne restée sur son adresse d'usine.

## Signatures recherchées

Un seul indice suffit à reconnaître un produit. Les preuves sont ajoutées au rapport, ce qui
permet de vérifier *pourquoi* un hôte a été retenu plutôt que de faire confiance au verdict.

| Produit           | Signature                                                              |
| ----------------- | ---------------------------------------------------------------------- |
| **AirOS**         | `AIROS_SESSIONID` suivi de 32 caractères hexadécimaux (`Set-Cookie`)    |
| **AirOS**         | Redirection vers `/cookiechecker?uri=/` (`Location`)                    |
| **AirOS**         | Chaîne `AirOS` dans le corps de la réponse                              |
| **AirOS**         | Présence conjointe de `cache_images` et `main_top.png`                  |
| **AirOS**         | Firmware de plateforme AirOS (`XM`, `XW`, `WA`…) via la découverte      |
| **UniFi**         | Chaîne `UniFi`, ou jeton de session `unifises` / `UBIC_AUTH`            |
| **EdgeOS**        | Chaîne `EdgeOS` ou `EdgeMAX`                                            |
| **RouterOS**      | Chaîne `RouterOS` ou `MikroTik`, redirection Webfig, en-tête `Server`   |
| **Cambium**       | Chaîne `Cambium`, `cnPilot` ou `cnMaestro`                              |
| **TP-Link Pharos**| Chaîne `Pharos` ou `TP-LINK`                                            |
| *Fabricant seul*  | Préfixe OUI de la MAC (Ubiquiti, MikroTik, Cambium)                     |

Un produit précis l'emporte toujours sur la simple identification du fabricant : une MAC Ubiquiti
sans autre indice donne « Ubiquiti (modèle indéterminé) », qui devient « AirOS » dès qu'une
signature HTTP le confirme.

## Annotations, historique et exports

Chaque ligne dispose d'un champ **Annotation** (site, poteau, client). L'annotation est indexée
sur l'adresse MAC : elle suit l'équipement d'un balayage à l'autre, même s'il change d'adresse IP.

Chaque balayage est enregistré automatiquement. La page **Historique** liste les cinquante plus
récents, permet d'en rouvrir un et de l'exporter. À la fin d'un balayage, l'outil le compare au
précédent effectué sur la même plage et signale les équipements **apparus**, **disparus**, ceux
dont le **firmware** a changé et ceux qui ont **changé d'adresse IP** — le suivi se faisant par
adresse MAC.

Les rapports et les annotations sont stockés sous `%LOCALAPPDATA%\AirOSDiscovery`
(`scans/*.json` et `annotations.json`). Le chemin est modifiable par la clé `DataDirectory`.

**Exporter CSV** produit un fichier prêt pour un tableur : séparateur point-virgule et marque
d'ordre des octets, pour qu'Excel en configuration française l'ouvre correctement.

**Exporter JSON** produit le rapport complet, y compris les hôtes qui n'ont pas répondu et leurs
diagnostics d'échec — ce qui rend l'export exploitable pour comprendre un balayage décevant.

```json
{
  "ScanId": "20260806-101542-123",
  "Cidr": "192.168.2.0/24",
  "StartedAt": "2026-08-06T10:15:42.1234567-04:00",
  "EndedAt": "2026-08-06T10:15:47.7654321-04:00",
  "Options": { "PingTimeoutMs": 750, "HttpTimeoutMs": 1500, "TcpTimeoutMs": 700, "MaxConcurrency": 64 },
  "Cancelled": false,
  "PlannedHostCount": 254,
  "AppVersion": "1.1.0",
  "DetectedCount": 1,
  "Hosts": [
    {
      "Ip": "192.168.2.20",
      "Ping": { "Attempted": true, "Success": true, "Status": "Success", "RoundtripMs": 2 },
      "Tcp": { "Attempted": true, "OpenPorts": [443], "AnyOpen": true },
      "Http": {
        "Attempted": true,
        "Url": "https://192.168.2.20/",
        "StatusCode": 302,
        "RedirectLocation": "/cookiechecker?uri=/",
        "IsHttps": true
      },
      "Mac": "00:15:6D:AA:BB:CC",
      "Vendor": "Ubiquiti",
      "Hostname": "antenne-toit",
      "Model": "NanoStation M5",
      "Firmware": "v5.6.15",
      "Product": "AirOS",
      "IsAirOS": true,
      "Evidence": [
        "Location redirige vers /cookiechecker?uri=/",
        "Répond au protocole de découverte Ubiquiti (UDP 10001)",
        "Interface exposée en HTTPS uniquement"
      ],
      "Note": "Poteau 12",
      "AdminUrl": "https://192.168.2.20/"
    }
  ]
}
```

## Configuration

Le fichier `appsettings.json`, placé à côté de l'exécutable, fixe les valeurs proposées au
démarrage. Un technicien peut ainsi adapter l'outil à son réseau sans recompiler.

```json
{
  "Server": { "Url": "http://127.0.0.1:5123", "LaunchBrowser": true },
  "Scan": {
    "Cidr": "",
    "PingTimeoutMs": 750, "HttpTimeoutMs": 1500, "TcpTimeoutMs": 700,
    "MaxConcurrency": 64, "DiscoveryTimeoutMs": 2000,
    "UseUbiquitiDiscovery": true, "ResolveMac": true
  }
}
```

`Scan.Cidr` vide laisse l'outil proposer le sous-réseau du poste. `Server.LaunchBrowser` à `false`
empêche l'ouverture automatique du navigateur.

## Limites connues

- **IPv4 uniquement** ; une adresse IPv6 est refusée avec un message explicite.
- Les adresses de réseau et de diffusion sont ignorées, sauf en `/31` (liaison point à point,
  RFC 3021) et en `/32` (hôte unique), où les deux notations désignent des hôtes réels.
- Seuls les **4096 premiers caractères** du corps sont analysés : un marqueur situé plus bas dans
  la page ne déclenche pas de détection.
- La détection repose sur des signatures publiques (inspirées du greffon AirOS de WhatWeb). Un
  équipement dont l'interface a été personnalisée peut passer inaperçu — d'où l'intérêt des deux
  signaux indépendants du HTTP que sont la découverte Ubiquiti et le préfixe OUI.
- La résolution des **adresses MAC** ne fonctionne que sur les sous-réseaux directement connectés :
  au-delà d'un routeur, la table ARP ne contient que celle de la passerelle.
- La **découverte Ubiquiti** est diffusée : elle ne franchit pas les routeurs, et un équipement
  dont l'option a été désactivée n'y répond pas.
- La table OUI n'est pas exhaustive. Une MAC inconnue prive le rapport du nom du fabricant mais
  n'empêche aucune détection HTTP.
- Le balayage s'exécute côté serveur : c'est la machine qui héberge l'application, et non le
  navigateur, qui doit avoir accès au réseau visé.

## Publier une nouvelle version

En local :

```powershell
.\publier.ps1                    # win-x64
.\publier.ps1 -Runtime linux-x64
```

Le script produit l'exécutable autonome et l'archive correspondante sous `publish/`.

Sur GitHub, pousser un tag `v*` déclenche le workflow `release.yml`, qui publie `win-x64` et
`linux-x64` et attache les archives à la release :

```bash
git tag v1.1.0 && git push origin v1.1.0
```

Le rognage (`PublishTrimmed`) est volontairement désactivé : Blazor résout des composants par
réflexion et l'élagage casse le rendu de façon difficile à diagnostiquer.

## Organisation du code

| Chemin                                 | Rôle                                                     |
| -------------------------------------- | -------------------------------------------------------- |
| `Services/AirosScanner.cs`             | Orchestration du balayage et sondes réseau.               |
| `Services/DeviceSignatures.cs`         | Registre déclaratif des signatures de détection.          |
| `Services/UbiquitiDiscovery.cs`        | Protocole de découverte Ubiquiti (UDP 10001).             |
| `Services/MacLookup.cs`                | Résolution ARP de l'adresse MAC.                          |
| `Services/OuiRegistry.cs`              | Correspondance préfixe OUI → fabricant.                   |
| `Services/CidrRange.cs`                | Analyse, validation et énumération d'une plage.           |
| `Services/LocalNetworks.cs`            | Sous-réseaux des interfaces du poste.                     |
| `Services/ScanHistory.cs`              | Enregistrement et relecture des rapports.                 |
| `Services/ScanComparer.cs`             | Comparaison de deux balayages.                            |
| `Services/DeviceNotes.cs`              | Annotations indexées par adresse MAC.                     |
| `Services/CsvExport.cs`                | Export tabulaire.                                         |
| `Models/ScanModels.cs`                 | Rapport, diagnostics, options et valeurs par défaut.       |
| `Components/Pages/AirosScan.razor`     | Page de scan, progression, comparaison, exports.           |
| `Components/Pages/History.razor`       | Historique des balayages.                                  |
| `Components/Shared/HostTable.razor`    | Tableau de résultats, filtres, actions, annotations.       |
| `wwwroot/js/download.js`               | Téléchargement et presse-papiers côté navigateur.          |

Ajouter une signature de détection se fait dans `DeviceSignatures.Rules` : une ligne portant le
produit, la preuve lisible, le poids et le prédicat.
