# AirOSDiscovery

Application web Blazor Server qui balaie une plage IPv4 et repère les équipements
Ubiquiti exécutant **AirOS**, en conservant pour chaque hôte les preuves ayant mené
à la détection.

> À n'utiliser que sur des réseaux dont vous avez la responsabilité ou pour lesquels
> vous disposez d'une autorisation explicite.

---

## Prérequis

- [SDK .NET 10](https://dotnet.microsoft.com/download) ou plus récent.

Aucune dépendance NuGet externe : l'outil s'appuie uniquement sur la bibliothèque
standard (`Ping`, `HttpClient`). Bootstrap est déjà inclus dans `wwwroot/lib/`.

## Démarrage rapide

```bash
git clone https://github.com/freddycoder/AirOSDiscovery.git
cd AirOSDiscovery
dotnet run
```

Le navigateur s'ouvre directement sur la page de scan :

| Profil  | Commande                             | Adresse                             |
| ------- | ------------------------------------ | ----------------------------------- |
| `http`  | `dotnet run`                         | <http://localhost:5123/airos-scan>  |
| `https` | `dotnet run --launch-profile https`  | <https://localhost:7184/airos-scan> |

## Utilisation

Renseignez la plage à balayer, ajustez au besoin les paramètres, puis cliquez sur
**Démarrer**. Une barre de progression affiche l'avancement et l'adresse en cours ;
**Annuler** interrompt le balayage à tout moment.

| Paramètre           | Défaut           | Rôle                                                        |
| ------------------- | ---------------- | ----------------------------------------------------------- |
| CIDR                | `192.168.2.0/24` | Plage IPv4 à balayer.                                        |
| Ping timeout (ms)   | `750`            | Délai d'attente de la réponse ICMP.                          |
| HTTP timeout (ms)   | `1500`           | Délai d'attente de chaque requête HTTP et HTTPS.             |
| Concurrence         | `64`             | Nombre maximal d'hôtes interrogés simultanément.             |

Sur un `/24`, augmenter la concurrence accélère nettement le balayage ; la réduire
limite la charge sur le réseau et sur les équipements interrogés.

## Comment se déroule un scan

Pour chaque adresse de la plage, l'outil :

1. envoie un **ping** ;
2. interroge **à la fois** le port HTTP (80) et le port HTTPS (443), quel que soit le
   résultat du ping — certains équipements AirOS ignorent l'ICMP tout en exposant leur
   interface web ;
3. retient en priorité le diagnostic HTTPS lorsqu'il a produit un code de statut ;
4. confronte la réponse aux signatures de détection.

Deux choix volontaires méritent d'être signalés : les **certificats auto-signés sont
acceptés** (c'est la norme sur ces équipements) et les **redirections ne sont pas
suivies**, car la redirection est elle-même un indice de détection.

## Signatures recherchées

Un seul de ces indices suffit à marquer l'hôte comme AirOS :

| Signature                                                        | Où                    |
| ---------------------------------------------------------------- | --------------------- |
| `AIROS_SESSIONID` suivi de 32 caractères hexadécimaux             | En-tête `Set-Cookie`  |
| Redirection vers `/cookiechecker?uri=/`                           | En-tête `Location`    |
| Chaîne `AirOS`                                                    | Corps de la réponse   |
| Présence conjointe de `cache_images` et `main_top.png`            | Corps de la réponse   |

Chaque signature reconnue ajoute une preuve lisible au rapport, ce qui permet de
vérifier *pourquoi* un hôte a été retenu plutôt que de faire confiance au verdict.

## Résultats et export

Le tableau liste les hôtes triés par adresse IP : état du ping, code HTTP, verdict
AirOS et preuves. **Détails** déplie le diagnostic complet d'un hôte (en-têtes,
redirection, extrait du corps, temps de réponse, exceptions éventuelles).

**Exporter JSON** télécharge le rapport complet :

```json
{
  "ScanId": "2026-08-06T10:15:42.1234567-04:00",
  "Cidr": "192.168.2.0/24",
  "StartedAt": "2026-08-06T10:15:42.1234567-04:00",
  "EndedAt": "2026-08-06T10:16:03.7654321-04:00",
  "Options": {
    "PingTimeoutMs": 750,
    "HttpTimeoutMs": 1500,
    "MaxConcurrency": 64,
    "BodySnippetMaxChars": 4096
  },
  "Hosts": [
    {
      "Ip": "192.168.2.20",
      "Ping": { "Attempted": true, "Success": true, "Status": "Success", "RoundtripMs": 2 },
      "Http": {
        "Attempted": true,
        "Url": "https://192.168.2.20/",
        "StatusCode": 302,
        "RedirectLocation": "/cookiechecker?uri=/",
        "IsHttps": true
      },
      "IsAirOS": true,
      "Evidence": [
        "Location redirige vers /cookiechecker?uri=/",
        "Interface exposée en HTTPS uniquement"
      ]
    }
  ]
}
```

Le rapport contient **tous** les hôtes balayés, y compris ceux qui n'ont pas répondu :
les diagnostics d'échec (type et message d'exception) sont conservés, ce qui rend un
export exploitable pour diagnostiquer un balayage qui ne donne pas les résultats attendus.

## Limites connues

- **IPv4 uniquement** ; une adresse IPv6 lève une exception.
- Les adresses de réseau (`.0`) et de diffusion (`.255` sur un `/24`) sont ignorées.
  Un préfixe `/31` ou `/32` ne produit donc aucun hôte à balayer.
- Seuls les **4096 premiers caractères** du corps sont analysés : un marqueur situé plus
  bas dans la page ne déclenche pas de détection.
- La détection repose sur des signatures publiques (inspirées du greffon AirOS de
  WhatWeb). Un équipement dont l'interface a été personnalisée peut passer inaperçu.
- Le balayage s'exécute côté serveur : c'est la machine qui héberge l'application, et
  non le navigateur, qui doit avoir accès au réseau visé.

## Organisation du code

| Chemin                              | Rôle                                                        |
| ----------------------------------- | ----------------------------------------------------------- |
| `Services/AirosScanner.cs`          | Balayage, sondes réseau et détection.                        |
| `Services/IAirosScanner.cs`         | Contrat du service, injecté dans la page.                    |
| `Models/ScanModels.cs`              | Rapport, diagnostics ping et HTTP, options.                  |
| `Components/Pages/AirosScan.razor`  | Interface de scan, progression, export.                      |
| `Components/Pages/Home.razor`       | Page d'accueil et présentation de l'outil.                   |
| `wwwroot/js/download.js`            | Téléchargement du JSON côté navigateur.                      |

Ajouter une signature de détection se fait dans `DetectAirOS` : la vérification et la
preuve correspondante vont de pair.
