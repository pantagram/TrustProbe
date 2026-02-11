# TrustProbe

**Outil CLI de detection d'interception reseau et d'audit de securite TLS.**

TrustProbe analyse en profondeur la chaine de confiance TLS, les configurations reseau et les parametres systeme pour detecter les proxys MITM, les CA d'entreprise injectees, les portails captifs, les falsifications DNS et autres anomalies de securite. Zero dependance externe, un seul fichier Python.

---

## Fonctionnalites

- **Inspection TLS** -- Recupere et analyse les certificats SSL/TLS (emetteur, sujet, SAN, fingerprint, cipher, version du protocole)
- **Detection MITM** -- Compare les certificats obtenus par hostname vs IP directe avec SNI pour identifier les interceptions
- **Detection de proxy** -- Detecte les variables d'environnement proxy, les parametres systeme (registre Windows, `networksetup` macOS, `gsettings` Linux)
- **Audit des CA racine** -- Scanne le magasin de certificats local pour identifier les CA suspectes ou d'entreprise
- **Detection VPN** -- Identifie les interfaces VPN actives et verifie l'IP publique
- **Portail captif** -- Detecte les redirections de portail captif
- **Comparaison DNS** -- Compare la resolution DNS locale avec Cloudflare DoH pour detecter les falsifications
- **Inspection GPO** -- (Windows) Analyse les Group Policy Objects liees a la securite
- **Scoring de risque** -- Calcule un niveau de risque global (LOW / MEDIUM / HIGH / CRITICAL) avec justifications
- **Mode forensique** -- Dump complet de la chaine de certificats via `openssl s_client`

## Prerequis

- Python 3.9+
- Aucune dependance externe (standard library uniquement)
- Windows, macOS ou Linux

## Installation

Aucune installation requise. Clonez le depot et executez directement :

```bash
git clone <repo-url>
cd TrustProbe
python secure_inspect.py
```

## Utilisation

```bash
# Scan des cibles par defaut (chatgpt.com, mail.google.com, github.com, etc.)
python secure_inspect.py

# Scan de cibles specifiques
python secure_inspect.py chatgpt.com github.com claude.ai

# Scan depuis un fichier (un hostname par ligne)
python secure_inspect.py --file targets.txt

# Sortie JSON
python secure_inspect.py --json

# Analyse forensique complete avec comparaison DNS externe
python secure_inspect.py --compare-external --forensic --verbose

# Timeout personnalise (defaut : 8s)
python secure_inspect.py --timeout 15
```

### Options

| Option | Description |
|---|---|
| `targets` | Hostnames a inspecter (separes par des espaces) |
| `--file, -f` | Fichier contenant un hostname par ligne |
| `--json` | Sortie au format JSON |
| `--verbose, -v` | Active les logs de debug sur stderr |
| `--compare-external` | Compare le DNS local avec Cloudflare DoH |
| `--forensic` | Dump etendu de la chaine de certificats |
| `--timeout` | Timeout reseau en secondes (defaut : 8) |

## Niveaux de risque

| Detection | Niveau |
|---|---|
| CA MITM d'entreprise dans l'emetteur | CRITICAL |
| Portail captif detecte | CRITICAL |
| CA inconnue / non publique | HIGH |
| TLS < 1.2 | HIGH |
| Erreur de certificat | HIGH |
| Incoherence IP / certificat | HIGH |
| CA suspectes dans le magasin local | HIGH |
| Ecart DNS local vs DoH | HIGH |
| TLS 1.2 (vs 1.3 attendu) | MEDIUM |
| Proxy detecte (env / systeme) | MEDIUM |
| GPO de securite actives | MEDIUM |
| Interface VPN detectee | LOW |

## Sortie

**Mode texte** (par defaut) -- rapport colore dans le terminal avec indicateurs de risque par cible et resume global de l'environnement.

**Mode JSON** (`--json`) -- structure complete avec timestamp, plateforme, checks globaux (proxy, CA, VPN, GPO, captive portal) et rapports par cible.

## Compatibilite plateforme

| Fonctionnalite | Windows | macOS | Linux |
|---|---|---|---|
| Inspection TLS | oui | oui | oui |
| Detection proxy | Registre + netsh | networksetup | gsettings + /etc/environment |
| Audit CA racine | certutil / PowerShell | security (Keychain) | /etc/ssl/certs, /etc/pki |
| Detection VPN | ipconfig | ifconfig | ip link |
| Inspection GPO | gpresult /R | -- | -- |

## Licence

Projet interne.
