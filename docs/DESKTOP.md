# SecureConnect Enterprise

Application de messagerie Windows pour un espace d’entreprise. Le client PySide6 affiche la connexion par e-mail en thème clair. L’inscription, la vérification de l’adresse et la récupération du mot de passe utilisent HTTPS. Une fois l’adresse vérifiée et l’adhésion approuvée, le client ouvre la messagerie et se connecte au relais WSS avec une preuve cryptographique de possession de sa clé privée.

## Démarrage sous Windows

Prérequis. Python 3.13 x64 et PowerShell. Exécuter les commandes depuis la racine du projet.

```powershell
.\setup.bat
Copy-Item .env.example .env  # Une fois, si .env n’existe pas
notepad .env
```

Compléter la configuration SMTP avant de créer les comptes. Le script prépare l’environnement Python et crée les certificats locaux si nécessaire.

Dans deux fenêtres PowerShell distinctes, démarrer le serveur et le client.

```powershell
.\.venv\Scripts\python.exe run_server.py enterprise --host 127.0.0.1
```

```powershell
.\.venv\Scripts\python.exe run_client.py
```

`start_server.bat` et `start_client.bat` fournissent les mêmes points d’entrée. Après configuration, `start_secureconnect.bat` lance le relais local en arrière-plan et ouvre le client. Le relais Enterprise écoute par défaut sur HTTPS `8443` et WSS `8865`. La base `server-data\enterprise.sqlite3` est distincte de celle du relais précédent. Les comptes historiques sont conservés dans leur base d’origine. Leur migration vers une identité par e-mail reste à définir.

## SMTP et navigateur

`Send` dans la messagerie et l’envoi des e-mails sont des opérations distinctes. Pour la vérification et la récupération du mot de passe, le serveur doit avoir accès à un vrai fournisseur SMTP. Il annonce que le message a été envoyé uniquement après son acceptation par le serveur SMTP. L’acceptation SMTP ne garantit pas que le message arrive dans la boîte de réception.

Exemple Gmail dans `.env` sur le serveur uniquement.

```dotenv
SMTP_HOST=smtp.gmail.com
SMTP_PORT=465
SMTP_USERNAME=votre-compte@gmail.com
SMTP_PASSWORD=votre-mot-de-passe-application
SMTP_FROM_EMAIL=votre-compte@gmail.com
PUBLIC_BASE_URL=https://localhost:8443
SUPPORT_EMAIL=support@votre-organisation.example
```

Activer la validation en deux étapes sur le compte Gmail d’envoi, créer un mot de passe d’application et l’utiliser dans `.env`. Certaines politiques de compte peuvent désactiver cette possibilité. Gmail accepte également le port `587` avec STARTTLS. Le code impose TLS avant l’authentification SMTP et vérifie le certificat SMTP. Redémarrer le serveur après modification de `.env`. [Guide Gmail SMTP](https://developers.google.com/workspace/gmail/imap/imap-smtp), [Mots de passe d’application Google](https://support.google.com/accounts/answer/185833)

Pour un test local, `https://localhost:8443` fonctionne si le navigateur est ouvert sur le PC serveur et fait confiance à `server-data\tls\ca.pem`. Sur Windows, l’opérateur peut ajouter le **certificat CA public** au magasin Racines de confiance de l’utilisateur de test et le retirer à la fin du test. Valider son empreinte avant l’import. Pour les employés et les téléphones, utiliser une URL HTTPS accessible depuis leurs appareils, avec un certificat déjà approuvé par les navigateurs ou distribué par l’équipe informatique. Le lien reçu contient `PUBLIC_BASE_URL` et exige une confirmation dans le navigateur. La messagerie interroge le statut automatiquement.

Si `.env` est absent ou incomplet, la création conserve le compte non vérifié et l’écran **Check your email** indique que SMTP reste à configurer. Après configuration, utiliser **Resend verification email**. La durée d’un lien est de 30 minutes. Un renvoi invalide le lien précédent et impose une pause d’une minute après un envoi réussi.

## Créer et vérifier deux comptes

1. Ouvrir deux clients avec des répertoires indépendants.

   ```powershell
   .\.venv\Scripts\python.exe run_client.py --data-dir .\build\profile-alice
   ```

   ```powershell
   .\.venv\Scripts\python.exe run_client.py --data-dir .\build\profile-bob
   ```

2. Dans chaque client, choisir **Create account** et saisir le nom complet, une adresse que vous pouvez consulter, puis le mot de passe et sa confirmation. Les adresses personnelles et professionnelles suivent le même parcours.
3. Ouvrir chaque e-mail, puis confirmer sur la page HTTPS. Le client doit afficher **Email successfully verified**. Tant que l’opérateur n’a pas validé l’adhésion, le compte reste en attente.
4. Sur le serveur, approuver les deux comptes. Utiliser `--administrator` une fois pour attribuer le premier rôle administrateur depuis la console de confiance de l’opérateur.

   ```powershell
   .\.venv\Scripts\python.exe run_server.py approve 'alice@votre-domaine.example' --administrator
   .\.venv\Scripts\python.exe run_server.py approve 'bob@votre-domaine.example'
   ```

5. Cliquer **Continue to sign in** et s’authentifier. **Remember me** conserve l’adresse e-mail sur ce profil Windows. Le mot de passe n’est pas enregistré.
6. Dans chaque client, ouvrir **Profile**, copier l’empreinte et l’échanger via un canal de confiance. Sélectionner le collègue et utiliser **Verify identity**. Échanger un message. Le bouton **Share files** ouvre le choix des pièces jointes. Pour créer un groupe, sélectionner des collègues déjà vérifiés dans **New group**.

## Déploiement Wi-Fi

La configuration est distribuée par l’opérateur, séparément des formulaires de connexion. `deployment.example.json` montre les trois paramètres nécessaires. Sur une machine cliente, indiquer le profil avec `--deployment chemin\deployment.json` ou le placer sous le nom `deployment.json` dans le dossier depuis lequel le client démarre.

```powershell
# Sur le serveur. Remplacer l’IP par l’adresse Wi-Fi du relais.
$RelayIp = '192.168.1.20'
.\.venv\Scripts\python.exe run_server.py init --host $RelayIp --tls-dir server-data\lan-tls
.\.venv\Scripts\python.exe run_server.py enterprise --host 0.0.0.0 --tls-dir server-data\lan-tls
```

Adapter `api` à `https://192.168.1.20:8443`, `relay` à `wss://192.168.1.20:8865/`, et `ca` au chemin du fichier public `ca.pem` relatif au profil JSON. Le nom ou l’IP doit être couvert par le certificat. Fournir le CA public par un canal de confiance et conserver `server-key.pem` sur le serveur. Pour une URL HTTPS publique avec son propre certificat, le relais prend `--https-cert` et `--https-key`. Le pare-feu du serveur doit autoriser TCP `8443` et `8865` depuis le sous-réseau privé autorisé. Pour vérifier la connectivité depuis le second PC, exécuter `Test-NetConnection 192.168.1.20 -Port 8443` et, séparément, le même test sur `8865`.

## Fonctionnement et sécurité

```mermaid
flowchart LR
    A[Desktop Alice] -->|HTTPS et WSS| R[Relais Python]
    B[Desktop Bob] -->|HTTPS et WSS| R
    R --> D[(SQLite comptes, jetons hachés et enveloppes chiffrées)]
    R -->|SMTP TLS| M[Service de messagerie]
    M --> U[Navigateur de l’employé]
    U -->|Confirmation HTTPS| R
```

```mermaid
sequenceDiagram
  participant C as Client
  participant R as Relais
  participant E as SMTP et navigateur
  C->>C: Génère RSA-3072 et protège la clé par DPAPI
  C->>R: Inscription HTTPS avec la clé publique
  R->>E: Adresse du lien avec jeton temporaire
  E->>R: Confirmation HTTPS à usage unique
  C->>R: Lit le statut de vérification
  Note over R: Vérification de l’adresse et approbation d’entreprise requises
  C->>R: Mot de passe HTTPS, puis preuve RSA-PSS sur WSS
  R-->>C: Session révocable
```

- **Identité et mots de passe.** Le relais stocke les vérificateurs Argon2id, avec un sel aléatoire par hachage. Il ne conserve que l’empreinte des jetons aléatoires. Le bureau Windows protège la clé privée avec DPAPI dans le profil Windows courant. La réinitialisation révoque les sessions et ne remplace pas la clé privée. [Argon2-cffi](https://argon2-cffi.readthedocs.io/en/25.1.0/parameters.html), [Microsoft DPAPI](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)
- **Messages.** Le client génère une clé AES-256 et un nonce neuf par message. AES-GCM authentifie le contenu et son en-tête. RSA-OAEP avec SHA-256 protège la clé AES pour chaque participant et RSA-PSS avec SHA-256 signe l’enveloppe. La première vérification d’identité repose sur l’échange d’empreintes par un canal indépendant. Les identifiants de message et la déduplication SQLite empêchent la répétition d’une enveloppe déjà enregistrée.
- **Pièces jointes.** Le fichier est lu en fragments de 64 Kio et chiffré avec une clé aléatoire dédiée et un nonce propre à chaque index. Le nom, la clé et l’empreinte du fichier sont envoyés dans un message chiffré. Le relais reçoit des fragments chiffrés et les identifiants des destinataires. La taille maximale est de 50 Mio.
- **Groupes.** Le propriétaire signe la liste des membres et leur empreinte. Chaque message est chiffré pour les membres autorisés par la version courante de cette liste. Les changements déclenchent une nouvelle version. Le relais contrôle l’appartenance, et les clients exigent la vérification des identités. Les conversations d’entreprise restent limitées aux comptes approuvés.
- **Limites.** Le relais voit les métadonnées de routage, les horaires, la taille des fichiers et les listes de groupe. Le protocole ne fournit pas de confidentialité persistante après compromission d’une clé RSA. Une perte du profil Windows peut rendre les anciennes données inaccessibles. L’interface de gestion de sauvegarde et de récupération des clés reste à intégrer. Maintenir le mode historique et Enterprise sur des bases séparées.

| Fichiers | Responsabilité |
| --- | --- |
| `run_client.py`, `secureconnect/desktop.py`, `enterprise_desktop.py` | Point d’entrée unique et interface Enterprise. |
| `enterprise_worker.py`, `enterprise_client.py`, `windows_vault.py` | Opérations asynchrones, parcours d’authentification, messagerie et coffre DPAPI. |
| `run_server.py`, `server.py`, `accounts.py`, `enterprise_api.py` | Relais WSS, API HTTPS, vérification SMTP, contrôle des comptes et approbation. |
| `client.py`, `protocol.py`, `crypto.py`, `storage.py`, `tls.py` | Protocole et chiffrement existants, persistance, validation TLS. |
| `attachments.py`, `rooms.py` | Fragments authentifiés et listes de membres signées. |

## Tests et compilation

```powershell
.\run_tests.bat
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\build_windows.ps1
```

Le script PyInstaller produit `dist\SecureConnectEnterprise\SecureConnectEnterprise.exe` et `dist\SecureConnectEnterpriseServer.exe`. Distribuer tout le dossier du client, notamment `_internal`, avec le profil JSON et le certificat CA public de l’organisation. Les résultats, les blocages et les vérifications manuelles restantes sont détaillés dans [TEST_RESULTS.md](TEST_RESULTS.md). [Documentation PyInstaller](https://pyinstaller.org/en/stable/usage.html)
