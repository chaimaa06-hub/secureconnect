# SecureConnect Enterprise

**Secure conversations. Connected teams.**

SecureConnect Enterprise est un projet d’ingénierie qui sépare l’interface de messagerie, le relais d’entreprise et la protection cryptographique des contenus. L’application web associe comptes vérifiés, annuaire, messages privés, historique, groupes, canaux et pièces jointes. L’administration voit les métadonnées et l’activité du service. Le Security Lab utilise des données synthétiques et des clés indépendantes.

Le navigateur est le point d’entrée principal. Le client PySide6, ses scripts et ses données restent disponibles avec le [guide Desktop](docs/DESKTOP.md). La version web crée sa propre base `server-data/web.sqlite3`. Les identités et historiques DPAPI du client Desktop ne sont pas importés automatiquement.

## Démarrage local sous Windows

Installer Python 3.13 x64 et Node.js 22 LTS sur **la machine qui héberge l’application**. Les employés utilisent leur navigateur sans installer Python ni Node.js. Depuis la racine du dépôt, exécuter les commandes ci-dessous.

```powershell
.\setup.bat
.\start_web.bat
```

`setup.bat` prépare l’environnement Python, installe les paquets JavaScript selon `package-lock.json`, compile le frontend et crée la base SQLite. Si aucun `.env` n’existe, il copie `.env.example`. `start_web.bat` vérifie le relais puis ouvre [http://localhost:3000](http://localhost:3000). Le frontend compilé et l’API sont servis par le même processus FastAPI.

Commandes manuelles équivalentes. Les exécuter dans l’ordre et revenir à la racine avant de lancer Python.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-web.txt
Copy-Item .env.example .env  # Uniquement si .env n’existe pas
Push-Location web
npm ci
npm run build
Pop-Location
.\.venv\Scripts\python.exe run_web.py --init-db
.\.venv\Scripts\python.exe run_web.py
```

HTTP sur `localhost` est réservé au développement local. Pour un autre ordinateur, utiliser HTTPS et un certificat approuvé par le navigateur. Les mots de passe, les certificats et les clés n’apparaissent jamais dans les réglages de l’interface pour configurer le relais. La connexion du socket se construit à partir de l’origine de la page. [Contextes sécurisés](https://developer.mozilla.org/en-US/docs/Web/Security/Secure_Contexts)

## Configurer l’envoi des e-mails

Le [guide SMTP](docs/SMTP.md) détaille le diagnostic, les paramètres d’origine locale et publique, et le renvoi pour un compte existant.

Renseigner `.env` sur le serveur. Ce fichier est ignoré par Git et ne doit être ni copié dans `web/` ni envoyé aux employés. Avec Gmail, activer la validation en deux étapes et créer un mot de passe d’application pour le compte expéditeur. Un seul compte expéditeur suffit pour tous les employés. La disponibilité des mots de passe d’application dépend de la politique du compte Google. [Gmail SMTP](https://developers.google.com/workspace/gmail/imap/imap-smtp), [Mots de passe d’application Google](https://support.google.com/accounts/answer/185833)

```dotenv
EMAIL_PROVIDER=smtp
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_STARTTLS=true
SMTP_USERNAME=votre-compte@gmail.com
SMTP_PASSWORD=votre-mot-de-passe-application
SMTP_FROM_EMAIL=votre-compte@gmail.com
SMTP_FROM_NAME="SecureConnect Enterprise"
PUBLIC_BASE_URL=auto
```

Redémarrer `run_web.py` après avoir modifié `.env`. `PUBLIC_BASE_URL` doit être accessible depuis le navigateur qui ouvre le lien d’activation. Pour une boîte consultée sur un téléphone, utiliser l’URL HTTPS du serveur ou du réseau à la place de `localhost`. Si l’envoi échoue ou si le fournisseur n’est pas configuré, le compte reste à vérifier et **Check your email** affiche l’erreur. **Resend verification email** permet de retenter l’envoi après configuration.

Si l’hébergement bloque le SMTP sortant, `EMAIL_PROVIDER=resend` utilise l’API HTTPS de Resend. Définir `RESEND_API_KEY` côté serveur, conserver `SMTP_FROM_EMAIL` et `SMTP_FROM_NAME` comme adresse et nom d’expéditeur, et utiliser un domaine expéditeur vérifié auprès de Resend. La réponse du fournisseur est l’acceptation du message et peut être suivie de filtrage ou de rejet par le service du destinataire. [API Resend](https://resend.com/docs/api-reference/emails/send-email)

## Premier Super Admin et premiers échanges

1. Créer le premier compte puis confirmer l’adresse depuis l’e-mail reçu. Sur le serveur, accorder le premier rôle administrateur à cette adresse.

   ```powershell
   .\.venv\Scripts\python.exe run_server.py approve 'admin@mon-domaine.example' --super-admin --db server-data\web.sqlite3
   ```

   Connectez-vous avec la même adresse dans le navigateur qui contient votre identité chiffrée. SecureConnect envoie un code de connexion à six chiffres à l’adresse vérifiée de chaque Administrator ou Super Admin. Saisissez-le dans **Email sign-in code**, puis cliquez sur **Verify code** et ouvrez **Admin**. Le code est valable cinq minutes et lié à la tentative de connexion qui l’a demandé. Dans **Roles & Permissions**, ouvrez le profil d’un compte actif pour désigner un Administrator ou un autre Super Admin. La commande de démarrage initial ne fonctionne qu’une fois. Une promotion, une suspension ou une révocation termine les sessions concernées.

   **Pending approvals** regroupe les comptes attendant la vérification ou l’approbation. Seuls les comptes vérifiés peuvent être approuvés. Le badge se met à jour toutes les 15 secondes. **Invitations** envoie un lien lié à l’adresse et temporaire via le service d’e-mail configuré. **Settings** permet au Super Admin d’exiger une invitation pour toute nouvelle inscription.

   Le canal **Company Announcements**, accessible depuis **Admin → Groups & Channels**, exige une liste signée de tous les comptes actifs. Le propriétaire sélectionne la liste complète, limitée à 12 membres comme les autres groupes. En cas de changement des membres, le propriétaire enregistre la nouvelle liste avant de publier de nouveau.

   La migration conserve la base SQLite et les comptes existants. Elle renouvelle les sessions des administrateurs pour appliquer la vérification par e-mail. La clé serveur, par défaut `server-data\web.mfa-key`, protège les codes en attente dans la base. Restreignez les permissions du dossier au compte exécutant le service. L’accès administrateur dépend du bon fonctionnement du service d’e-mail et de l’accès de l’administrateur à sa boîte vérifiée.

2. Ouvrir un profil de navigateur distinct pour chaque employé. Créer les comptes, confirmer les deux adresses puis approuver chaque compte dans **Admin**. Une invitation liée à une adresse peut aussi préapprouver l’adhésion, tout en exigeant la confirmation de cette adresse.
3. Après la connexion, sélectionner un collègue dans **Contacts** et ouvrir la conversation. Le navigateur mémorise automatiquement la paire de clés publiques reçue de l’annuaire, puis permet d’envoyer un message, un fichier ou un vocal chiffré.
4. Pour créer un groupe, utiliser **New group** et sélectionner les collègues. Seul le propriétaire signe les changements de groupe. Les administrateurs peuvent créer des canaux, notamment à publication réservée.
5. Avant de changer de profil de navigateur ou d’appareil, exporter une sauvegarde chiffrée depuis **Profile**. Dans le nouveau navigateur, se connecter et restaurer le fichier lorsque les clés sont demandées. Conserver séparément le fichier et sa phrase secrète.

**Remember me** mémorise l’adresse dans le navigateur. La session applicative est conservée en mémoire. Une nouvelle ouverture peut donc demander une nouvelle authentification. La réinitialisation du mot de passe invalide les sessions puis permet de reprendre l’accès avec les mêmes clés locales.

Si le Super Admin a perdu ses clés et sa sauvegarde, l’opérateur peut autoriser un remplacement depuis le serveur. Avec la configuration HTTPS et e-mail de l’instance, exécuter `python run_web.py --db /chemin/vers/web.sqlite3 --send-browser-recovery admin@example.com`. Le lien valable 30 minutes est envoyé à l’adresse vérifiée du compte. Le navigateur génère les nouvelles clés après saisie du mot de passe. La connexion continue avec le code administrateur par e-mail. Le compte, le rôle et les données chiffrées restent dans la base. La lecture de l’ancien historique nécessite les anciennes clés. Les correspondants qui ont mémorisé l’ancienne clé verront un changement d’empreinte.

## LAN, Internet et tunnel de test

### Deux appareils sur le réseau local

Pour un test en classe, démarrez le service avec l’adresse IPv4 Wi-Fi de l’ordinateur hôte. Le même service conserve l’accès local sur `http://localhost:3000` et sert les autres PC en HTTPS sur le port 3443.

```powershell
.\start_web.bat -LanAddress 192.168.1.20
```

Remplacez `192.168.1.20` par l’adresse Wi-Fi affichée par `ipconfig`. Distribuez uniquement le certificat public `build\SecureConnect-Classroom-192.168.1.20.pem` aux participants. Sur chaque PC Windows, importez-le dans le magasin racine de l’utilisateur avec `certutil -user -addstore Root chemin-du-certificat.pem`, puis ouvrez l’URL de classe affichée par le script. Les participants peuvent créer un compte avec leur adresse, la vérifier par code e-mail et attendre leur approbation dans **Admin → Pending approvals**. Si les PC ne peuvent pas se joindre, vérifiez le pare-feu du PC hôte et l’éventuelle isolation du réseau Wi-Fi.

### Lancer le serveur HTTPS directement

Créer des certificats séparés avec l’adresse réelle du serveur. Installer le CA public sur les navigateurs de test par un canal de confiance ou utiliser un certificat existant déjà approuvé. Ne jamais désactiver la validation TLS.

```powershell
$scLan = '192.168.1.20' # Remplacer par l’adresse réelle du relais
.\.venv\Scripts\python.exe run_server.py init --host $scLan --tls-dir server-data\web-lan-tls
$env:PUBLIC_BASE_URL = "https://${scLan}:3443"
.\.venv\Scripts\python.exe run_web.py --host 0.0.0.0 --port 3443 `
  --cert server-data\web-lan-tls\server.pem --key server-data\web-lan-tls\server-key.pem
```

Autoriser TCP `3443` depuis le sous-réseau privé dans le pare-feu Windows. Ouvrir la même URL sur les deux appareils. Le changement entre `localhost` et l’adresse LAN crée une autre origine. Exporter et restaurer les clés avec la sauvegarde si l’on souhaite utiliser une identité existante sur cette origine.

### Déploiement Internet

Pour héberger SecureConnect sur Windows à une adresse HTTPS stable derrière Cloudflare, utilisez le [guide du tunnel nommé](docs/CLOUDFLARE.md).

Sur un VPS Linux équipé de Docker et de Compose, Caddy sert l’interface, `/api` et `/ws` sous une seule adresse HTTPS. Les requêtes HTTP du navigateur sont relatives à cette adresse et le WebSocket utilise `wss://` sur le même hôte. Le VPS héberge l’application et les données. Il reste joignable quand le PC Windows est éteint. [HTTPS automatique de Caddy](https://caddyserver.com/docs/automatic-https) · [Proxy HTTP et WebSocket](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)

1. Copier les sources sur le VPS en laissant sur le PC `.env`, les bases de travail, les clés TLS et les répertoires de build. Pointer un enregistrement DNS `A` vers l’IPv4 publique du VPS, et un `AAAA` uniquement si le VPS est joignable en IPv6. Ouvrir TCP `80` et `443` pour Caddy. Le port `3000` est publié uniquement sur l’interface de bouclage du VPS.
2. Depuis le dossier du projet sur le VPS, créer ou ouvrir `.env` sans écraser une configuration existante.

   ```bash
   umask 077
   test -f .env || cp .env.example .env
   chmod 600 .env
   nano .env
   ```

   Remplacer l’exemple de domaine par le nom DNS du VPS. Renseigner le fournisseur SMTP et l’adresse d’expédition autorisée. Pour le port 465, utiliser `SMTP_STARTTLS=false` afin d’établir TLS dès la connexion. Les codes d’inscription à six chiffres et les liens d’activation sont envoyés dans le même e-mail. [Configuration SMTP](docs/SMTP.md)

   ```dotenv
   SECURECONNECT_WEB_MODE=public
   SC_WEB_DOMAIN=chat.votre-domaine.example
   PUBLIC_BASE_URL=auto
   EMAIL_PROVIDER=smtp
   SMTP_HOST=smtp.votre-fournisseur.example
   SMTP_PORT=587
   SMTP_STARTTLS=true
   SMTP_USERNAME=expediteur@votre-domaine.example
   SMTP_PASSWORD='remplacer-par-le-secret-du-fournisseur'
   SMTP_FROM_EMAIL=expediteur@votre-domaine.example
   ```

3. Valider la configuration, compiler l’image, tester l’authentification SMTP depuis le VPS, puis démarrer les services. Remplacer le domaine d’exemple dans l’appel `curl`.

   ```bash
   docker compose --profile online config --quiet
   docker compose --profile online build web
   docker compose --profile online run --rm --no-deps web python run_web.py --check-smtp
   docker compose --profile online up -d --wait
   docker compose --profile online ps
   curl --fail --show-error --retry 15 --retry-delay 2 --retry-all-errors https://chat.votre-domaine.example/api/health
   ```

4. Créer le premier compte dans le navigateur. Dans **Check your email**, saisir le code reçu et attendre la confirmation. Exécuter l’approbation initiale depuis le service qui détient le volume, avec l’adresse de ce compte.

   ```bash
   docker compose exec web python run_server.py approve admin@votre-domaine.example --super-admin --db /data/web.sqlite3
   ```

5. Tester deux comptes distincts sur deux réseaux, par exemple un PC en Wi-Fi et un second en partage mobile. Ouvrir la même adresse HTTPS, saisir le code reçu par chaque compte, approuver les adhésions, se connecter et ouvrir une conversation depuis **Contacts**. Échanger un message et un fichier dans les deux sens. Redémarrer le service, se reconnecter dans les mêmes profils de navigateur et rouvrir les messages et les fichiers. Refaire un envoi avec le PC Windows hôte d’origine éteint.

   ```bash
   docker compose --profile online restart web
   docker compose --profile online logs --tail=80 web caddy
   ```

`web-data` monte `/data` et conserve `web.sqlite3` avec les comptes, l’historique et les fragments chiffrés des pièces jointes. Il conserve aussi `web.mfa-key` dès que le service émet un code de connexion administrateur. Garder ce volume lors du redémarrage ou du remplacement du conteneur. Sauvegarder la base via l’API de sauvegarde SQLite ou avec le service à l’arrêt et conserver la clé serveur avec la sauvegarde si elle existe. [Volumes Docker](https://docs.docker.com/engine/storage/volumes/)

Pour reprendre une instance web existante, restaurer la sauvegarde SQLite et la clé serveur si elle existe dans `web-data` avant le premier démarrage sur le VPS. Les fichiers doivent être accessibles à l’utilisateur du conteneur (UID 10001). Le format des messages et des pièces jointes est identique. Avant de quitter l’ancienne adresse, exporter la sauvegarde chiffrée des clés de chaque compte. Sur la nouvelle adresse, restaurer ces clés au moment de la connexion. Le navigateur charge alors les contacts de l’annuaire de cette instance. Les clés et les empreintes mémorisées dans IndexedDB sont liées à l’adresse du site.

Pour un accès distant temporaire, lancez un **Cloudflare Quick Tunnel protégé** depuis le PC qui exécute SecureConnect. Avec une version de `cloudflared` qui prend en charge `--allowed-mail`, autorisez l’adresse du collègue.

```powershell
cloudflared tunnel --url http://127.0.0.1:3000 --allowed-mail 'collegue@example.com'
```

Copiez l’URL HTTPS affichée, puis exécutez cette commande dans une autre fenêtre PowerShell, depuis le dossier SecureConnect.

```powershell
.\start_web.bat -PublicUrl 'https://votre-lien.trycloudflare.com'
```

Le collègue utilise l’adresse HTTPS et l’adresse e-mail autorisée dans Cloudflare. Les liens d’inscription et de récupération générés par SecureConnect utilisent cette URL. Sur le PC hôte, continuez à utiliser `http://localhost:3000` depuis votre profil habituel. Le tunnel temporaire s’arrête lorsque vous arrêtez `cloudflared`. Son adresse change au prochain lancement et les clés d’un navigateur sont rattachées à l’adresse du site. Pour un accès durable, configurez un tunnel nommé avec un nom de domaine stable et une politique Cloudflare Access. [Cloudflare Quick Tunnels](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/) [Cloudflare Tunnel nommé](https://developers.cloudflare.com/tunnel/get-started/)

## Architecture et modèle de menace

| Composant | Rôle |
| --- | --- |
| `web/src/auth.tsx`, `chat.tsx`, `workspace-pages.tsx`, `style.css` | React, TypeScript, Tailwind, React Router, Lucide et graphiques Recharts. Thème clair par défaut et thème sombre optionnel. |
| `web/src/crypto.ts`, `session.ts` | Web Crypto, coffre IndexedDB, empreintes, enveloppes, vérification des groupes, fragments, reconnexion et file d’attente chiffrée. |
| `secureconnect/web_app.py`, `run_web.py` | FastAPI et adaptation de la logique de compte et du protocole existants à une seule origine REST et WebSocket. |
| `accounts.py`, `enterprise_api.py`, `enterprise_config.py` | Argon2id, éligibilité, invitations, jetons, SMTP/TLS, réinitialisation et administration. |
| `crypto.py`, `protocol.py`, `storage.py`, `rooms.py`, `attachments.py` | Vérification des signatures, persistance des contenus chiffrés et contrôle de l’accès. SQLite et migrations additives idempotentes. |
| `security_lab.py` | Expériences et mesures PyCryptodome sur des données synthétiques, via des routes réservées aux administrateurs. |

Les clés RSA-3072 d’enveloppement (OAEP) et de signature (PSS) sont distinctes. Après leur génération, les clés privées d’usage sont importées comme non exportables. IndexedDB garde ces clés et une copie de secours chiffrée sous une clé locale non exportable. La sauvegarde portable est chiffrée avec AES-GCM et une clé dérivée d’une phrase distincte via PBKDF2-SHA-256 à 600 000 itérations. Le transfert de cette sauvegarde restaure la même identité sur un autre navigateur. L’enrôlement simultané de clés distinctes par appareil et la rotation automatique des identités restent à développer. Les sessions peuvent être révoquées individuellement, mais cette révocation ne retire pas une clé déjà copiée.

Au premier chargement d’un contact dans l’annuaire authentifié, le navigateur enregistre sa paire de clés publiques dans IndexedDB. Cette première association repose sur la confiance accordée à l’annuaire du serveur. Une clé différente suspend les nouveaux envois vers ce contact. L’empreinte du profil reste disponible pour une comparaison facultative par un canal indépendant.

Chaque message reçoit une clé AES-256-GCM aléatoire. L’en-tête d’enveloppe et ses identifiants sont authentifiés, et RSA-PSS authentifie l’enveloppe signée. Le destinataire vérifie les empreintes, la signature et le tag avant utilisation. Côté groupe, la liste signée contient un numéro de version. Une nouvelle version change les destinataires des futures enveloppes, et chaque message est chiffré pour les membres du groupe de cette version. Le serveur ne livre pas les anciennes enveloppes à un nouveau destinataire. Les anciens participants peuvent conserver les contenus auxquels ils avaient déjà accès.

Les fichiers sont limités à 50 Mio. La clé AES est fraîche par fichier, et le nonce encode l’index du fragment. L’identifiant, la longueur totale, l’index et la taille du fragment sont des données associées GCM. Le navigateur contrôle aussi une empreinte SHA-256 de la suite ordonnée des condensats SHA-256 des fragments. Le téléchargement n’est proposé qu’après validation. Le serveur voit la taille et les destinataires, mais le nom de fichier, sa clé et son empreinte globale sont envoyés dans l’enveloppe chiffrée.

Le relais voit également les identifiants des comptes, les présences, les heures et les listes de groupes. Les suppressions et modifications sont des événements signés, sans effacement garanti des copies déjà reçues. La CSP restreint l’exécution et les connexions, mais un client chargé depuis un serveur compromis, une XSS ou un navigateur contrôlé peut accéder aux données qu’il est autorisé à déchiffrer. Ce schéma RSA hybride ne fournit pas de confidentialité persistante après compromission d’une clé. Il ne constitue pas une implémentation du protocole Signal. Le rôle d’administrateur ne donne pas accès aux clés ou contenus privés des utilisateurs.

Les sessions web utilisent un jeton Bearer gardé en mémoire et une preuve de possession de la clé au moment de l’ouverture WSS. Aucun cookie de session n’est posé. L’origine du WebSocket et des requêtes avec `Origin` est vérifiée. Argon2id protège les mots de passe et une empreinte SHA-256 protège les jetons aléatoires dans la base. HTTPS et WSS protègent le transport public.

### Diagrammes

Les parcours et les relations sont détaillés dans [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

### Code cryptographique

Consulter le [code cryptographique utilisé dans SecureConnect](docs/CRYPTOGRAPHIE.md) pour voir les fonctions appelées à la connexion, à l’envoi et à la réception des messages, et lors des transferts de fichiers.

## Security Lab et tests

Se connecter en administrateur et ouvrir **Lab**. Sélectionner un scénario, cliquer sur **Run scenario**, puis comparer les données synthétiques transmises et les opérations réellement vérifiées. **Analytics** permet de choisir les tailles et le nombre de répétitions, de consulter les mesures AES, CMAC et RSA et d’exporter le CSV. Le débit dépend de la machine et ne constitue pas un classement de sécurité.

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\run_tests.bat
```

Les tests navigateur nécessitent le frontend déjà compilé, Playwright et Chrome ou Chromium installé. Si nécessaire, définir `SECURECONNECT_CHROME_PATH` vers un exécutable local reconnu et `PLAYWRIGHT_NODEJS_PATH` vers un Node.js officiel. Le test SMTP local utilise une connexion authentifiée par certificat vers un serveur de test, sans livrer de courriel à une boîte externe. Voir [TEST_RESULTS.md](TEST_RESULTS.md) pour les résultats observés et les essais restant à mener.
