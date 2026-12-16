# Vérifier l’envoi Gmail et les liens d’activation

Le relais utilise un seul compte expéditeur. Les employés s’inscrivent avec les adresses auxquelles ils ont accès. Le choix du fournisseur de leur boîte n’intervient pas dans l’authentification SMTP du serveur.

## Renseigner le compte expéditeur localement

1. Ouvrir le compte Google qui servira d’expéditeur et activer la validation en deux étapes.
2. Dans [Mots de passe d’application Google](https://myaccount.google.com/apppasswords), créer un mot de passe d’application pour **SecureConnect Enterprise**. Certaines politiques d’organisation et le Programme Protection Avancée peuvent bloquer cette fonctionnalité. [Aide Google](https://support.google.com/accounts/answer/185833)
3. À la racine du projet, ouvrir `.env` avec `notepad .env`. Compléter les deux valeurs `SMTP_USERNAME` et `SMTP_PASSWORD` existantes. Garder le mot de passe d’application dans ce fichier local et sur l’hôte de production qui en a besoin. Les caractères de séparation affichés par Google sont retirés lors du chargement de la configuration Gmail.

```dotenv
EMAIL_PROVIDER=smtp
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_STARTTLS=true
SMTP_USERNAME=adresse-expeditrice@gmail.com
SMTP_PASSWORD=valeur_generee_dans_le_compte_google
SMTP_FROM_EMAIL=
```

Si `SMTP_FROM_EMAIL` est vide, SecureConnect utilise `SMTP_USERNAME`. Le port 587 utilise STARTTLS. Le relais vérifie le certificat présenté avant de transmettre les identifiants. [Gmail SMTP](https://developers.google.com/workspace/gmail/imap/imap-smtp)

## Choisir l’adresse du lien

- **Même ordinateur**. Laisser `SECURECONNECT_WEB_MODE=auto`, `SC_WEB_DOMAIN=` et `PUBLIC_BASE_URL=auto` pour que `run_web.py` utilise le port passé en argument, `3000` par défaut. Une ancienne valeur explicite `http://localhost:3000` convient aussi pour ce port. Ouvrir le lien depuis un navigateur sur l’ordinateur qui héberge le relais.
- **Déploiement public**. Définir `SECURECONNECT_WEB_MODE=public` et `SC_WEB_DOMAIN=chat.votre-domaine.example`. Le relais construit `https://chat.votre-domaine.example` si `PUBLIC_BASE_URL` est automatique ou contient encore l’ancienne adresse de boucle locale. Un `PUBLIC_BASE_URL` HTTPS public explicite est aussi possible. En mode public, une origine de boucle locale ou une IP privée est refusée. Configurer le DNS et le proxy TLS selon le [guide de déploiement](../README.md#déploiement-internet).

Le navigateur ouvre `/verify-email`, puis confirme le lien et propose **Continue to SecureConnect**, qui mène à la connexion React. La page **Check your email** se met à jour automatiquement pendant ce parcours. La confirmation par un bouton évite que l’ouverture automatique d’un lien par un filtre de courrier consomme le jeton.

Le même e-mail contient un code à six chiffres. Saisissez-le dans **Email verification code** sur la page **Check your email**, puis cliquez sur **Verify email code**. Le code et le lien expirent après 30 minutes. La confirmation de l’adresse consomme les deux, et cinq tentatives erronées bloquent la saisie pour ce code. **Resend verification email** envoie un nouveau code et un nouveau lien.

## Redémarrer et tester réellement

Dans PowerShell, à la racine du projet, lancer d’abord le diagnostic. Il vérifie STARTTLS et l’authentification Gmail sans envoyer de message. Il n’affiche pas les identifiants.

```powershell
.\.venv\Scripts\python.exe run_web.py --check-smtp
```

Pour le relais local sur le port 3000, le script contrôle l’identité du processus avant de le redémarrer et ouvre le navigateur.

```powershell
.\start_web.bat -Restart
```

Ouvrir [http://localhost:3000/login](http://localhost:3000/login). Pour un compte déjà créé mais non vérifié, saisir ses identifiants habituels et sélectionner **Resend verification email**. Pour un nouveau compte, emprunter **Create account** avec une boîte test que vous contrôlez. Vérifier la réception dans la boîte, ouvrir le lien, confirmer, puis vérifier la mention **Email successfully verified!**. L’approbation de l’organisation reste nécessaire avant l’accès au chat. Ouvrir à nouveau le même lien pour constater qu’il est consommé. Si l’adresse saisie était erronée, utiliser **Change email address** pour un compte d’inscription en attente et confirmer le lien envoyé à la nouvelle adresse.

Le diagnostic TLS ne valide pas la livraison d’un message. En cas d’erreur `535`, vérifier le compte expéditeur et le mot de passe d’application. En cas d’échec de connexion, vérifier l’accès sortant TCP `587` depuis l’hôte qui exécute le relais. Tant qu’un e-mail envoyé par votre fournisseur et son lien d’activation n’ont pas été observés, la validation Gmail reste en attente.

## Diagnostiquer l’écran Check your email

Dans l’onglet Réseau des outils de développement du navigateur, suivre `POST /api/register?delivery=deferred`. Le statut `201` confirme la création du compte. Le navigateur affiche alors **Check your email** et utilise `POST /api/resend` pour demander l’envoi du premier code.

La réponse `200` avec `sent: true` indique que le fournisseur a accepté le message. Vérifier ensuite sa réception dans la boîte de test et saisir le code à six chiffres dans le navigateur. Si la demande échoue, le navigateur affiche l’erreur et permet un renvoi. Les journaux du service `web` indiquent la classe d’erreur SMTP. Sur le VPS, exécuter le diagnostic depuis le conteneur pour vérifier la connexion TLS et l’authentification avec sa configuration.

```bash
docker compose --profile online exec web python run_web.py --check-smtp
docker compose --profile online logs --tail=80 web
```
