# Connecter SecureConnect à un tunnel Cloudflare nommé sur Windows

SecureConnect écoute sur `127.0.0.1:3000`. Cloudflare fournit l’adresse HTTPS, puis le connecteur `cloudflared` relaie les requêtes vers cette adresse locale. Aucun port entrant du routeur n’est nécessaire. Le navigateur chiffre les messages avant leur transmission. Le tunnel transporte HTTPS et les connexions WebSocket de la messagerie.

## Choisir l’adresse

Dans le tableau de bord Cloudflare, ouvrez **Domains** et repérez un domaine dont le statut est **Active**. Avec `exemple.ma`, choisissez le sous-domaine `secureconnect`. Le nom d’hôte sera `secureconnect.exemple.ma` et l’URL sera `https://secureconnect.exemple.ma`. Si la liste est vide, ajoutez d’abord un domaine dont vous contrôlez la configuration DNS. [Ajouter un domaine à Cloudflare](https://developers.cloudflare.com/fundamentals/manage-domains/add-site/)

## Créer le tunnel

1. Dans Cloudflare, ouvrez **Networking → Tunnels**, créez un tunnel nommé `secureconnect` et sélectionnez Windows. Relevez uniquement le jeton du connecteur indiqué dans la commande Cloudflare.
2. Dans le terminal PowerShell de VS Code, depuis le dossier SecureConnect, lancez la commande ci-dessous. Collez le jeton à l’invite masquée et gardez ce terminal ouvert. Le connecteur est recherché dans `build\cloudflare\cloudflared.exe`, puis dans le `PATH`.

   ```powershell
   powershell.exe -NoProfile -File .\deployment\start_tunnel.ps1
   ```

3. Dans le tunnel, ajoutez une route **Published application**. Sélectionnez le domaine, saisissez `secureconnect` dans **Subdomain** et utilisez `http://127.0.0.1:3000` pour **Service URL**. Laissez le chemin vide pour acheminer toute l’application, dont `/ws`. Vérifiez que le tunnel affiche **Healthy**. [Procédure Cloudflare](https://developers.cloudflare.com/tunnel/get-started/)

## Configurer et démarrer SecureConnect

Dans VS Code, remplacez uniquement ces trois valeurs dans `.env`. Utilisez le nom d’hôte que vous venez de publier.

```dotenv
SECURECONNECT_WEB_MODE=public
SC_WEB_DOMAIN=secureconnect.exemple.ma
PUBLIC_BASE_URL=https://secureconnect.exemple.ma
```

Conservez les réglages SMTP existants. Démarrez SecureConnect dans un second terminal.

```powershell
.\start_web.bat -Restart
```

Vérifiez `https://VOTRE-HOTE/api/health`. La réponse attendue est `{"ok":true,"web":true}`. Les e-mails de vérification générés après le redémarrage utilisent votre adresse HTTPS. Utilisez **Resend verification email** pour obtenir un nouveau lien si l’ancien pointe vers `localhost`. Le profil du navigateur qui détient déjà des clés peut continuer à utiliser `http://localhost:3000` sur le PC hôte.

## Approuver et tester deux comptes

1. Connectez-vous au Super Admin existant depuis son profil de navigateur habituel, saisissez le code de connexion reçu par e-mail et ouvrez **Admin → Pending approvals**. Si aucun Super Admin n’existe, suivez la [procédure du premier Super Admin](../README.md#premier-super-admin-et-premiers-échanges).
2. Sur deux PC reliés à des réseaux distincts, ouvrez l’adresse HTTPS. Dans **Create account**, inscrivez deux adresses différentes. Chaque testeur doit recevoir son propre e-mail, ouvrir son lien et confirmer son adresse. L’écran doit indiquer **Email successfully verified**.
3. Approuvez les deux demandes dans **Pending approvals**. Les testeurs peuvent alors se connecter avec le profil de navigateur utilisé à l’inscription.
4. Chaque testeur ouvre la conversation depuis **Contacts**. Le navigateur mémorise les clés publiques du contact au chargement de l’annuaire. Envoyez un message depuis chaque PC et vérifiez sa réception sur l’autre.

Le PC hôte doit rester connecté et exécuter SecureConnect ainsi que `cloudflared` pendant le test.
