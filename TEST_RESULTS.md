# Résultats de validation SecureConnect Enterprise Web

Vérification sous Windows avec Python 3.13, Node.js 22 signé par OpenJS et Chrome. Le client React est compilé avec TypeScript et Vite. FastAPI sert les fichiers compilés et répond sur `http://localhost:3000/api/health` avec `ok` et `web` à `true`.

## Validation locale de la configuration VPS

Le journal du test historique confirme la création du compte et l’acceptation de l’e-mail par le SMTP de test. Il ne contient pas la réponse reçue par Chrome. Un essai avec un serveur SMTP délibérément retardé a confirmé que l’ancienne API attendait la fin de la transaction SMTP avant de rendre la main à l’interface. Le parcours actuel vérifie que `POST /api/register?delivery=deferred` répond `201` et que **Check your email** apparaît pendant que le premier envoi attend encore le SMTP. Un test vérifie aussi qu’une série de demandes d’envoi atteint sa propre limite sans empêcher la connexion.

- TypeScript, compilation Vite, validation Docker Compose et validation Caddy ont réussi localement.
- La première suite complète compte 38 réussites et un échec lors d’une reconnexion web. Sur la version finale, les deux parcours Chrome et le contrôle des limites d’envoi ont réussi (3 tests), ainsi que les contrôles des rôles, des comptes et de la configuration SMTP (5 tests).
- Chrome a utilisé deux comptes distincts derrière un Caddy local en HTTPS et WSS. Le SMTP de test a accepté l’authentification et envoyé les codes sur STARTTLS. Les deux comptes ont saisi leur code, ont été approuvés et ont échangé un message et un fichier dans les deux sens.
- La suite web vérifie les objets envoyés au WebSocket et stockés dans SQLite. Le test ouvre les enveloppes avec la clé RSA-OAEP du destinataire, contrôle les clés AES-GCM et le déchiffrement des fragments, puis relit l’historique et télécharge les fichiers après redémarrage. Un profil recharge l’historique depuis le serveur après suppression de son cache local, en conservant ses clés et ses empreintes vérifiées.
- Un essai de reprise sur données synthétiques a restauré une sauvegarde SQLite et les sauvegardes chiffrées des deux identités sur une nouvelle origine HTTPS de test. Après vérification des empreintes, les deux comptes ont relu les messages et téléchargé leurs fichiers.
- La construction et l’exécution des conteneurs sur Linux, les certificats publics, la livraison dans deux boîtes réelles et le parcours entre deux réseaux avec le PC hôte éteint restent à vérifier sur le VPS. [Procédure](README.md#déploiement-internet)

## Contrôles de l’administration

**Connexion par code e-mail**. Cinq tests ciblés réussis. Chrome a reçu le code du Super Admin via le serveur SMTP de test et ouvert le tableau de bord après validation. Les tests FastAPI couvrent les deux rôles administrateurs, la liaison du code à la tentative de connexion, le renvoi limité, son expiration et son usage unique. Le diagnostic SMTP du serveur local a validé STARTTLS et l’authentification du compte expéditeur.

### Validation de l’ancien parcours TOTP

- Chrome et SMTP de test. Deux parcours réussis, dont l’enrôlement TOTP, l’ouverture du tableau de bord Super Admin, la distribution d’une annonce chiffrée aux deux employés et les échanges de messages et fichiers.
- FastAPI. Deux tests réussis. Quatre comptes isolés couvrent l’autorisation des actions administratives, l’approbation, les départements, le rejet, la suspension et la révocation. Les tests vérifient aussi la mesure cryptographique réelle, les codes de récupération à usage unique et l’absence de message privé dans l’historique du Super Admin.
- La commande PowerShell de promotion a été exécutée avec succès sur une copie de la base de test. Le service local a répondu après redémarrage.

**Exécution complète** `37 passed, 1 failed, 23 warnings in 291.86s`. Les parcours Web et les tests de rôles ont réussi. Le test historique Desktop `test_new_desktop_entry_and_enterprise_onboarding` a échoué sur le retour à l’écran de connexion après réinitialisation du mot de passe. Dans sa base de test, la réinitialisation a bien révoqué la session côté serveur. Le retour automatique de l’interface Windows reste à vérifier.

## Validation de la version web précédente

**Suite complète** `36 passed, 26 warnings in 209.03s`. Les avertissements concernent deux dépréciations de bibliothèques. Le test de reprise d’un compte existant et le parcours complet sur trois profils Chrome ont passé.

| Vérification | Résultat observé |
| --- | --- |
| Build web | Compilation TypeScript et build Vite réussis. L’accueil, la connexion, la conversation et la version mobile ont été ouverts dans Chrome et capturés. |
| Gmail `smtp.gmail.com:587` | Connexion réseau et négociation STARTTLS réussies avec validation du certificat Google. Le serveur annonce AUTH. |
| Authentification Gmail de production | En attente. Le diagnostic local a signalé que `SMTP_USERNAME` et `SMTP_PASSWORD` étaient vides. Aucun envoi Gmail et aucune activation issue d’une boîte externe n’ont été observés. |
| SMTP avec authentification et STARTTLS | Le relais web a envoyé des messages à un serveur SMTP de test via une connexion STARTTLS authentifiée. Dans Chrome, un compte créé sans SMTP a ensuite obtenu un renvoi. Le changement d’adresse a invalidé l’ancien lien. Le nouveau lien a vérifié l’adresse une seule fois et a ouvert la connexion React. |
| Configuration, accès et jetons | Quatre tests ciblés ont passé. Ils couvrent `.env`, l’origine des liens en local et en public, le compte non vérifié, la validation administrative, les jetons expirés ou consommés et les refus de rôle ou d’origine. |
| Trois profils Web | Création des comptes, recherche, messages en temps réel et hors ligne, ajout et retrait dans un groupe signé, transfert et téléchargement de fixtures PNG, PDF et MP4, réinitialisation du mot de passe et reconnect après redémarrage. Le test MP4 compare les octets transférés. |
| Laboratoire | Les neuf scénarios synthétiques et le test de mesures/CMAC ont été exécutés avec des opérations réelles. |
| Accès distant | Le déploiement public et la communication entre appareils situés sur des réseaux différents restent à tester sur une URL HTTPS provisionnée. |

Les résultats du précédent client Windows sont archivés dans [docs/DESKTOP_TEST_RESULTS.md](docs/DESKTOP_TEST_RESULTS.md). Les instructions de test avec une boîte réelle se trouvent dans [docs/SMTP.md](docs/SMTP.md).
