# Validation SecureConnect Enterprise

Tests exécutés sur Windows avec Python 3.13.14 x64, PySide6 Essentials 6.12.1, PyCryptodome 3.24.1 et websockets 15.0.1. Le client Enterprise a également été ouvert depuis `run_client.py` avec le relais local sur les ports HTTPS `8443` et WSS `8865`.

**Suite complète** `21 passed, 25 warnings in 100.64s`. Les avertissements concernent l’usage de `PureWindowsPath.is_reserved()`, déprécié pour Python 3.15. La version documentée et testée est Python 3.13.

| Vérification | Résultat |
| --- | --- |
| Interface Windows | Connexion par e-mail en mode clair, inscription séparée, écran de vérification et conversation inspectés depuis les fenêtres PySide6. |
| Inscription et adhésion | Deux profils distincts. Inscription, confirmation dans le parcours HTTPS, détection automatique par le client, approbation et connexion testées. La connexion reste interdite avant vérification ou approbation. |
| SMTP local | Le relais a envoyé les véritables messages de vérification et de récupération à un serveur SMTP de test via STARTTLS avec validation du certificat. Les liens reçus ont été utilisés. |
| SMTP absent | Une inscription reste non vérifiée et explique la configuration manquante. Le renvoi retourne une erreur de service indisponible. |
| Réinitialisation | Le deuxième utilisateur a été déconnecté après usage du jeton, puis s’est reconnecté avec le nouveau mot de passe. Son historique chiffré a été conservé. |
| Messagerie | Envoi dans les deux sens après vérification des empreintes. L’enveloppe stockée sur le relais ne contient pas le message en clair. |
| Fichier et groupe | Transfert d’un fichier de plusieurs fragments avec comparaison des octets après téléchargement. Création d’un groupe signé et envoi d’un message de groupe. |
| Paquet Windows | PyInstaller a généré les deux exécutables x64. Le relais compilé exécute `--help`. Windows Application Control a bloqué le lancement du client compilé sur ce PC. Le test de démarrage du client depuis les sources est passé. |
| SMTP externe | La livraison vers une boîte Gmail, Outlook ou d’entreprise reste à tester avec les paramètres du fournisseur dans `.env`. |
| Deux PC physiques | Les clients testés utilisent des profils indépendants sur un PC Windows. La vérification entre deux machines physiques reste à faire. |

Pour reproduire les tests, exécuter `run_tests.bat`. Pour tester l’envoi vers une vraie boîte et lancer le client, suivre le [README](README.md).

SHA-256 de `dist\SecureConnectEnterprise-Windows-x64.zip` : `3B974D7AE32F23F4B5D118143158C390292F0A15093A6933EE0EE17773E0FD3B`.
