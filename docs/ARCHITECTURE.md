# Architecture SecureConnect Enterprise Web

## Services et réseau

```mermaid
flowchart LR
    A[Navigateur A] -->|HTTPS REST et WSS| C[Caddy ou tunnel HTTPS]
    B[Navigateur B sur un autre réseau] -->|HTTPS REST et WSS| C
    C -->|Réseau privé| F[FastAPI unique]
    F --> DB[(Volume SQLite)]
    F -->|SMTP TLS ou HTTPS| M[Fournisseur e-mail]
    M --> B
    A --- IA[(IndexedDB A)]
    B --- IB[(IndexedDB B)]
```

## Inscription, e-mail et authentification

```mermaid
sequenceDiagram
    participant N as Navigateur
    participant F as FastAPI
    participant E as Boîte e-mail
    participant O as Opérateur ou invitation
    N->>N: Générer deux paires RSA et protéger les clés privées dans IndexedDB
    N->>F: Profil et clés publiques par HTTPS
    F->>F: Stocker Argon2id et empreinte du jeton
    F->>E: Envoyer le lien de vérification
    E->>F: Ouvrir la page puis confirmer le jeton
    F->>F: Marquer confirmé et consommer le jeton
    O->>F: Valider l’adhésion à l’entreprise
    N->>F: Envoyer le mot de passe puis recevoir un ticket court
    F-->>N: Défi aléatoire WSS
    N->>F: Preuve RSA-PSS et ticket
    F-->>N: Jeton de session révocable
```

## Distribution des clés, chiffrement et réception

```mermaid
sequenceDiagram
    participant A as Navigateur A
    participant R as Relais
    participant B as Navigateur B
    B->>R: Publier les deux clés publiques de son identité
    R->>A: Annuaire authentifié et clés publiques
    A->>A: Mémoriser la première paire et contrôler sa stabilité
    A->>A: AES-GCM et enveloppement OAEP de la clé pour A et B
    A->>A: Signature PSS de l’enveloppe et de son en-tête
    A->>R: Enveloppe chiffrée
    R->>R: Vérifier signature, destinataire et doublon avant stockage
    R->>B: Signaler une mise à jour puis livrer l’enveloppe
    B->>B: Vérifier clés, signature et tag puis déchiffrer
```

## Pièces jointes

```mermaid
flowchart LR
    F[Source locale] --> S[Fragments 64 Kio]
    S --> G[AES-GCM avec AAD et nonce d’index]
    G --> R[Fragments opaques stockés par le relais]
    S --> H[SHA-256 des condensats de fragments ordonnés]
    H --> E[Descripteur et clé dans un message E2EE]
    R --> V[Vérification des tags et de l’ordre dans le navigateur destinataire]
    E --> V
    V --> D[Fichier assemblé puis remis à l’utilisateur]
```

## Groupes et changement de destinataires

```mermaid
flowchart TD
    A[Le propriétaire choisit des identités vérifiées] --> B[Il signe une liste versionnée des membres]
    B --> C[Relais contrôle la signature et les permissions]
    C --> D[Les clients conservent la version authentifiée]
    D --> E[Les nouvelles enveloppes ciblent uniquement cette version]
    E --> F[Une modification de membres crée une nouvelle version]
    F --> B
```

## Laboratoire

```mermaid
flowchart LR
    U[Administrateur] -->|Sélection d’un scénario borné| A[Route du laboratoire]
    A --> T[Données et clés générées pour la simulation]
    T --> V[Vérification crypto et mesure réelle]
    V --> O[Résultat et journal]
    O --> W[Interface de laboratoire et CSV]
```

## Persistance

```mermaid
erDiagram
    ACCOUNTS ||--|| USERS : identity
    USERS ||--o{ MESSAGES : sender_or_recipient
    ACCOUNTS ||--|| BROWSER_IDENTITIES : signing_key
    ACCOUNTS ||--o{ ACCOUNT_TOKENS : scoped_tokens
    DEPARTMENTS ||--o{ ACCOUNTS : membership
    ROOMS ||--o{ ROOM_MEMBERS : members
    ROOMS ||--o{ SIGNED_ROOM_VERSIONS : versioned_roster
    ROOMS ||--o{ ROOM_EVENTS : deduplication
    ATTACHMENTS ||--o{ ATTACHMENT_CHUNKS : ordered_ciphertext
    ATTACHMENTS ||--o{ ATTACHMENT_READERS : access
    ACCOUNTS ||--o{ SECURITY_EVENTS : audit
```

Le navigateur garde séparément la clé d’usage protégée, les clés publiques approuvées, le cache des enveloppes et la file d’attente chiffrée. Les préférences de tri, d’archivage, de sourdine et de lecture sont locales au profil.
