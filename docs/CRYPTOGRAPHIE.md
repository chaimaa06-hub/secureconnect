# Code cryptographique utilisé dans SecureConnect

Cette page présente le code exécuté lors de la connexion, de l’envoi d’un message et du transfert d’un fichier. Le navigateur utilise Web Crypto. Le client Python et le relais utilisent PyCryptodome pour les opérations RSA et AES de leurs modules cryptographiques.

## Identité et connexion

Le navigateur crée deux paires RSA de 3 072 bits. La première sert à protéger la clé de chaque message avec RSA-OAEP et SHA-256. La seconde sert à signer avec RSA-PSS et SHA-256. Après génération, les clés privées utilisées par l’application sont importées comme non exportables et conservées dans IndexedDB. Lors de la connexion WebSocket, le navigateur signe le défi du serveur pour prouver qu’il possède la clé de signature. [Génération et stockage des clés](https://github.com/chaimaa06-hub/secureconnect/blob/c4a682445060da66759b2a14eb35466ffcc11d6bcbd758752d431cf0ef2f2107/web/src/crypto.ts#L102-L126) · [Appel lors de la connexion WebSocket](https://github.com/chaimaa06-hub/secureconnect/blob/c4a682445060da66759b2a14eb35466ffcc11d6bcbd758752d431cf0ef2f2107/web/src/session.ts#L44-L57)

```ts
export async function proof(identity: Identity, name: string, challenge: string, action = 'enterprise') {
  const fingerprint = await sha256(un64(identity.signing_key));
  return b64(await crypto.subtle.sign(PSS, identity.sign, utf8(AUTH + format([action, name, challenge, fingerprint]))));
}
```

## Chiffrement d’un message dans le navigateur

La fonction `seal` génère une clé AES aléatoire de 32 octets et un nonce de 12 octets par enveloppe. AES-256-GCM chiffre le contenu et authentifie l’en-tête. RSA-OAEP protège deux copies de la clé AES, une pour le destinataire et une pour l’expéditeur qui rouvre son historique. RSA-PSS signe ensuite l’enveloppe. [Fonction seal](https://github.com/chaimaa06-hub/secureconnect/blob/c4a682445060da66759b2a14eb35466ffcc11d6bcbd758752d431cf0ef2f2107/web/src/crypto.ts#L248-L271) · [Appel à l’envoi](https://github.com/chaimaa06-hub/secureconnect/blob/c4a682445060da66759b2a14eb35466ffcc11d6bcbd758752d431cf0ef2f2107/web/src/session.ts#L394-L405)

```ts
    const [encrypted, outgoing, incoming] = await Promise.all([
      crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: utf8(HEADER + format(pick(value, headers(value)))) }, aes, plaintext),
      crypto.subtle.encrypt(OAEP, sendKey, secret), crypto.subtle.encrypt(OAEP, receiveKey, secret),
    ]);
    const ciphertext = new Uint8Array(encrypted);
    Object.assign(value, { nonce: b64(nonce), ciphertext: b64(ciphertext.slice(0, -16)), tag: b64(ciphertext.slice(-16)),
      to_sender: b64(outgoing), to_recipient: b64(incoming) });
    value.signature = b64(await crypto.subtle.sign(PSS, own.sign, utf8(MESSAGE + format(pick(value, [...headers(value), ...bodyKeys])))));
```

À la réception, `open` contrôle les empreintes des clés et la signature. Le navigateur récupère la clé AES avec sa clé privée RSA et déchiffre le message. AES-GCM vérifie le tag d’authentification avant de restituer le contenu. Le relais vérifie la signature de l’enveloppe avant de la stocker. [Fonction open](https://github.com/chaimaa06-hub/secureconnect/blob/c4a682445060da66759b2a14eb35466ffcc11d6bcbd758752d431cf0ef2f2107/web/src/crypto.ts#L280-L302) · [Vérification par le relais](https://github.com/chaimaa06-hub/secureconnect/blob/c4a682445060da66759b2a14eb35466ffcc11d6bcbd758752d431cf0ef2f2107/secureconnect/web_app.py#L198-L210)

```ts
  const valid = await crypto.subtle.verify(PSS, await verificationKey(sender), un64(value.signature),
    utf8(MESSAGE + format(pick(value, [...headers(value), ...bodyKeys]))));
  if (!valid) throw new Error('The message signature is invalid.');
  const secret = await crypto.subtle.decrypt(OAEP, own.decrypt, un64(outgoing ? value.to_sender : value.to_recipient));
  if (secret.byteLength !== 32) throw new Error('Invalid message key length.');
  const aes = await crypto.subtle.importKey('raw', secret, 'AES-GCM', false, ['decrypt']);
  new Uint8Array(secret).fill(0);
  const plaintext = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: un64(value.nonce), additionalData: utf8(HEADER + format(pick(value, headers(value)))) },
    aes, join(un64(value.ciphertext), un64(value.tag)));
```

## Pièces jointes et groupes

Le navigateur génère une clé AES de 32 octets par fichier et chiffre des fragments de 64 Kio. L’index du fragment entre dans le nonce. L’identifiant du transfert, la taille du fichier, l’index et la taille du fragment sont authentifiés par AES-GCM. Le descripteur qui contient la clé du fichier est envoyé dans un message chiffré. Au téléchargement, le navigateur vérifie aussi l’empreinte SHA-256 de la suite ordonnée des condensats de fragments. [Paramètres par fragment](https://github.com/chaimaa06-hub/secureconnect/blob/c4a682445060da66759b2a14eb35466ffcc11d6bcbd758752d431cf0ef2f2107/web/src/crypto.ts#L319-L325) · [Envoi du fichier](https://github.com/chaimaa06-hub/secureconnect/blob/c4a682445060da66759b2a14eb35466ffcc11d6bcbd758752d431cf0ef2f2107/web/src/session.ts#L477-L506) · [Téléchargement et vérification](https://github.com/chaimaa06-hub/secureconnect/blob/c4a682445060da66759b2a14eb35466ffcc11d6bcbd758752d431cf0ef2f2107/web/src/session.ts#L509-L539)

```ts
        const content = await file.slice(index * sec.CHUNK, (index + 1) * sec.CHUNK).arrayBuffer();
        hashes.set(new Uint8Array(await crypto.subtle.digest('SHA-256', content)), index * 32);
        const encrypted = await crypto.subtle.encrypt(sec.fileParameters(id, file.size, index), key, content);
        await this.request('file_put', { id, index, payload: sec.b64(encrypted) });
```

Pour un groupe, le propriétaire signe la liste versionnée des membres avec RSA-PSS. Le client vérifie le manifeste et crée une enveloppe destinée à chaque autre membre de la version utilisée. [Signature et vérification du manifeste](https://github.com/chaimaa06-hub/secureconnect/blob/c4a682445060da66759b2a14eb35466ffcc11d6bcbd758752d431cf0ef2f2107/web/src/crypto.ts#L304-L317) · [Création des enveloppes](https://github.com/chaimaa06-hub/secureconnect/blob/c4a682445060da66759b2a14eb35466ffcc11d6bcbd758752d431cf0ef2f2107/web/src/session.ts#L391-L406)

## Mots de passe et sauvegarde des clés

Le serveur hache les mots de passe des comptes Enterprise avec Argon2id à l’inscription et vérifie le résultat à la connexion. SHA-256 sert également à calculer les empreintes des clés publiques et des jetons de compte. [Hachage à l’inscription web](https://github.com/chaimaa06-hub/secureconnect/blob/c4a682445060da66759b2a14eb35466ffcc11d6bcbd758752d431cf0ef2f2107/secureconnect/web_app.py#L359-L372) · [Vérification à la connexion](https://github.com/chaimaa06-hub/secureconnect/blob/c4a682445060da66759b2a14eb35466ffcc11d6bcbd758752d431cf0ef2f2107/secureconnect/enterprise_api.py#L321-L330) · [Configuration Argon2id](https://github.com/chaimaa06-hub/secureconnect/blob/c4a682445060da66759b2a14eb35466ffcc11d6bcbd758752d431cf0ef2f2107/secureconnect/accounts.py#L9-L16) · [Empreinte des jetons](https://github.com/chaimaa06-hub/secureconnect/blob/c4a682445060da66759b2a14eb35466ffcc11d6bcbd758752d431cf0ef2f2107/secureconnect/accounts.py#L58-L61)

```python
def verify_password(stored, submitted):
    try:
        return HASHER.verify(stored, submitted)
    except (VerificationError, InvalidHashError):
        return False
```

Lors de l’export d’une sauvegarde des clés dans le navigateur, PBKDF2-SHA-256 dérive une clé à partir de la phrase de récupération et d’un sel aléatoire. La sauvegarde est chiffrée avec AES-256-GCM. [Dérivation et chiffrement de la sauvegarde](https://github.com/chaimaa06-hub/secureconnect/blob/c4a682445060da66759b2a14eb35466ffcc11d6bcbd758752d431cf0ef2f2107/web/src/crypto.ts#L182-L198) · [Import de la sauvegarde](https://github.com/chaimaa06-hub/secureconnect/blob/c4a682445060da66759b2a14eb35466ffcc11d6bcbd758752d431cf0ef2f2107/web/src/crypto.ts#L200-L222)

```ts
  const material = await crypto.subtle.importKey('raw', utf8(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', iterations: 600000, salt }, material,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
```

## Implémentation Python

Le client Python appelle `seal` pour produire une enveloppe et `open_message` pour la vérifier et la déchiffrer. Dans `seal`, PyCryptodome chiffre le texte avec AES-256-GCM, protège la clé AES avec RSA-OAEP et signe l’enveloppe avec RSA-PSS. Le module fournit aussi un coffre d’identité protégé par scrypt et AES-GCM. [Chiffrement de l’enveloppe Python](https://github.com/chaimaa06-hub/secureconnect/blob/c4a682445060da66759b2a14eb35466ffcc11d6bcbd758752d431cf0ef2f2107/secureconnect/crypto.py#L82-L107) · [Vérification et ouverture](https://github.com/chaimaa06-hub/secureconnect/blob/c4a682445060da66759b2a14eb35466ffcc11d6bcbd758752d431cf0ef2f2107/secureconnect/crypto.py#L110-L141) · [Coffre d’identité](https://github.com/chaimaa06-hub/secureconnect/blob/c4a682445060da66759b2a14eb35466ffcc11d6bcbd758752d431cf0ef2f2107/secureconnect/crypto.py#L148-L170) · [Appel à l’envoi dans le client Python](https://github.com/chaimaa06-hub/secureconnect/blob/c4a682445060da66759b2a14eb35466ffcc11d6bcbd758752d431cf0ef2f2107/secureconnect/enterprise_client.py#L384-L395)

```python
    cipher = AES.new(content_key, AES.MODE_GCM, nonce=nonce)
    cipher.update(_header(value))
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    value.update(
        nonce=wire.encode(nonce), ciphertext=wire.encode(ciphertext), tag=wire.encode(tag),
        to_recipient=wire.encode(_oaep(peer_key).encrypt(content_key)),
        to_sender=wire.encode(_oaep(own_key.public_key()).encrypt(content_key)),
    )
    value["signature"] = wire.encode(pss.new(own_key).sign(_message_digest(value)))
```

## Tests existants

Les tests Python font un aller-retour de chiffrement et vérifient le rejet d’une enveloppe modifiée ou d’un tag invalide. Le dépôt contient également un test web avec trois navigateurs indépendants. [Tests cryptographiques Python](https://github.com/chaimaa06-hub/secureconnect/blob/c4a682445060da66759b2a14eb35466ffcc11d6bcbd758752d431cf0ef2f2107/tests/test_crypto.py#L14-L44) · [Test de la pile web](https://github.com/chaimaa06-hub/secureconnect/blob/c4a682445060da66759b2a14eb35466ffcc11d6bcbd758752d431cf0ef2f2107/tests/test_web.py#L342-L350)
