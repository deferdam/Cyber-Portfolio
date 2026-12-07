# v11 - Multi-utilisateur et double authentification

> **Historique.** Cette page résume une ancienne version d'apprentissage. Le projet est devenu **Kyberen**, un SIEM/SOAR propriétaire dont le code source est privé. Elle ne décrit pas le produit actuel : voir [l'index](../README.md).

## Ce que cette version apportait

- Comptes (mots de passe hachés avec argon2id) et sessions.
- Double authentification TOTP et FIDO2/WebAuthn (clé matérielle).
- Validation à deux personnes pour les actions d'administration sensibles.
- TLS.

Périmètre défensif, environnement de lab. Aucun binaire malveillant hébergé.
