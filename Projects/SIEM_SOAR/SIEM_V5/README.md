# v5 - Pipeline Linux complet

> **Historique.** Cette page résume une ancienne version d'apprentissage. Le projet est devenu **Kyberen**, un SIEM/SOAR propriétaire dont le code source est privé. Elle ne décrit pas le produit actuel : voir [l'index](../README.md).

## Ce que cette version apportait

- Événements auditd au niveau noyau.
- Authentification Linux : SSH, PAM, sudo ; brute force SSH détecté par corrélation temporelle.
- Familles d'outils offensifs (vol d'identifiants, tunnels, mouvement latéral), exploits noyau, évasion de conteneur.
- Détection de rançongiciel adaptée à Linux.
- Modules de détection chargés selon le système d'exploitation.

Périmètre défensif, environnement de lab. Aucun binaire malveillant hébergé.
