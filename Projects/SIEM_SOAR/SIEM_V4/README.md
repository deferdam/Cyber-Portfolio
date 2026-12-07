# v4 - Persistance, élévation de privilèges, Linux

> **Historique.** Cette page résume une ancienne version d'apprentissage. Le projet est devenu **Kyberen**, un SIEM/SOAR propriétaire dont le code source est privé. Elle ne décrit pas le produit actuel : voir [l'index](../README.md).

## Ce que cette version apportait

- Règles Sigma rangées par domaine, chargées depuis plusieurs fichiers.
- Persistance Windows : clés Run, abonnements WMI, dossier de démarrage.
- Élévation de privilèges : ajout au groupe administrateurs, contournement UAC, vol d'identifiants.
- Commandes Linux suspectes : setuid, cron, shell inversé.
- Couverture MITRE ATT&CK élargie.

Périmètre défensif, environnement de lab. Aucun binaire malveillant hébergé.
