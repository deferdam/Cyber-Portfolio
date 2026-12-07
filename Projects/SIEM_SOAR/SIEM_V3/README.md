# v3 - Multi-format et binaires détournés (LOTL)

> **Historique.** Cette page résume une ancienne version d'apprentissage. Le projet est devenu **Kyberen**, un SIEM/SOAR propriétaire dont le code source est privé. Elle ne décrit pas le produit actuel : voir [l'index](../README.md).

## Ce que cette version apportait

- Lecture syslog multi-format (RFC 3164/5424, CEF, NXLog, Winlogbeat).
- Arbre de processus et filiations parent-enfant suspectes.
- Règles sur les binaires système détournés (LOTL), avec étiquetage MITRE ATT&CK.
- Moteur en trois couches (signature, comportement, corrélation), avec isolation des erreurs par couche.
- Limites : pas encore de déduplication des signaux ni de référence de légitimité.

Périmètre défensif, environnement de lab. Aucun binaire malveillant hébergé.
