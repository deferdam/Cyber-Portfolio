# v1 - Moteur Sigma

> **Historique.** Cette page résume une ancienne version d'apprentissage. Le projet est devenu **Kyberen**, un SIEM/SOAR propriétaire dont le code source est privé. Elle ne décrit pas le produit actuel : voir [l'index](../README.md).

## Ce que cette version apportait

- Première version fonctionnelle, écrite en Python.
- Détection des Script Blocks PowerShell (Event ID 4104) par règles Sigma.
- Score comportemental de rançongiciel.
- Score de risque de 0 à 100 et sortie JSON structurée.
- Limite assumée : faux positifs connus sur des scripts d'administration légitimes.

Périmètre défensif, environnement de lab. Aucun binaire malveillant hébergé.
