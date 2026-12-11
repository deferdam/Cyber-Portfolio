# Blue Team / SOC — Portfolio cybersécurité

## Pitch

Étudiant ingénieur en dernière année à Epitech, orienté cybersécurité avec un focus Blue Team
(SOC, détection, analyse de malwares). Créateur de **Kyberen**, un SIEM/SOAR né de ma formation SOC.
Je travaille dans un lab personnel isolé (VM Windows / Linux / Parrot) pour analyser des samples, reproduire
des scénarios SOC, écrire des règles de détection et documenter mes investigations de manière
structurée et éthique.

Site du portfolio : le dossier `docs/` (GitHub Pages).

---

## Kyberen — SIEM/SOAR

Kyberen est mon projet principal : un SIEM et un SOAR pour les petites entreprises. Il lit les
journaux sur la machine de l’entreprise, détecte les attaques, en fait des tickets et aide l’équipe
à les traiter. Il est né de ma formation SOC.

Kyberen est **propriétaire** : le code source est privé et n’est pas dans ce dépôt. Présentation
publique : [kyberen.com](https://kyberen.com).

Ce que fait la version 15.14 (décembre 2026), en mots simples :

- **Chiffrement des données par défaut**, avec un code de secours.
- **Autoprotection** contre les tentatives de couper ou d’aveugler l’outil.
- **IA locale** : aucune API de modèle cloud, les journaux ne quittent jamais la machine.
- **Réentraînement de l’IA encadré** : il passe par une validation humaine.
- **Autocontrôles de santé** : les administrateurs sont prévenus quand l’outil lui-même a un problème.
- **Détection Windows, Linux et cloud**, avec corrélation (règles SigmaHQ, MITRE ATT&CK et ATLAS).
- **Réponse sous contrôle humain** : un blocage d’adresse sur le pare-feu Windows, limité dans
  le temps et réversible, se lance sur un clic humain ; aucune action automatique dans cette version.
  Prévu : l’automatique, seulement pour les actions qu’un admin arme après une période de simulation.
  L’IA propose, un humain décide.

L’historique des versions d’apprentissage (v1 à v13.4), avant que le projet devienne Kyberen, est
résumé dans [`Projects/SIEM_SOAR/`](Projects/SIEM_SOAR/README.md).

---

## Parcours

Formation :

- **Epitech Paris** : cursus d’ingénieur (2022-2027), en dernière année.
- **ESCP Business School** : certificat d’entrepreneuriat (septembre-décembre 2026).
- **Université Keimyung** (Corée du Sud) : Big Data (2025-2026).

Sécurité :

- **TryHackMe SOC Level 1** : terminé (certificat, mars 2026).
- **En cours** : une formation en sécurité de l’IA.
- **Prévu** : certification BTL1 (Blue Team Level 1).

---

## Compétences techniques

- **Langages :** Python, C (lecture), Bash, Dart (projet mobile), Go (backend).
- **Systèmes & réseau :** Linux (Debian/Ubuntu), Windows, notions de réseaux (TCP/IP, DNS, WHOIS, ICMP).
- **Outils sécurité :** Wireshark, VirtualBox, Parrot, premiers usages de Ghidra (lecture statique basique) et Procmon (analyse comportementale).
- **Détection :** règles Sigma et YARA, MITRE ATT&CK et ATLAS, journaux Windows et Linux (via Kyberen).
- **Dev & projet :** Flutter, Firebase, APIs REST, bonnes pratiques de base (CORS, auth, stockage).

Je ne mets ici que ce que j’ai réellement utilisé sur des projets ou des labs.

---

## Ce que contient ce dépôt

| Dossier | Contenu |
| --- | --- |
| `malware-analysis/` | Analyse guidée d’un reverse shell Linux (ELF) : rapport, IOCs, captures, script de déchiffrement. Aucun binaire publié. |
| `yara/` | Règles YARA d’apprentissage, écrites à partir des notes d’analyse. |
| `Projects/SecureVault/` | Outil de chiffrement/déchiffrement de fichiers, modèle de menace, guide de sécurité, tests. |
| `Projects/Ransomware-Behavior-Detector/` | Détection comportementale de rançongiciel (règles puis apprentissage automatique) sur données synthétiques. |
| `Projects/SIEM_SOAR/` | Résumés des versions d’apprentissage v1 à v13.4, devenues Kyberen (code privé). |
| `tryhackme/` | Notes de progression TryHackMe (sans spoilers). |
| `tools/` | Ressources d’apprentissage YARA / Sigma. |
| `docs/` | Le site du portfolio (FR / EN), avec un petit mode CTF. |

---

## Règles éthiques & légales

- Aucun binaire malveillant, malware ou exploit exécutable n’est stocké dans ce dépôt.
- Aucune portion de code provenant d’un projet d’école privé, d’un travail d’équipe confidentiel ou d’un environnement professionnel n’est publiée sans autorisation.
- Les analyses de malwares sont réalisées **strictement dans un environnement isolé**, hors réseau public (VMs en Internal Network).
- Les exemples d’IOCs, règles YARA et Sigma sont pédagogiques et ne permettent pas de reproduire des actions malveillantes.
- Aucun nom, identifiant, ou donnée personnelle d’un membre d’équipe n’est publié.
- Le but du dépôt est **l’apprentissage**, la détection et la compréhension des menaces, jamais leur utilisation offensive.

## Autres projets techniques (hors cybersécurité)

Ce dépôt ne contient volontairement que mes travaux liés à la cybersécurité.
Mes projets d’école et projets systèmes restent privés, mais en voici un aperçu :

- **Projet EIP (arrêté)** — application mobile (Flutter) + backend (Go/Firebase), développée en équipe de 3.
- **AsmMiniLib** — réimplémentation de fonctions système bas niveau en assembleur.
- **RPG** — développement d’un jeu complet en C, architecture modulaire, moteur interne.
- **Corewar** — VM + assembleur + “warriors”, projet algorithmique avancé.
- **Neural Network** — implémentation d’un réseau de neurones from scratch.
- **Raytracer** — moteur 3D avec parsing de scène, éclairage, ombres et réflexion.
- **Zappy** — jeu réseau client-serveur multijoueur (C + réseau + IA basique).
- **Area** — automatisation de workflows type “IFTTT”.
- **Gomoku** — IA pour jeu de stratégie, heuristiques, algorithmes de recherche (minimax).

Ces projets sont conservés en **privé** (code complet disponible en entretien).

## Crédits & références

- Certains samples ou analyses guidées s’appuient sur des supports pédagogiques publics.
- Les analyses consistent en une reproduction méthodologique dans un lab isolé,
  avec une lecture orientée détection (SOC / Blue Team).
- Les sources pédagogiques sont publiques ou anonymisées lorsque nécessaire.
