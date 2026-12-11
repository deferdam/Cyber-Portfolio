"use strict";

const pages = document.querySelectorAll("[data-page]");
const buttons = document.querySelectorAll("[data-nav]");

function showPage(key) {
  pages.forEach(p => p.classList.toggle("is-active", p.dataset.page === key));
  buttons.forEach(b => b.classList.toggle("is-active", b.dataset.nav === key));
  document.body.classList.remove("menu-open");
  window.scrollTo(0, 0);

  // Close sidebar on mobile after navigation
  document.body.classList.remove("sidebar-open");
  const hb = document.getElementById("hamburger");
  if (hb) hb.setAttribute("aria-expanded", "false");
}

document.querySelectorAll(".card-link[data-nav]").forEach(btn => {
  btn.addEventListener("click", () => showPage(btn.dataset.nav));
});

document.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-nav]");
  if (btn) showPage(btn.dataset.nav);
});

// Hamburger toggle
const hamburger = document.getElementById("hamburger");
if (hamburger) {
  hamburger.addEventListener("click", () => {
    const open = document.body.classList.toggle("sidebar-open");
    hamburger.setAttribute("aria-expanded", open ? "true" : "false");
  });
}

// Close sidebar when clicking overlay area (outside sidebar)
document.addEventListener("click", (e) => {
  if (!document.body.classList.contains("sidebar-open")) return;
  const sidebar = document.getElementById("sidebar");
  const hb = document.getElementById("hamburger");
  if (!sidebar || !hb) return;

  const clickedInsideSidebar = sidebar.contains(e.target);
  const clickedHamburger = hb.contains(e.target);

  if (!clickedInsideSidebar && !clickedHamburger) {
    document.body.classList.remove("sidebar-open");
    hb.setAttribute("aria-expanded", "false");
  }
});

const I18N = {
  fr: {
    // global
    open: "Ouvrir",
    back: "Retour",
    legal: "Contenu défensif et éducatif uniquement. Aucun binaire malveillant n’est hébergé.",
    doc_open_github: "Ouvrir sur GitHub",
    doc_open_raw: "Ouvrir en brut",
    btn_open_progress: "Ouvrir les notes de progression",
    open_progress: "Ouvrir les notes de progression",
    btn_back: "Retour",
    btn_open: "Ouvrir",

    // leads / headers
    overview_lead: "Je me concentre sur les fondamentaux Blue Team : triage malware, analyse orientée détection et workflows SOC. Je maintiens un lab isolé (Windows/Linux/Parrot), publie des write-ups structurés et développe Kyberen, un SIEM/SOAR né de ma formation SOC.",
    projects_lead: "Sélection organisée. Tout est défensif et documenté. Aucun binaire malveillant n’est hébergé.",
    malware_lead: "Reproduit dans un lab isolé, avec une approche orientée détection : IOCs, comportements, et conclusions défensives.",
    soc_lead: "Exercices type SOC : bases réseau, approche triage de logs, playbooks simples et idées de détection.",
    thm_lead: "Progression et notes défensives. Pas de spoilers complets.",

    // sidebar
    nav_overview: "Vue d’ensemble",
    nav_projects: "Projets",
    nav_malware: "Analyse malware",
    nav_soc: "SOC Labs",
    nav_thm: "TryHackMe",
    nav_contact: "Contact",

    // projects
    projects_title: "Projets",
    proj_malware_title: "Analyse malware : reverse shell Linux ELF",
    proj_malware_desc: "Configuration C2 chiffrée, notes de déchiffrement XOR, apprentissage YARA basique.",
    proj_yara_title: "Règles YARA (apprentissage)",
    proj_yara_desc: "Petites signatures défensives construites à partir des notes d’analyse.",
    proj_siem_title: "SOAR",
    detect: "Ingestion de logs Sysmon / PowerShell Script Block (Event ID 4104). Matching sur règles Sigma. Score de risque 0–100 par agrégation pondérée d'indicateurs comportementaux.",
    response: "Sortie JSON structurée avec classification (Execution / Persistence / Privilege Escalation). Limitations assumées : condition 1 of selection*, faux positifs connus sur scripts admin légitimes.",
  

    // malware section
    scope_title: "Périmètre",
    scope_b1: "Aucun binaire malware publié.",
    scope_b2: "Uniquement texte, captures, notes et pseudocode.",
    scope_b3: "Intention strictement défensive.",
    malware_writeup_title: "Reverse shell Linux ELF - write-up",
    malware_writeup_desc: "Notes de reverse + script de déchiffrement + apprentissage YARA.",

    // SOC
    soc_labs_title: "SOC Labs",
    soc_labs_desc: "Exercices style SOC : bases réseau, triage de logs, playbooks simples et idées de détection.",
    soc_writeup_title: "Write-up SOC / réseau",
    soc_writeup_desc: "DNS, WHOIS, ICMP, couches TCP/IP - notes structurées.",

    // TryHackMe
    thm_status_title: "Statut",
    thm_status_b1: "SOC Level 1 : terminé (certificat, mars 2026)",
    thm_status_b2: "En cours : une formation en sécurité de l'IA. Prévu : certification BTL1",
    thm_status_b3: "Classement : top 3%",
    thm_about: "TryHackMe est une plateforme pratique avec des labs guidés et des scénarios type SOC. Je l’utilise pour m’entraîner au triage d’alertes, aux fondamentaux réseau et aux workflows défensifs.",

    // featured
    featured_title: "Projets mis en avant",
    featured_projects_title: "Projets mis en avant",
    feat_vault_title: "Secure File Vault",
    feat_vault_desc: "Outil chiffrement/déchiffrement + threat model + guidelines sécurité.",
    feat_rbd_title: "Ransomware Behavior Detector",
    feat_rbd_desc: "Idée de détection basée sur le comportement + documentation (périmètre défensif).",
    feat_elf_title: "Reverse Shell Linux ELF - analyse",
    feat_elf_desc: "Notes statiques + dynamique basique, extraction d’IOC, conclusions orientées détection.",

    // mini blocks
    current_focus_title: "Focus actuel",
    mini_focus_title: "Focus actuel",
    mini_focus_text: "Approche détection, bases d’analyse malware, scénarios SOC",
    lab_title: "Lab",
    mini_lab_title: "Lab",
    mini_lab_text: "VM uniquement, isolé, pas de réseau public ; périmètre défensif",
    output_title: "Livrables",
    mini_output_title: "Livrables",
    mini_output_text: "Write-ups, IOCs, apprentissages YARA/Sigma",

    // sidebar / badges
    sidebar_role: "Étudiant ingénieur cybersécurité - Blue Team, créateur de Kyberen",
    badge_soc: "Orienté SOC",
    badge_thm: "TryHackMe top 3%",

    // doc page
    doc_open_github: "Ouvrir sur GitHub",
    doc_open_raw: "Ouvrir en brut",
    doc_note: "Cette page pointe vers le Markdown correspondant dans le dépôt. Aucun binaire n’est hébergé.",

    // siem
    siem_card_title: "Kyberen - SIEM/SOAR (v15.14)",
    siem_card_desc: "SIEM/SOAR propriétaire pour les petites entreprises, né de ma formation SOC. IA locale, données chiffrées par défaut, détection Windows, Linux et cloud ; un humain décide de chaque action de réponse.",
    siem_title: "Kyberen",
    siem_lead: "Kyberen est mon projet principal : un SIEM et un SOAR pour les petites entreprises, né de ma formation SOC. Il lit les journaux sur la machine de l'entreprise, détecte les attaques, en fait des tickets et aide l'équipe à les traiter. Kyberen est propriétaire : son code source est privé et n'est pas dans ce dépôt.",
    siem_scope_title: "Ce que fait la version 15.14 (décembre 2026)",
    siem_arch_b1: "Données chiffrées par défaut, avec un code de secours.",
    siem_arch_b2: "Autoprotection contre les tentatives de couper ou d'aveugler l'outil.",
    siem_arch_b3: "IA locale : aucune API de modèle cloud, les journaux ne quittent jamais la machine.",
    siem_arch_b4: "Réentraînement de l'IA encadré : il passe par une validation humaine.",
    siem_arch_b5: "Autocontrôles de santé : les administrateurs sont prévenus quand l'outil lui-même a un problème.",
    siem_arch_b6: "Détection Windows, Linux et cloud, avec corrélation (règles SigmaHQ, MITRE ATT&CK et ATLAS).",
    siem_versions_title: "Historique des versions (apprentissage)",
    siem_v1_title: "v1 - Sigma Engine",
    siem_v1_desc: "Première version fonctionnelle. Détection Script Block PowerShell + scoring comportemental ransomware. Fichier YAML unique.",
    siem_v3_title: "v3 - Multi-format + LOTL",
    siem_v3_desc: "Syslog multi-format (RFC 3164/5424, CEF), process tree, 8 règles LOTL, spawn suspects, tagging MITRE ATT&CK. Moteur 3 couches.",
    siem_v4_title: "v4 - Persistance + Privesc + Linux",
    siem_v4_desc: "Chargeur Sigma multi-fichiers. Persistance Windows (clés Run, abonnements WMI), élévation de privilèges (contournement UAC, vol d'identifiants), commandes Linux suspectes.",
    siem_v5_title: "v5 - Pipeline Linux complet",
    siem_v5_desc: "Détection auditd au niveau noyau, authentification PAM/SSH, familles d'outils offensifs, exploits noyau, évasion de conteneur. Moteur conditionnel par OS.",
    siem_v6_title: "v6 - Enrichissement & baseline IA",
    siem_v6_desc: "Enrichissement des signaux, déduplication, et baseline statistique pour le scoring d'anomalies. Suite de tests d'intégration.",
    siem_v7_title: "v7 - Détection email & phishing",
    siem_v7_desc: "Détection sur emails : pièces jointes malveillantes, indicateurs de phishing, parsing des messages.",
    siem_v8_title: "v8 - SOAR & dashboard web",
    siem_v8_desc: "Couche SOAR : playbooks, orchestrateur, tickets, actions de réponse. Serveur web Flask + interface SPA.",
    siem_v9_title: "v9 - Ingestion multi-source & showcase",
    siem_v9_desc: "Lecteurs CSV, Elastic ECS, Windows EVTX, PCAP, Snort. Mode showcase avec streaming des tickets.",
    siem_v10_title: "v10 - Durcissement serveur & sécurité",
    siem_v10_desc: "Chiffrement au repos (Fernet), défense injection, anti-C2 (pas de SSRF, CSP), hôte read-only. Fondations d'authentification.",
    siem_v11_title: "v11 - Multi-utilisateur & MFA",
    siem_v11_desc: "Comptes (argon2id), sessions, MFA TOTP + FIDO2/WebAuthn (YubiKey), panneau admin four-eyes, TLS, réponse active.",
    siem_v12_title: "v12 - Triage IA & sécurité IA",
    siem_v12_desc: "Classifieur déterministe (Naive Bayes), échelle d'autonomie graduée, provenance anti-empoisonnement, container de tickets IA. L'IA ne décide jamais seule d'une action.",
    siem_v13_title: "v13.4 - Split produit & triage IA",
    siem_v13_desc: "Triage déterministe Naive Bayes (TP/FP/bénin) qui escalade vers revue humaine sans jamais relabelliser ; app desktop PySide6 + SPA Flask ; cinq variantes produit (SIEM Local/Réseau/Multi, SOAR Local/Multi) filtrées par un registre de profils validé au démarrage. 1 100+ tests automatisés.",
    siem_arch_b7: "Réponse sous contrôle humain : un blocage d'adresse sur le pare-feu Windows, limité dans le temps et réversible, se lance sur un clic humain ; aucune action automatique dans cette version. Prévu : l'automatique, seulement pour les actions qu'un admin arme après une période de simulation. L'IA propose, un humain décide.",
    siem_site_link: "Présentation publique : kyberen.com",
    siem_versions_note: "Versions d'apprentissage v1 à v13.4, avant que le projet devienne Kyberen. Chaque page est un résumé court ; elle ne décrit pas le produit actuel.",
    mini_kyb_title: "Projet principal",
    mini_kyb_text: "Kyberen, un SIEM/SOAR propriétaire",
  },

  en: {
    // global
    open: "Open",
    back: "Back",
    legal: "Defensive & educational content only. No malware binaries hosted.",
    doc_open_github: "Open on GitHub",
    doc_open_raw: "Open raw",
    btn_open_progress: "Open progress notes",
    open_progress: "Open progress notes",
    btn_back: "Back",
    btn_open: "Open",

    // leads / headers
    projects_lead: "Curated selection. Everything is defensive and documented. No malicious binaries are hosted.",
    malware_lead: "Reproduced in an isolated lab, with a detection-oriented mindset: IOCs, behaviours, and defensive takeaways.",
    soc_lead: "SOC-style exercises: network basics, log triage mindset, simple playbooks, and detection ideas.",
    thm_lead: "Training progress and defensive notes. No full spoilers.",
    overview_lead: "I focus on Blue Team fundamentals: malware triage, detection-oriented analysis, and SOC workflows. I maintain an isolated lab (Windows/Linux/Parrot), publish structured write-ups and build Kyberen, a SIEM/SOAR born from my SOC training.",

    // sidebar
    nav_overview: "Overview",
    nav_projects: "Projects",
    nav_malware: "Malware Analysis",
    nav_soc: "SOC Labs",
    nav_thm: "TryHackMe",
    nav_contact: "Contact",

    // projects
    projects_title: "Projects",
    proj_malware_title: "Malware analysis: Linux ELF reverse shell",
    proj_malware_desc: "Encrypted C2 config, XOR decryption notes, basic YARA learning.",
    proj_yara_title: "YARA rules (learning)",
    proj_yara_desc: "Small defensive signatures built from analysis notes.",
    threat: "Behavioral detection on Windows logs: suspicious PowerShell execution and simulated ransomware activity in an isolated lab environment.",
    detect: "Log ingestion from Sysmon / PowerShell Script Block (Event ID 4104). Sigma rule matching. Risk score 0–100 via weighted behavioral indicator aggregation.",
    response: "Structured JSON output with classification (Execution / Persistence / Privilege Escalation). Known limits: 1 of selection* condition, false positives on legitimate admin scripts.",

    // malware section
    scope_title: "Scope",
    scope_b1: "No malware binaries published.",
    scope_b2: "Text, screenshots, notes, and pseudocode only.",
    scope_b3: "Defensive intent only.",
    malware_writeup_title: "Linux ELF reverse shell - write-up",
    malware_writeup_desc: "Reverse engineering notes + decryption script + YARA learning.",

    // SOC
    soc_labs_title: "SOC Labs",
    soc_labs_desc: "SOC-style exercises: network basics, log triage mindset, simple playbooks, and detection ideas.",
    soc_writeup_title: "SOC / network write-up",
    soc_writeup_desc: "DNS, WHOIS, ICMP, TCP/IP layers - structured notes.",

    // TryHackMe
    thm_status_title: "Status",
    thm_status_b1: "SOC Level 1: completed (certificate, March 2026)",
    thm_status_b2: "In progress: an AI security course. Planned: BTL1 certification",
    thm_status_b3: "Ranking: top 3%",
    thm_about: "TryHackMe is a hands-on platform with guided labs and SOC-style scenarios. I use it to practice alert triage, network fundamentals, and defensive workflows.",

    // featured
    featured_title: "Featured projects",
    featured_projects_title: "Featured projects",
    feat_vault_title: "Secure File Vault",
    feat_vault_desc: "File encryption/decryption tool + threat model + security guidelines.",
    feat_rbd_title: "Ransomware Behavior Detector",
    feat_rbd_desc: "Behavior-based detection idea + documentation (defensive scope).",
    feat_elf_title: "Linux ELF Reverse Shell - analysis",
    feat_elf_desc: "Static + basic dynamic notes, IOC extraction, detection-oriented conclusions.",

    // mini blocks
    current_focus_title: "Current focus",
    mini_focus_title: "Current focus",
    mini_focus_text: "Detection mindset, malware analysis basics, SOC scenarios",
    lab_title: "Lab",
    mini_lab_title: "Lab",
    mini_lab_text: "VM-only, isolated, no public network; defensive scope",
    output_title: "Output",
    mini_output_title: "Output",
    mini_output_text: "Write-ups, IOCs, YARA/Sigma learning artefacts",

    // sidebar / badges
    sidebar_role: "Engineering student, cybersecurity - Blue Team, creator of Kyberen",
    badge_soc: "SOC-oriented",
    badge_thm: "TryHackMe top 3%",

    // doc page
    doc_open_github: "Open on GitHub",
    doc_open_raw: "Open raw",
    doc_note: "This page links to the corresponding Markdown in the repository. No binaries are hosted.",

    // siem
    siem_card_title: "Kyberen - SIEM/SOAR (v15.14)",
    siem_card_desc: "Proprietary SIEM/SOAR for small businesses, born from my SOC training. Local AI, data encrypted by default, Windows, Linux and cloud detection; a human decides every response action.",
    siem_title: "Kyberen",
    siem_lead: "Kyberen is my main project: a SIEM and SOAR for small businesses, born from my SOC training. It reads logs on the company's own machine, detects attacks, turns them into tickets and helps the team handle them. Kyberen is proprietary: its source code is private and is not in this repository.",
    siem_scope_title: "What version 15.14 (December 2026) does",
    siem_arch_b1: "Data encrypted by default, with a recovery code.",
    siem_arch_b2: "Self-protection against attempts to switch the tool off or blind it.",
    siem_arch_b3: "Local AI: no cloud model API, logs never leave the machine.",
    siem_arch_b4: "Supervised AI retraining: it goes through human approval.",
    siem_arch_b5: "Health self-checks: administrators are told when the tool itself has a problem.",
    siem_arch_b6: "Windows, Linux and cloud detection with correlation (SigmaHQ rules, MITRE ATT&CK and ATLAS).",
    siem_versions_title: "Version history (learning)",
    siem_v1_title: "v1 - Sigma Engine",
    siem_v1_desc: "First working version. PowerShell Script Block detection + ransomware behavioral scoring. Single YAML rule file.",
    siem_v3_title: "v3 - Multi-format + LOTL",
    siem_v3_desc: "Multi-format syslog (RFC 3164/5424, CEF), process tree, 8 LOTL rules, suspicious spawns, MITRE ATT&CK tagging. 3-layer engine.",
    siem_v4_title: "v4 - Persistence + Privesc + Linux",
    siem_v4_desc: "Multi-file Sigma loader. Windows persistence (Run keys, WMI subscriptions), privilege escalation (UAC bypass, credential theft), suspicious Linux commands.",
    siem_v5_title: "v5 - Full Linux Pipeline",
    siem_v5_desc: "Auditd kernel-level detection, PAM/SSH authentication, offensive tool families, kernel exploits, container escape. OS-conditional engine.",
    siem_v6_title: "v6 - Enrichment & AI baseline",
    siem_v6_desc: "Signal enrichment, deduplication, and statistical baseline anomaly scoring. Integration test suite.",
    siem_v7_title: "v7 - Email & phishing detection",
    siem_v7_desc: "Email detection: malicious attachments, phishing indicators, message parsing.",
    siem_v8_title: "v8 - SOAR & web dashboard",
    siem_v8_desc: "SOAR layer: playbooks, orchestrator, tickets, response actions. Flask web server + SPA dashboard.",
    siem_v9_title: "v9 - Multi-source ingestion & showcase",
    siem_v9_desc: "CSV, Elastic ECS, Windows EVTX, PCAP, Snort readers. Showcase mode with ticket streaming.",
    siem_v10_title: "v10 - Server hardening & security",
    siem_v10_desc: "Encryption at rest (Fernet), injection defense, anti-C2 (no SSRF, CSP), read-only host posture. Authentication foundations.",
    siem_v11_title: "v11 - Multi-user & MFA",
    siem_v11_desc: "Accounts (argon2id), sessions, TOTP + FIDO2/WebAuthn MFA (YubiKey), four-eyes admin panel, TLS, active response.",
    siem_v12_title: "v12 - AI triage & AI security",
    siem_v12_desc: "Deterministic classifier (Naive Bayes), graduated autonomy ladder, anti-poisoning provenance, AI ticket container. The AI never acts on its own.",
    siem_v13_title: "v13.4 - Product split & AI triage",
    siem_arch_b7: "Human-controlled response: blocking an address on the Windows firewall, time-limited and reversible, starts on a human click; no automatic action in this version. Planned: automatic only for the actions an admin arms after a simulation period. The AI proposes, a human decides.",
    siem_site_link: "Public presentation: kyberen.com",
    siem_versions_note: "Learning versions v1 to v13.4, before the project became Kyberen. Each page is a short summary; it does not describe the current product.",
    mini_kyb_title: "Main project",
    mini_kyb_text: "Kyberen, a proprietary SIEM/SOAR",
    siem_v13_desc: "Deterministic Naive Bayes triage (TP/FP/benign) that escalates to review and never relabels; PySide6 desktop app + Flask SPA; five product variants (SIEM Local/Network/Multi, SOAR Local/Multi) gated by a declarative profile registry validated at startup. 1,100+ automated tests.",
  }
};

function applyLang(lang) {
  lang = (lang === "en") ? "en" : "fr"; // force only fr/en
  const dict = I18N[lang] || I18N.en;

  // translate UI strings
  document.querySelectorAll("[data-i18n]").forEach(el => {
    const key = el.getAttribute("data-i18n");
    if (dict[key]) el.textContent = dict[key];
  });

// update doc links based on language (+ title + proj)
  document.querySelectorAll("[data-doc-en][data-doc-fr]").forEach(a => {
    const doc = (lang === "fr") ? a.getAttribute("data-doc-fr") : a.getAttribute("data-doc-en");
    const title = (lang === "fr") ? a.getAttribute("data-title-fr") : a.getAttribute("data-title-en");
    const proj = a.getAttribute("data-proj");

    const qs = new URLSearchParams();
    qs.set("doc", doc);
    qs.set("lang", lang);

    if (title) qs.set("title", title);   // title is already URL-encoded in your HTML
    if (proj) qs.set("proj", proj);

    // IMPORTANT: title already encoded -> avoid double-encoding
    const href = `./doc.html?doc=${encodeURIComponent(doc)}&lang=${encodeURIComponent(lang)}`
      + (title ? `&title=${title}` : "")
      + (proj ? `&proj=${encodeURIComponent(proj)}` : "");

    a.setAttribute("href", href);
  });


  // highlight selected flag
  document.querySelectorAll(".lang-btn").forEach(btn => {
    btn.classList.toggle("is-active", btn.getAttribute("data-lang") === lang);
  });

  localStorage.setItem("lang", lang);
}


const savedLang = localStorage.getItem("lang") || "fr";
applyLang(savedLang);

document.querySelectorAll(".lang-btn").forEach(btn => {
  btn.addEventListener("click", () => applyLang(btn.getAttribute("data-lang")));
});

function resolveDocForLang(path, lang) {
  if (!path) return path;
  if (lang === "en") {
    if (path.endsWith(".en.md")) return path;
    if (path.endsWith(".md")) return path.replace(/\.md$/, ".en.md");
    return path;
  }
  // fr default
  if (path.endsWith(".en.md")) return path.replace(/\.en\.md$/, ".md");
  return path;
}

function applyDocLinksLang(lang) {
  document.querySelectorAll("a[data-doc]").forEach(a => {
    const base = a.getAttribute("data-doc");
    const resolved = resolveDocForLang(base, lang);
    a.setAttribute("href", `./doc.html?doc=${encodeURIComponent(resolved)}`);
  });
}

