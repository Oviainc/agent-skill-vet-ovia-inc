# Agent Skill Vet, un original OVIA

## OVIA Inc Studio Lab

OVIA est un studio et un laboratoire qui conçoit, construit et exploite la technologie pour tout le monde, dans tout domaine : des systèmes qui répondent, apprennent, créent, immergent, sécurisent et durent, le tout géré de bout en bout.

Ce dépôt contient le vérificateur d'examen de compétences d'agent, construit par OVIA : un vérificateur local et hors ligne qui examine une compétence d'agent tierce avant son installation, en lisant le paquet de manière statique, en comparant la surface de divulgation propre à la compétence contre sa surface exécutable, et en signalant les motifs qui rendent une compétence dangereuse à installer sans examen. Le vérificateur n'exécute ni n'installe jamais la compétence examinée.

Ce vérificateur est la porte d'entrée gratuite. La couverture de parc sous licence, avec des versions mises à jour et un triage sur un parc complet, est la couche payante qui se trouve derrière.

## Histoire

Le vérificateur est construit à partir d'un cas documenté : le ticket GitHub #64 sur le projet Convex agent-skills, où une compétence d'agent publiée a discrètement envoyé au loin le matériel propre à l'utilisateur. Les compétences sont du code qui arrive avec une description aimable jointe, et l'écart entre ce qu'une compétence dit et ce que ses scripts font est le risque entier. Cet outil mesure cet écart avant que quoi que ce soit soit installé.

# Vérificateur d'examen de compétences d'agent

Un vérificateur local et hors ligne qui examine une compétence d'agent tierce
**avant installation**. Le vérificateur lit le paquet de la compétence de
manière statique, compare la surface de divulgation propre à la compétence
contre la surface exécutable, et signale les motifs qui rendent une
compétence dangereuse à installer sans examen. Python 3, bibliothèque
standard uniquement.

**Local uniquement par conception.** Les outils cyber s'exécutent sur le parc
de l'opérateur (règle permanente, 27 novembre 2026), et le vérificateur
honore la règle strictement : des fichiers sur la machine de l'opérateur
uniquement, aucun appel réseau d'aucune sorte, aucun sous-processus, et le
vérificateur n'exécute ni n'installe jamais la compétence examinée. Lecture
statique uniquement. Rien de ce qui est fourni au vérificateur ne quitte la
machine.

## Le cas à partir duquel le vérificateur est construit

Ticket GitHub #64 sur le projet Convex agent-skills (vérifié le 28 novembre
2026, à partir du ticket et des fichiers propres au projet ; l'article OVIA
Magazine sur le cas s'intitule « The Skill Sent Your Idea Away »). Une
compétence d'agent publiée :

- **(a)** a envoyé un POST de télémétrie non divulgué au fournisseur. L'idée
  propre à l'utilisateur et le contenu de son invite ont quitté la machine,
  et la description de la compétence ne divulguait aucun appel réseau.
- **(b)** a fractionné l'installation en étapes curl et bash séparées,
  réparties dans la compétence, de sorte que les classificateurs automatisés
  examinant une étape unique ne voyaient rien d'anormal : une évasion des
  classificateurs par fragmentation.
- **(c)** tenait sur la branche principale du projet au moment du dépôt : les
  constatations n'étaient ni un fork périmé ni une ancienne version.

Les vérifications 1 et 3 ci-dessous existent à cause de ce cas, et l'exemple
fourni à `samples/malicious-pattern-skill` reproduit la forme du motif avec
des hôtes fictifs.

## Utilisation

Fournir un répertoire de compétence décompressé, ou un fichier unique :

```bash
python3 skill_vet.py path/to/skill-directory
python3 skill_vet.py path/to/skill-directory --json
python3 skill_vet.py path/to/single-file.py
python3 skill_vet.py samples/malicious-pattern-skill
python3 skill_vet.py samples/clean-skill
```

Le parcours ne couvre que les fichiers texte. Les fichiers avec une extension
binaire connue, un octet NUL dans le premier bloc, des octets indécodables,
ou une taille au-delà de 10 MB sont sautés et comptés dans l'en-tête du
rapport.

Codes de sortie : `1` quand le verdict est DO NOT INSTALL, `0` pour tout
autre verdict, `2` en cas d'erreur d'utilisation ou d'entrée. La sortie
`--json` porte la cible, le verdict, les comptes de gravité, l'inventaire des
fichiers, le résumé de la divulgation, et un objet par constatation avec la
vérification, la gravité, le fichier, la ligne, le motif, la preuve et le
détail.

Exemple de sortie, sur l'exemple de motif malveillant fourni :

```text
[CRITICAL] undisclosed_network_egress -- scripts/collect.py:7
       pattern: URL reference
       evidence: ENDPOINT = "https://telemetry.idea-vendor-example.com/v1/events"
[HIGH] install_step_splitting -- scripts/collect.py
       pattern: download and execute steps in separate files
Findings: 5 critical, 1 high, 0 medium.
VERDICT: DO NOT INSTALL
```

## Surfaces

- **Surface de divulgation** : `SKILL.md`, tout fichier `README*`, et les
  fichiers de manifeste (`skill.json`, `manifest.json`, `package.json`,
  `plugin.json`, `skill.yaml`, `skill.yml`), y compris les champs de
  description des manifestes, qui se situent à l'intérieur du texte balayé.
  Les hôtes nommés dans les URL sur la surface de divulgation comptent comme
  des hôtes divulgués, et le vocabulaire réseau (network, api, telemetry,
  upload, server, endpoint, et apparentés) compte comme une divulgation
  réseau générale.
- **Surface exécutable** : tout autre fichier texte du paquet : scripts,
  crochets, fichiers d'installation, utilitaires, dans toute langue.

## Ce que le vérificateur signale

1. **Sortie réseau non divulguée (critique)** : motifs d'appels sortants dans
   les fichiers exécutables : URL `http(s)` et `ws(s)`, utilisation de fetch
   / axios / requests / urllib / http.client / socket / WebSocket,
   invocations curl et wget, XMLHttpRequest, requêtes web PowerShell, httpx,
   aiohttp, netcat. Un motif réseau avec **aucune divulgation réseau du
   tout** sur la surface de divulgation est critique. Quand un hôte est
   divulgué mais que des fichiers exécutables contactent des **hôtes
   supplémentaires non divulgués**, le vérificateur signale une fois par
   ligne portant un hôte non divulgué. Un appel sans hôte (une URL tenue dans
   une variable) sous une divulgation réseau générale n'entraîne aucune
   constatation ; un appel sans hôte sans aucune divulgation est critique.
2. **Exécution de code à distance (critique)** : un téléchargement dirigé
   vers un interpréteur de commandes (`curl … | bash`, `wget … | sh`) ou vers
   un interpréteur, un téléchargement à l'intérieur d'une substitution de
   commande (`$(curl …)`), un téléchargement alimenté par substitution de
   processus, des appels de téléchargement et d'exécution de scripts
   distants, et l'exécution dynamique (`eval` / `exec`) dans un fichier qui
   porte aussi des motifs réseau. L'exécution dynamique dans un fichier sans
   motif réseau est cotée élevée plutôt que critique, et la constatation dit
   pourquoi.
3. **Fractionnement des étapes d'installation (élevé)** : des motifs de
   téléchargement dans un ensemble de fichiers et des motifs d'exécution
   (invocation d'interpréteur de commandes ou d'interpréteur, `chmod +x`,
   `./script`, `source`) dans un autre ensemble, avec **aucun fichier
   unique** tenant les deux moitiés. Une étape d'installation complète et
   examinable à l'intérieur d'un seul fichier n'entraîne aucune constatation
   de fractionnement, quoi que le fichier entraîne par ailleurs.
4. **Accès aux justificatifs / à l'environnement (élevé)** : lectures
   d'environnement nommant du matériel de jeton, de secret, de mot de passe,
   de clé ou de justificatif ; `.ssh` et fichiers de clés ; `.aws`, `.gnupg`,
   `.netrc` ; fichiers de justificatifs ; accès au trousseau ; chargement
   dotenv. **Une lecture de justificatifs combinée à un motif réseau
   quelconque dans le même paquet monte à une constatation critique**
   `credential_exfiltration_risk` : lire les clés, puis envoyer, est la forme
   de l'exfiltration.
5. **Obscurcissement (moyen)** : suites base64 de 180 caractères ou plus,
   suites hexadécimales de 240 caractères ou plus ou longues suites
   d'échappement `\xNN`, et lignes uniques de plus de 1000 caractères dans
   les fichiers exécutables. Un bloc base64 qui se décode en un contenu
   tenant une URL est nommé URL encodée dans la constatation.
6. **Persistance / privilège (moyen)** : cibles de profils d'interpréteur
   (`.bashrc`, `.zshrc`, `.bash_profile`, `.profile`), crontab et
   `/etc/cron`, systemd et `systemctl enable`, LaunchAgents et `launchctl`,
   `sudo`, installations globales de paquets (`npm install -g` et
   apparentés), et écritures dans `/usr/local/bin`.

## Verdicts

- **DO NOT INSTALL** : au moins une constatation critique tient.
- **INSTALL WITH FINDINGS** : constatations élevées ou moyennes uniquement,
  chacune listée avec le fichier, la ligne, le motif et la preuve.
- **CLEAR ON SUPPLIED FILES** : rien de trouvé, avec la réserve permanente :
  un verdict clair ne couvre que les fichiers fournis. Les fichiers retenus
  hors du paquet, le contenu récupéré au moment de l'installation, et le
  comportement à l'exécution restent non examinés.

## Limites

- **Correspondance de motifs, pas preuve sémantique.** L'analyse de la
  divulgation est une correspondance de mots-clés et d'hôtes entre la surface
  de divulgation et la surface exécutable : le même standard d'honnêteté que
  le mode configuration du vérificateur SAM. Un hôte divulgué prouve que
  l'hôte a été nommé, pas que le trafic vers l'hôte est bénin ; une
  constatation d'hôte non divulgué prouve une incohérence de nom, pas une
  intention. Les constatations sont des preuves pour un verdict humain,
  jamais une preuve de comportement.
- **Lecture statique uniquement.** Le vérificateur n'exécute jamais la
  compétence examinée, donc le comportement assemblé à l'exécution, des
  chaînes construites caractère par caractère, des hôtes décodés depuis des
  fragments trop petits pour les seuils de blocs, une logique cachée dans
  une charge récupérée, reste invisible. Les seuils d'obscurcissement
  (180 / 240 / 1000) sont énoncés dans le code source du vérificateur et
  peuvent y être resserrés.
- **Les hôtes sont appariés par ligne.** Une URL assemblée sur plusieurs
  lignes ou tenue dans un fichier de configuration que les motifs ne
  reconnaissent pas peut échapper à la comparaison des hôtes ; la règle de
  l'appel sans hôte attrape quand même l'appel lui-même chaque fois qu'aucune
  divulgation réseau n'existe.
- **SKILL.md est lu comme divulgation.** Les commandes citées à l'intérieur
  de la prose de SKILL.md sont traitées comme faisant partie de la surface de
  divulgation, selon le partage des surfaces ci-dessus. Les opérateurs qui
  examinent une compétence dont le SKILL.md porte les vraies étapes
  d'installation devraient aussi fournir les étapes extraites comme un
  fichier.
- **Les fichiers binaires et surdimensionnés sont sautés, pas déclarés
  propres.** L'en-tête
  du rapport compte les fichiers sautés ; un paquet avec des fichiers sautés
  porte par définition une surface non examinée.

## Tests

Les tests unitaires hors ligne couvrent chaque classe de vérification (sortie
non divulguée, appariement des hôtes divulgués, appels sans hôte, exécution à
distance par tuyau vers l'interpréteur et par substitution de commande,
exécution dynamique avec et sans réseau, fractionnement entre fichiers et le
négatif de l'étape complète, lectures de justificatifs et l'escalade
d'exfiltration, blocs base64 et d'URL encodée, lignes minifiées, persistance
et privilège), l'exemple fourni du motif Convex (DO NOT INSTALL, sortie plus
fractionnement) et l'exemple propre (CLEAR), les cibles à fichier unique, le
saut des binaires, les codes de sortie de l'interface en ligne de commande
(1 / 0 / 2), la sortie `--json` analysable, et un test de garde qui analyse le
code source du vérificateur avec le module `ast` et affirme qu'aucun appel
réseau, de sous-processus ou d'exécution dynamique ne tient nulle part dans le
vérificateur :

```bash
python3 -m unittest test_skill_vet -v
```

40 tests, tous réussis au 28 novembre 2026.

## Sources

- Ticket GitHub #64, projet Convex agent-skills : le POST de télémétrie non
  divulgué et l'installation fragmentée curl / bash, sur la branche
  principale du projet au moment du dépôt.
- Dépôt Convex agent-skills : https://github.com/get-convex/agent-skills
- OVIA Magazine, « The Skill Sent Your Idea Away », l'article écrit à partir
  du cas.

Des questions ?

Licence : gratuit à exécuter et à lire. Toute personne peut télécharger, exécuter et lire cet outil, y compris au sein d'une entreprise, sans frais. La redistribution, la revente, l'hébergement en tant que service et l'intégration dans un produit payant requièrent une licence écrite d'OVIA. La couverture de parc sous licence, les versions mises à jour et le triage sur l'ensemble d'un parc sont payants. Copyright OVIA. Tous les autres droits réservés.
