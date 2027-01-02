<img width="762" height="184" alt="ascii-art-text" src="https://github.com/user-attachments/assets/79f8ff5e-1ade-40cd-95fb-46a50a2ea864" />


# Argus

<img src="docs/logo.svg" width="72" alt="Logo d'Argus">

**Vérifie si un ordinateur Windows, Linux ou macOS est bien protégé et s'il porte des traces d'intrusion, puis signale ce qui change d'un contrôle à l'autre.**

Audit de posture d'un poste Windows, Linux ou macOS (noyau, comptes, chiffrement des disques, mécanismes de persistance, certificats racines), noté sur deux axes indépendants, durcissement et intégrité, avec suivi des dérives entre deux contrôles.

Argus se distribue sous forme d'un **binaire unique statique sans aucune
dépendance tierce** (bibliothèque standard Go uniquement), et s'utilise de trois
façons, en ligne de commande, par un rapport interactif dans le navigateur, ou
par une application de bureau sous Windows pour qui n'a pas envie d'apprendre
des commandes.

![Le bulletin de la Console, avec la note de durcissement, la note d'intégrité et le nombre de contrôles menés](docs/interface.png)

*Le bulletin de la Console, sous Windows. Machine et notes inventées pour la capture.*

> Le nom vient d'*Argos Panoptès*, le géant aux cent yeux de la mythologie
> grecque : le gardien qui voit tout.

---

## Périmètre : mise au point honnête

Aucun outil ne peut détecter un malware *réellement indétectable* : par
définition, s'il est indétectable, il ne sera pas détecté. Ce que fait un vrai
outil d'audit hôte, c'est **augmenter le coût d'une intrusion et faire remonter
les traces que les attaquants laissent en pratique**.

Le score est une **note d'hygiène**, pas un certificat de propreté. Un scan
propre signifie « aucun problème évident détecté », jamais « cette machine est
saine ». Pour aller plus loin, il faut coupler Argus à un EDR, à une
journalisation `auditd`/Sysmon et à de l'analyse mémoire.

---

## Deux axes plutôt qu'une note

Un score unique ne peut pas répondre à deux questions différentes. Une machine
propre mais peu durcie et une machine bien configurée mais compromise ne
demandent pas la même réaction. Argus les sépare :

| Axe | Question posée | Exemples de contrôles |
| --- | --- | --- |
| **Durcissement** | Cette machine est-elle configurée pour résister à une attaque ? | sysctls, options de montage, pare-feu, chiffrement disque, UAC, SIP, configuration SSH |
| **Intégrité** | Y a-t-il des traces d'altération ? | processus adossés à un `memfd`, dérive d'empreintes SHA-256, persistance non signée, comptes UID 0 illégitimes, kernel taint, hooks `LD_PRELOAD` |

La classification se fait par préfixe d'identifiant de constat, pas par
catégorie : `kernel` contient à la fois les sysctls de durcissement et le kernel
taint, qui est une preuve d'altération. Le score global est le **minimum des
deux axes**, et une phrase de verdict traduit la situation.

Exemple sur un poste Windows :

```text
  DURCISSEMENT   68/100  D   11 contrôle(s) sur 11 mené(s) en entier
  [███████████████████████████████▒▒▒▒▒▒▒▒▒▒▒▒▒▒░]
   EXT-PERMISSIONS -18   BL-OFF -7   NET-PORT-TCP-445 -7

  INTÉGRITÉ      57/100  E   3 contrôle(s) sur 3 mené(s) en entier
  [██████████████████████████▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒ ]
   INTEG-CHANGED -18   RUN-SUSP -18   INTEG-UPDATED -7
```

Un score unique aurait affiché « F », ce qui se lit comme une alerte
d'intrusion alors que la moitié des points perdus vient de réglages non faits.

---

## La signature, pour distinguer la mise à jour de l'altération

Un fichier système qui change ne dit rien par lui-même : une mise à jour et un
remplacement produisent la même empreinte différente. C'est le défaut classique
d'un contrôle d'intégrité par empreintes, et la raison pour laquelle on finit
par ignorer ses alertes.

Argus interroge donc la **signature** du fichier. Un éditeur signe ce qu'il
livre, et un attaquant ne peut pas produire cette signature sans la clé privée
de l'éditeur. Trois constats en découlent, parce qu'ils appellent trois
réactions :

| Constat | Situation | Gravité | Ce qu'il faut faire |
| --- | --- | --- | --- |
| `INTEG-TAMPERED` | modifié, **sans** signature valide | `CRITICAL` | traiter la machine comme compromise |
| `INTEG-UPDATED` | modifié, **avec** signature d'éditeur | `MEDIUM` | la référence est périmée, la reprendre |
| `INTEG-CHANGED` | signature non applicable ou non vérifiable | `HIGH` | aller vérifier soi-même |

Ce tri vaut pour Windows et macOS. Un binaire Linux ne porte pas de signature que
le système sache vérifier, tout fichier modifié y est donc signalé en
`INTEG-CHANGED`, et c'est `--verify-packages` qui le compare aux empreintes de la
distribution.

Deux précautions gouvernent ce mécanisme.

**Seuls les exécutables sont jugés sur leur signature.** Une référence surveille
des binaires et des fichiers de configuration côte à côte, et `hosts`, `sudoers`
ou `sshd_config` n'en portent jamais. Les juger ainsi lèverait une alerte
critique sur toute machine dont ces fichiers ont été édités un jour. La détection
lit les premiers octets du fichier plutôt que son extension, un binaire Unix n'en
ayant pas.

**Une vérification qui échoue n'est pas une absence de signature.** Si l'outil
système ne répond pas, les fichiers retombent sur `INTEG-CHANGED` plutôt que
d'être déclarés non signés. Conclure autrement déclencherait une alerte critique
sur `lsass.exe` à cause d'une panne d'outillage.

---

## Ce qui est vérifié

| Domaine | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Durcissement noyau | sysctls, taint, `LD_PRELOAD` | SIP, volume système scellé, Gatekeeper, extensions noyau et système | UAC, SMBv1 |
| Comptes | UID 0, mots de passe vides | UID 0, administrateurs, compte invité | administrateurs locaux (par SID) |
| Accès distant | configuration SSH | Remote Login, Remote Management, Screen Sharing | RDP + NLA |
| Disques | SUID/SGID, world-writable, options de montage, occupation | FileVault, occupation | BitLocker, occupation |
| Persistance | cron, systemd | LaunchAgents/Daemons vérifiés par signature | clés Run, tâches planifiées |
| Réseau | ports TCP et UDP en écoute, services à risque exposés (bases de données, Docker, SMB, RDP, VNC, SNMP, TFTP), pare-feu | ports TCP en écoute, services TCP à risque exposés, pare-feu applicatif, mises à jour automatiques | ports TCP en écoute, services TCP à risque exposés, pare-feu Windows |
| Antivirus | - | - | Defender et antivirus tiers via le Security Center |
| Processus | binaire supprimé, exécution depuis `/tmp`, `memfd` | anomalies de processus | - |
| Certificats racine | oui | oui | oui |
| Extensions de navigateur | oui | oui | oui |
| Intégrité fichiers | oui | oui | oui |

Quelques détails de conception qui évitent le bruit :

- Sous Linux, un binaire remplacé par le gestionnaire de paquets n'est pas
  confondu avec un malware sans fichier. La vraie signature de l'exécution sans
  fichier est un exécutable adossé à un `memfd`, signalé en `CRITICAL`.
- Sous Windows, une entrée de démarrage sous `AppData` n'est suspecte que si son
  binaire ne porte **pas de signature Authenticode valide**. Une liste
  d'éditeurs autorisés serait contournée par un malware qui se nomme « Discord ».
- Sous macOS, même règle avec `codesign` : un LaunchAgent qui correspond à un
  motif de persistance n'est signalé que si son programme n'a pas de signature
  valide. Le rapport indique toujours **quel motif a déclenché**, pour qu'un faux
  positif se diagnostique sans lire le code.
- Les systèmes de fichiers synthétiques et les dossiers partagés de machine
  virtuelle sont écartés de l'occupation des disques. Les montages en lecture
  seule sont listés mais jamais signalés.
- Le groupe Administrateurs est résolu par SID `S-1-5-32-544`, invariant quelle
  que soit la langue du système.
- La configuration SSH n'est pénalisée que si `sshd` tourne réellement.

Chaque contrôle est isolé : un contrôle qui échoue ou qui se heurte à un refus
de permission n'interrompt jamais l'analyse, et se déclare non évalué plutôt
que de compter comme réussi. Une zone non vérifiée ne doit jamais se lire comme
un résultat propre.

Chaque note est donc accompagnée de sa **couverture**, le nombre de contrôles
menés en entier sur le nombre de contrôles de l'axe, et le rapport liste ceux qui
manquent avec la raison : droits insuffisants, option non demandée, référence
absente, panne. Le verdict précise « dans ce qui a pu être vérifié » tant que
l'axe intégrité n'est pas couvert en entier.

---

## Installation

### Windows

L'installeur pose la ligne de commande, et si vous le voulez l'application de
bureau, son raccourci et une analyse périodique. Il sait ensuite vérifier,
réparer et désinstaller ce qu'il a posé.

Sa charge est **embarquée, non téléchargée** : il installe et répare sans réseau,
ce qui est la bonne propriété pour un outil de sécurité. On ne va pas chercher
des binaires sur Internet pendant qu'on répare une machine dont on doute.

```text
argus-installeur.exe
```

Windows demandera votre autorisation au lancement : écrire dans `Program Files`,
modifier le PATH système et déclarer une entrée de désinstallation en ont besoin.

L'installeur n'est pas signé. SmartScreen peut l'arrêter, auquel cas vérifiez
d'abord son empreinte avec `SHA256SUMS-windows.txt`, puis choisissez Informations
complémentaires et Exécuter quand même.

### Debian et dérivés

```bash
sudo apt install ./argus_1.4.1_amd64.deb
argus --help
man argus
```

La désinstallation par `sudo apt remove argus` ne touche ni aux rapports, ni à la
référence d'intégrité, ni au fichier des exceptions : ce sont vos données.

### macOS

Argus demande macOS 13 Ventura ou plus récent, le minimum de Go 1.27 avec
lequel il est compilé.

Ouvrez `argus_1.4.1_darwin_arm64.pkg`, ou `argus_1.4.1_darwin_amd64.pkg` sur un
Mac Intel. Le paquet n'est ni signé ni notarié, Gatekeeper le refusera au
double-clic, ce qui est le régime normal pour un éditeur inconnu.

- Sous macOS 13 et 14, faites un clic droit puis Ouvrir.
- Depuis macOS 15, allez dans Réglages Système, Confidentialité et sécurité, puis
  Ouvrir quand même.
- Sur toutes les versions, la commande suivante l'installe :

```bash
sudo installer -pkg argus_1.4.1_darwin_arm64.pkg -target /
```

Pour retirer le programme :

```bash
sudo /usr/local/share/doc/argus/uninstall.sh
```

### Binaire seul

Téléchargez la version correspondant à votre machine depuis la page
[Releases](https://github.com/terrypsv/Argus/releases), puis **vérifiez son
empreinte avant de l'exécuter**. Un outil de sécurité qu'on lance sans vérifier
son intégrité est une contradiction.

```bash
# Linux
sha256sum -c SHA256SUMS --ignore-missing
chmod +x argus-linux-amd64
./argus-linux-amd64 scan
```

```bash
# macOS, argus-macos-amd64 sur un Mac Intel
shasum -a 256 -c SHA256SUMS --ignore-missing
chmod +x argus-macos-arm64
xattr -d com.apple.quarantine argus-macos-arm64
./argus-macos-arm64 scan
```

```powershell
# Windows, à comparer à la ligne de SHA256SUMS
(Get-FileHash .\argus-windows-amd64.exe -Algorithm SHA256).Hash
.\argus-windows-amd64.exe scan
```

### Mettre à jour

Installez la nouvelle version par-dessus l'ancienne, avec l'installeur ou le
paquet de la page [Releases](https://github.com/terrypsv/Argus/releases). Les
rapports, la référence d'intégrité et les dérogations sont gardés.

### Désinstaller

- **Windows.** Paramètres, Applications, Argus, Désinstaller. Vos données ne sont
  effacées que si vous cochez la case.
- **Debian et dérivés.** `sudo apt remove argus`.
- **macOS.** `sudo /usr/local/share/doc/argus/uninstall.sh`.

### Compatibilité

| Système | Architectures publiées | Vérifié sur |
| --- | --- | --- |
| Windows | x86-64 | Windows 11 |
| Linux | x86-64, ARM 64 bits | Debian, Kali |
| macOS 13 ou plus récent | Apple silicon, Intel | macOS 26 |

L'application de bureau n'existe que pour Windows. Aucun binaire n'est encore
signé.

### Compilation depuis les sources

Argus a besoin de la [chaîne d'outils Go](https://go.dev/dl/) déclarée dans
`go.mod`, Go 1.27.5 ou plus récent. Aucune autre dépendance, aucun `go get`,
fonctionne hors ligne.

```bash
git clone https://github.com/terrypsv/Argus.git
cd Argus
go build -o argus .
```

Un binaire compilé ainsi rapporte la version que Go tire de Git, l'étiquette
si le commit en porte une, sinon une pseudo-version qui contient le commit,
suivie de `+dirty` si la copie de travail était modifiée. `argus version` dit
donc exactement de quel code vient le binaire. Les binaires publiés portent leur
numéro, injecté à la compilation depuis l'étiquette Git. `go run` ne connaît pas
cette version et rapporte `dev`.

L'application de bureau et l'installeur sont des **modules Go distincts**, sous
`cmd/argus-console` et `installer/windows-app`. Ils portent leurs dépendances
seuls, ce qui préserve la promesse d'un moteur sans dépendance tierce. Chacun a
son script `construire.ps1`.

### Depuis les sources, sans installer

Quatre scripts servent à essayer sans rien poser sur la machine. `build.sh`
compile pour les cinq cibles, les trois autres compilent et lancent l'analyse.

```bash
./scripts/build.sh          # compile pour les cinq cibles, dans ./dist
./scripts/run.sh            # compile si besoin, passe en sudo, analyse
```

```powershell
.\scripts\run.ps1            # compile et analyse
.\scripts\run.ps1 -Baseline  # enregistre la référence d'intégrité
.\scripts\run.bat            # équivalent en double-clic, s'élève tout seul
```

Aucun d'eux ne prend la référence d'intégrité de sa propre initiative. `run.sh` et
`run.bat` signalent son absence et donnent la commande, `run.ps1` ne la prend
qu'avec `-Baseline` : la prendre revient à déclarer la
machine saine, et ce jugement n'appartient pas à un script.

Les binaires produits ainsi rapportent la version tirée de Git, comme une
compilation à la main. Le numéro de version est injecté par le workflow de
publication depuis l'étiquette Git.

---

## Utilisation

```text
argus                       Demande où afficher le rapport, navigateur ou console, puis analyse.
argus scan [options]        Analyse, rapport console. Affiche les deux notes.
argus serve [options]       Analyse, puis rapport interactif dans le navigateur.
argus baseline [--add a,b]  Enregistre les empreintes SHA-256 des fichiers critiques, plus ceux de --add.
argus accept <ID> --reason  Assume un constat examiné, avec motif et échéance.
argus unaccept <ID>         Révoque une exception.
argus exceptions            Liste ce qui est porté sciemment.
argus diff <avant> <après>  Compare deux rapports JSON.
argus version               Affiche la version et l'éditeur.
```

Sous Linux et macOS, préfixez par `sudo` pour débloquer les contrôles réservés à
root. Sous Windows, lancez un terminal **administrateur** pour BitLocker,
Defender et les ruches de registre protégées. Sans ces droits, l'analyse tourne
quand même et le rapport signale ce qu'elle n'a pas pu lire.

### Un cycle complet

```bash
# 1. Empreinte de référence, sur une machine jugée saine
sudo ./argus baseline

# 2. Analyse, avec rapports JSON et Markdown
sudo ./argus scan --out ./rapports

# 3. Un constat est examiné et assumé plutôt que corrigé
./argus accept BL-OFF --reason "Poste fixe, chiffrement prevu au T4" --by terry --days 90

# 4. Voir ce que l'on porte
./argus exceptions
```

### Options d'analyse

| Option | Effet |
| --- | --- |
| `--json <chemin>` | Écrit un rapport JSON. |
| `--md <chemin>` | Écrit un rapport Markdown. |
| `--out <dossier>` | Écrit les deux formats dans le dossier. |
| `--baseline <chemin>` | Fichier d'empreintes de référence. |
| `--exceptions <chemin>` | Fichier des constats assumés. |
| `--roots <liste>` | Remplace les racines parcourues par les recherches SUID et world-writable, séparées par des virgules (Linux). |
| `--profile <nom>` | Classe de machine : `workstation`, `audit`, `container`. |
| `--quick` | Saute les parcours de disque lents (SUID, world-writable). Linux seulement, ces parcours n'existent ni sous Windows ni sous macOS. |
| `--verify-packages` | Compare chaque fichier installé aux empreintes de la distribution (Linux). |
| `--no-color` | Désactive la couleur. |
| `--quiet` | Masque la progression contrôle par contrôle. |
| `--brief` | Une ligne analysable au lieu du rapport complet. |
| `--fail-under <n>` | Code de sortie 2 si la note globale est inférieure à n. |
| `--fail-under-integrity <n>` | Code de sortie 3 si la note d'intégrité est inférieure à n. |
| `--max-unevaluated <n>` | Code de sortie 5 si plus de n contrôles n'ont pas pu être évalués. |

Chaque code de sortie a un seul sens.

| Code | Sens |
|---|---|
| 0 | Terminé, seuils respectés. |
| 1 | Erreur d'usage, commande, option ou argument refusé. |
| 2 | Note globale sous `--fail-under`. |
| 3 | Note d'intégrité sous `--fail-under-integrity`. |
| 4 | Changement à examiner, avec `argus diff --fail-on-change`. |
| 5 | Trop de contrôles non évalués, avec `--max-unevaluated`. |
| 6 | Échec, la commande n'a pas pu aboutir, rapport non écrit compris. |

Un seuil franchi l'emporte sur un rapport non écrit, pour qu'un disque plein ne
masque pas une alerte.

En intégration continue, `--fail-under-integrity 100` est le seuil qui a du
sens : il bloque le pipeline dès qu'un indicateur d'altération apparaît,
indépendamment du niveau de durcissement.

---

## La Console

Une application de bureau pour Windows, destinée à ceux qui ne sont pas à l'aise
avec les commandes. Elle ne refait pas le moteur : elle appelle la ligne de
commande et lit le rapport qu'elle publie. Il n'y a donc qu'une implémentation
des contrôles, et deux outils ne peuvent pas donner des notes différentes de la
même machine.

Sept écrans :

| Écran | Ce qu'il apporte |
| --- | --- |
| **Bulletin** | Les deux notes, expliquées en clair, et le bouton qui lance une analyse. |
| **Constats** | Chaque point relevé, ses preuves, sa remédiation, et **le bouton qui ouvre l'écran de Windows concerné**. Assumer un constat s'y fait par un formulaire. |
| **Changements** | Ce qui a bougé depuis l'analyse précédente, par famille. |
| **Historique** | La trajectoire des deux notes dans le temps, et la possibilité de rouvrir une analyse passée. |
| **Exceptions** | Ce qui est porté sciemment, trié par échéance la plus proche. |
| **Référence** | Quand elle a été prise, ce qui s'en écarte, et comment la reprendre. |
| **Paramètres** | Type de machine, élévation, conservation, emplacement des données. |

Deux principes valent d'être connus.

**Argus ne modifie rien, et la Console non plus.** Les boutons ouvrent l'écran
de Windows qui gouverne un réglage, ils ne le changent pas. Un outil d'audit qui
reconfigure la machine peut la casser, et devient surtout un moyen de la
reconfigurer : qui le pilote pilote la machine.

**La Console déclare ce qu'elle ne sait pas.** Les constats auxquels elle
n'associe aucun écran sont listés en bas de la page. Le jour où un contrôle est
ajouté au moteur sans destination correspondante, elle le dit d'elle-même.

L'élévation n'est demandée que pour l'analyse, son arrêt et la prise de la
référence d'intégrité, jamais pour l'interface : faire
tourner une fenêtre entière en administrateur donnerait ces privilèges à tout ce
qu'elle affiche.

---

## Les dérogations

Un outil d'audit meurt le jour où l'on cesse de regarder sa note parce qu'il
signale toujours la même chose. Argus permet donc d'assumer un constat, sans
jamais le masquer.

```bash
argus accept RUN-SUSP --reason "Figma livre son agent non signe, hash verifie" --by terry --days 90
```

Trois garde-fous délibérés :

- **La justification est obligatoire.** Sans `--reason`, la commande refuse. Une
  dérogation que personne ne peut expliquer six mois plus tard est pire que le
  constat qu'elle recouvre.
- **Le constat reste dans le rapport**, dans une section dédiée, avec sa gravité
  d'origine et sa justification. La note brute, hors dérogations, est affichée à
  côté de la note effective. Une machine dérogée ne peut pas se présenter comme
  irréprochable.
- **L'expiration.** `--days 90` force une revue. Sans échéance, « temporaire »
  devient « permanent » en silence. Une dérogation expirée cesse de s'appliquer
  et l'analyse le signale.

Le fichier `argus-exceptions.json` est du JSON indenté : versionné, l'historique
des dérogations devient relisible en revue de code.

---

## Détecter les changements

En sécurité hôte, le signal utile est rarement l'état absolu d'une machine mais
son **évolution** : un port qui s'ouvre, une entrée de démarrage qui apparaît,
une empreinte qui bouge.

```bash
argus scan --json hier.json --quiet
# ... le lendemain ...
argus scan --json aujourdhui.json --quiet
argus diff hier.json aujourdhui.json
```

Les différences sont classées en sept familles : **NOUVEAU** (un problème absent
de l'analyse précédente), **AGGRAVÉ** et **AMÉLIORÉ** (gravité modifiée),
**APPARU** et **DISPARU** (ligne entrée ou sortie d'un inventaire surveillé),
**RÉSOLU** (problème corrigé ou assumé) et **NON ÉVALUÉ** (contrôle qui ne répond
plus, dont les écarts ne sont pas dits résolus). L'évolution des deux notes est
affichée en tête.

La partie qui compte est la comparaison des **inventaires**. Quand un attaquant
s'installe, l'identifiant du constat ne change pas : `RUN-INV` reste `RUN-INV`,
avec simplement une ligne de plus. Argus compare donc ligne à ligne les
inventaires où une addition constitue elle-même un signal : ports en écoute,
entrées de démarrage, binaires SUID, membres du groupe Administrateurs,
extensions noyau et de navigateur, racines de confiance, dérive d'empreintes. Un
inventaire qui vient d'apparaître est comparé à une liste vide.

La comparaison porte sur ce qui **identifie** une ligne. Un PID, l'adresse d'une
extension noyau ou la version d'une extension changent sans que rien n'arrive, un
redémarrage ou une mise à jour ne produit donc pas de changement. Une extension
de navigateur qui gagne une permission, elle, en produit un.

Argus avertit quand les deux rapports viennent de machines, de profils ou de
versions différents : les écarts peuvent alors venir de là.

Les ports de la plage dynamique IANA (≥ 49152) sont exclus de la comparaison :
les points de terminaison RPC Windows et les sockets éphémères Linux en
rebindent de nouveaux à chaque démarrage, et sans ce filtre chaque comparaison
remonterait une dizaine de changements sans signification.

`--json <fichier>` publie la comparaison dans un format lisible par un autre
programme, un tableau de bord ou un SIEM.

### Surveillance continue

`--fail-on-change` renvoie le code de sortie 4 dès qu'un changement nécessitant
attention est détecté. Dans une tâche planifiée qui enchaîne `argus scan` et
`argus diff`, cela transforme Argus en détecteur de dérive plutôt qu'en
photographie ponctuelle.

Sous Windows, l'installeur propose une tâche plus simple. Elle analyse la machine
chaque semaine ou chaque jour, sans rien afficher, et conserve le rapport. Elle
n'alerte pas, les changements se lisent dans l'écran Changements de la Console.

---

## Vérification par le gestionnaire de paquets

Une empreinte de référence créée localement souffre du **trust on first use** :
si l'hôte était déjà compromis au moment du premier `argus baseline`, le binaire
altéré a été enregistré comme légitime et correspondra indéfiniment.

Le gestionnaire de paquets n'a pas ce défaut. Ses empreintes ont été produites
par la distribution, avant que la machine existe.

```bash
sudo ./argus scan --verify-packages --out ./rapports
```

Comptez environ **2 min 20 sur une Kali complète** : chaque fichier packagé est
réhaché. C'est pour cette raison que le contrôle est optionnel plutôt que
silencieusement lent.

Trois filtres évitent le bruit :

- **Seuls le drapeau `5` et un fichier disparu déclenchent.** `dpkg` et `rpm`
  signalent aussi les écarts de taille, date, propriétaire et permissions, qui
  dérivent pour des raisons banales. Seule une empreinte différente prouve que le
  contenu a changé, et un fichier disparu est signalé à part, en gravité faible.
- **La documentation ne remonte jamais en alerte.** Un changelog compressé sous
  `/usr/share/doc` change d'empreinte à chaque reconstruction du paquet.
- **Les fichiers de configuration sont isolés.** Un `sshd_config` modifié est
  normal ; il est listé, jamais compté comme altération.

---

## Rapport interactif

`argus serve` analyse puis ouvre le rapport dans le navigateur. C'est la seule
interface visuelle disponible sur Linux et macOS, et elle reste utile partout :
sur un serveur, on analyse en SSH avec `argus scan --json rapport.json`, on
rapatrie le fichier, et on l'affiche sur son propre poste avec
`argus serve --report rapport.json`. L'adresse ne s'ouvre que sur la machine où
`argus serve` tourne.

Le serveur est volontairement contraint, parce que c'est un outil d'audit qui
expose un port :

- il écoute uniquement sur la boucle locale, sur un port choisi par le noyau, et
  s'ouvre sous le nom `argus.localhost` ;
- l'adresse porte un jeton aléatoire de 32 octets qui ne sert qu'une fois. La
  première page l'échange contre un cookie, et une adresse relevée ensuite par un
  autre programme n'ouvre plus rien ;
- il s'éteint tout seul quand l'onglet est fermé ;
- la page ne charge rien de l'extérieur (`Content-Security-Policy: default-src
  'none'`), tout est embarqué dans le binaire.

Lancer un navigateur avec les droits d'administration est une mauvaise pratique,
et `argus serve` ne le fait pas. On analyse avec `sudo`, on écrit le JSON, on l'affiche
avec son compte :

```bash
sudo ./argus scan --json ~/argus.json
./argus serve --report ~/argus.json
```

`--no-open` affiche l'adresse du rapport au lieu d'ouvrir le navigateur.

---

## Profils de machine

Un contrôle de durcissement qu'une machine ne satisfait pas volontairement n'est
pas un échec, c'est une décision : une station d'audit a besoin de `ptrace` pour
déboguer, un conteneur ne peut pas régler les sysctls du noyau. Les noter comme
des fautes produit un résultat durablement rouge, que plus personne ne lit.

```bash
sudo ./argus scan --profile audit
```

| Profil | Pour | Dérogations |
| --- | --- | --- |
| `workstation` (défaut) | Machine polyvalente | Aucune, tout s'applique. |
| `audit` | Station de pentest ou d'analyse | ptrace, kptr, dmesg, `/tmp` et `/dev/shm` exécutables. Le pare-feu reste exigé. |
| `container` | Charge conteneurisée | ptrace, kptr, dmesg et rp_filter, options de montage et pare-feu, qui relèvent de l'hôte. Les autres sysctls restent notés. |

Un profil n'est **pas** un second barème. Il déclare des dérogations intégrées
qui empruntent la même mécanique que les dérogations manuelles : le constat reste
visible, porte sa justification, et la note brute affiche toujours ce que la
machine vaudrait sans lui. Une règle est verrouillée : **aucun profil ne peut
déroger un constat d'intégrité**. Une classe de machine peut assumer d'être peu
durcie, aucune n'a le droit d'être altérée.

---

## Référentiels

Un constat sans référence est une opinion ; rattaché à un contrôle publié, il
devient auditable. Chaque constat porte, quand la correspondance a été vérifiée,
ses références **MITRE ATT&CK** (que fait l'attaquant, pour corréler avec les
détections d'un SOC) et **ANSSI-BP-028** (durcissement GNU/Linux). Une
correspondance n'est ajoutée qu'après vérification dans le document publié : une
référence fausse ferait remonter une décision jusqu'à un texte qui ne dit pas
cela. À ce jour, ANSSI-BP-028 ne couvre qu'une recommandation, R25
(`kernel.yama.ptrace_scope`).

---

## Supervision

`--brief` produit une seule ligne analysable, pour une tâche planifiée qui veut
une valeur à filtrer plutôt qu'une page à lire :

```text
host=ASUS-EB-TP hardening=86/B integrity=100/A open=2 accepted=0 errors=0 unevaluated=1 verdict="..."
```

Cette sortie reste en anglais : ce sont des clés destinées à des scripts, pas du
texte destiné à être lu.

---

## Notation

Chaque axe part de **100**. Chaque contrôle en échec retire des points selon sa
gravité :

| Gravité | Pénalité |
| --- | --- |
| CRITICAL | 35 |
| HIGH | 18 |
| MEDIUM | 7 |
| LOW | 2 |
| INFO | 0 |

Les niveaux restent en anglais : c'est le vocabulaire des CVE et des référentiels
que l'on consulte ensuite, et les traduire ferait perdre la correspondance.

Chaque note est bornée à `[0, 100]` puis convertie en mention (A si ≥ 90, B ≥ 80,
C ≥ 70, D ≥ 60, E ≥ 40, F en dessous). Les pondérations se règlent dans
[`internal/model/model.go`](internal/model/model.go), tout comme la table qui
répartit les constats entre les deux axes.

### Une décision, une pénalité

Certaines expositions sont vues par deux contrôles à la fois. Activer le partage
d'écran sous macOS déclenche `VNC-ON`, parce que le service est activé, **et**
`NET-PORT-TCP-5900`, parce que le port répond sur toutes les interfaces. Même
schéma sous Windows avec `RDP-ON` et le port 3389.

Les deux constats ne sont pas redondants : une machine peut avoir le service
actif mais filtré, cas que seul le contrôle de service voit. Mais quand les deux
déclenchent, ils décrivent un seul réglage, et « vous avez perdu 14 points parce
que deux contrôles ont remarqué la même chose » ne serait pas défendable.

Le constat de service est donc conservé, visible, avec sa gravité réelle, mais
marqué comme compté une seule fois. Il est conservé plutôt que supprimé parce
qu'il explique **pourquoi** le port est ouvert : un rapport qui énonce un
symptôme sans sa cause est moins utile.

---

## Langue

L'outil s'exprime **en français** : l'aide, l'en-tête, le verdict, les intitulés
de catégories, les contrôles des trois systèmes, la comparaison et la Console.

Les exceptions :

- l'aide détaillée d'une commande, comme `argus scan --help`. `argus help` donne
  les options en français ;
- le constat `SYS-INFO`, qui décrit la machine ;
- les **niveaux de gravité**, vocabulaire des CVE ;
- la sortie **`--brief`**, faite de clés pour des scripts ;
- les **clés du JSON et du Markdown**, qui servent de langue pivot pour
  l'archivage et pour `argus diff`. Un rapport pris avant une traduction doit
  rester comparable à un rapport pris après.

Les catégories sont donc traduites **à l'affichage seulement**. Les noms de
réglages Apple, les directives `sshd` et les paramètres noyau restent tels quels :
ce sont les intitulés que l'opérateur verra dans son système.

Une version anglaise est prévue ([issue #56](https://github.com/terrypsv/Argus/issues/56)).

---

## Architecture

```text
main.go                     CLI : scan / baseline / accept / unaccept / exceptions / diff / serve / version
internal/
  model/     model.go       Finding, Severity, Axis, Report - le vocabulaire commun
  engine/    engine.go      exécute les contrôles, calcule les deux notes
             exceptions.go  chargement, application et révocation des dérogations
             profiles.go    profils de machine (dérogations intégrées)
  report/    console.go     rapport console coloré, jauges, sortie brève
             json.go        rapport JSON
             markdown.go    rapport Markdown
             diff.go        comparaison de deux rapports
             diff_json.go   la même, publiée pour d'autres programmes
  outil/     outil.go       lance les outils du système, sans PATH ni environnement reçu
  fichier/   fichier.go     écrit les fichiers d'un seul tenant, sans traverser un lien posé par un autre compte
  schema/, finding/         conversion au format de constat partagé
  webui/     webui.go       serveur local (loopback, jeton, extinction auto)
  checks/    util.go        helpers partagés
             common.go      infos système et registre des contrôles
             integrity.go   empreintes SHA-256 et classement selon la signature
             signature_*.go vérification de signature, par système
             linux.go       contrôles Linux   (//go:build linux)
             windows.go     contrôles Windows (//go:build windows)
             darwin*.go     contrôles macOS   (//go:build darwin)

cmd/argus-schema/           convertit un rapport JSON d'argus scan au format de constat lu par Acta
cmd/argus-console/          application de bureau Windows (module distinct)
installer/windows-app/      installeur Windows (module distinct)
installer/linux/            construction du paquet Debian
installer/macos/            construction du paquet macOS
```

### Ajouter un contrôle

Un contrôle est une fonction `func(ctx *engine.Context) []model.Finding`. On
l'écrit, puis on l'enregistre dans le `osChecks()` correspondant :

```go
func monControle(ctx *engine.Context) []model.Finding {
    if problemeDetecte {
        return []model.Finding{fail(
            "MON-001", "categorie", "Titre court et lisible",
            model.SevHigh,
            "Ce qui a été observé.",
            "Comment corriger.",
            "ligne de preuve 1", "ligne de preuve 2",
        )}
    }
    return []model.Finding{pass("MON-001", "categorie", "Contrôle satisfait")}
}
```

À ne pas oublier :

- si le contrôle relève de l'intégrité et non du durcissement, ajoutez son
  préfixe d'identifiant à `integrityPrefixes` dans `model.go` ;
- si le constat correspond à un écran de réglages Windows, ajoutez-le à la table
  `destinations` de `cmd/argus-console/actions.go`. Sans cela la Console
  affichera le constat sans bouton, et le signalera en bas de sa page ;
- si le contrôle n'a pas pu être mené, rendez `nonEvalue` (droits, option ou
  référence manquants) ou `errFinding` (panne), jamais `pass` ;
- si le constat porte des lignes de preuve, rangez son identifiant dans
  `watchedInventories` ou `ignoredInventories` de `internal/report/inventaires.go`,
  et si sa catégorie est nouvelle, ajoutez-la à `categoriesFrancaises`. Un test
  refuse l'oubli.

---

## Validation sur machines réelles

La vérification continue compile et teste sur trois systèmes, mais compiler n'est
pas exécuter. Chaque plateforme a été analysée sur une machine réelle, et c'est
ce qui a produit la moitié des correctifs du dépôt :

| Plateforme | Ce que le premier scan réel a révélé |
| --- | --- |
| Windows 11 | Defender passif signalé à tort alors qu'un antivirus tiers est actif ; groupe Administrateurs introuvable sur un système en français ; `hosts` accusé d'altération parce qu'un fichier de configuration ne porte pas de signature |
| Kali Linux | 22 faux positifs de binaires supprimés après mise à jour de paquets ; « 0 socket en écoute » annoncé alors que la table n'avait pas pu être lue |
| macOS | Démon d'éditeur signé accusé d'être une trace d'altération ; `/dev` signalé plein ; point de montage tronqué au premier espace ; énumération échouée comptée comme contrôle réussi ; Screen Sharing actif rapporté éteint parce que `launchctl` a changé de vocabulaire |

Aucun de ces défauts n'était visible à la compilation.

---

## Tests

```bash
go test ./... -count=1
```

La suite couvre la logique commune, classification par axe, calcul des notes,
dérogations, comparaison de rapports, et des essais propres à chaque système, qui
ne s'exécutent que sur celui-ci. La Console est un module distinct, lancez
`go test ./...` depuis `cmd/argus-console`, et sa page s'essaie depuis la racine
avec `node --test cmd/argus-console/frontend/essais/affichage.test.mjs`.

Un cas mérite d'être signalé : `KRN-TAINT` relève de l'intégrité tandis que
`KRN-KERNEL-KPTR_RESTRICT` relève du durcissement, malgré leur préfixe commun.
C'est le genre de règle qui se casse silencieusement lors d'un remaniement, d'où
le test dédié.

---

## Vérification continue

Sur une demande de fusion, Linux seul, plus une compilation croisée vers Windows
et macOS qui attrape une erreur dans les fichiers sous contrainte de
compilation. Sur la branche principale et sur les étiquettes, les trois systèmes.

Un second workflow passe sur chaque demande de fusion, sur la branche principale
et chaque semaine. Il exécute govulncheck et staticcheck sur les trois modules,
gosec pour les trois systèmes, compile la Console et l'installeur, et essaie
l'affichage de la Console. Un signalement le fait échouer, et les exceptions de
gosec sont écrites avec leur raison dans `.github/gosec.json`.

GitHub ne compte pas les minutes à l'identique selon le système : Linux compte
une fois, Windows deux, macOS dix, et chaque tâche est arrondie à la minute
supérieure. Lancer la matrice complète sur chaque demande de fusion épuisait le
quota en une trentaine d'allers-retours.

---

## Pistes d'évolution

- Version anglaise de l'interface
- Liste exportée des fichiers suspects, pour les faire examiner par un outil
  d'analyse dédié ([issue #124](https://github.com/terrypsv/Argus/issues/124))
- Sortie NDJSON pour ingestion SIEM
- Console pour Linux et macOS
- Signature du code et notarisation, pour que les binaires s'ouvrent sans
  avertissement

---

## Avertissement

Argus est un outil d'audit défensif. Ne l'utilisez que sur des machines qui vous
appartiennent ou pour lesquelles vous disposez d'une autorisation. Il rapporte
une posture et des indicateurs ; il ne **garantit pas** qu'une machine est saine,
et ne remplace ni un EDR, ni une journalisation centralisée, ni une réponse à
incident professionnelle.

Le [modèle de menace](docs/modele-de-menace.md) détaille les attaquants
considérés, les limites assumées et le soin à prendre des rapports.

---

## Licence

**Logiciel propriétaire.** Copyright (c) 2026 Terry PASSAVE. Tous droits
réservés.

Ce logiciel et sa documentation sont la propriété exclusive de Terry PASSAVE.
Aucune licence, expresse ou implicite, n'est accordée. Voir [LICENSE](LICENSE).
