# Journal des modifications

Toutes les évolutions notables d'Argus sont consignées ici.

Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) et les
versions [le versionnage sémantique](https://semver.org/lang/fr/).

Les rubriques disent ce qui change **pour celui qui utilise l'outil**, pas ce
qui a été poussé dans le dépôt. Un titre de commit décrit un travail, une note
de version décrit une conséquence.

## [Non publié]

### Sécurité

- Argus ne lance que les outils du système. Il les cherchait dans le PATH et leur
  passait tout l'environnement reçu, ce qui laissait un programme sans droits
  glisser un faux `codesign`, une bibliothèque préchargée ou un module PowerShell
  dans une analyse élevée, et fausser son verdict. Le programme vient désormais
  des dossiers du système et l'environnement est reconstruit (#111).
- Un texte piégé dans un rapport ne peut plus s'exécuter dans la console. Un
  identifiant ou un motif contenant un guillemet y lançait un script, capable
  d'accepter un constat ou de reprendre la référence. Tout texte est échappé
  d'office, et la page n'accepte que son propre script (#110).
- L'adresse d'`argus serve` ne sert qu'une fois. Elle se voit dans la ligne de
  commande du navigateur, que les autres comptes lisent sous Linux. Le rapport
  refuse aussi tout autre nom d'hôte que le sien (#110).
- `argus serve` n'ouvre plus le navigateur avec les droits d'administration, et
  dit comment afficher le rapport sous son compte (#110).
- La console vérifie ce que sa page demande. Un chemin réseau, un fichier hors de
  l'historique ou un constat inconnu sont refusés (#110).
- Une analyse en administrateur n'écrit plus à travers un lien. Un lien ou une
  jonction posé d'avance dans un dossier de l'utilisateur lui faisait écraser
  n'importe quel fichier du système (#109).
- Les rapports ne sont lisibles que par leur propriétaire, puisqu'ils listent les
  faiblesses de la machine. Sous `sudo`, un rapport écrit chez l'utilisateur lui
  appartient (#109).
- La console ne reprend plus rien de `ProgramData`, où tout compte pouvait
  déposer une fausse référence ou de fausses dérogations (#109).
- La console élève `argus.exe` directement. Elle écrivait un fichier de commandes
  dans le dossier temporaire puis l'élevait, et un programme sans droits pouvait
  le réécrire entre les deux. La demande d'autorisation nomme désormais Argus
  (#111).
- Seul l'Argus installé dans Program Files, et dont l'empreinte correspond au
  manifeste de l'installeur, reçoit les droits d'administration. Un Argus installé
  ailleurs analyse encore, sans ces droits. Cela vaut aussi pour la tâche
  planifiée (#111).

### Modifié

- Une dérogation couvre les preuves examinées, et rien de plus. Accepter un
  programme de démarrage non signé faisait taire tous ceux qui arrivaient ensuite.
  Un élément nouveau rouvre désormais le constat et y est nommé. `argus accept`
  lance une analyse pour retenir ces preuves, ou lit un rapport avec `--report`
  (#108).
- Assumer un indice d'altération demande `--integrity` et une échéance de 90 jours
  au plus. Un identifiant qu'aucun constat ne porte est refusé (#108).
- Une échéance illisible rendait la dérogation permanente. Elle n'est plus
  appliquée, et l'analyse, ses rapports et `argus exceptions` le disent (#108).
- Les dérogations déjà prises restent appliquées à tout leur identifiant. L'analyse
  demande de les reprendre (#108).
- `argus accept`, `unaccept` et `exceptions` parlent français (#108).
- Un rapport remplace l'ancien en une fois. Une écriture interrompue laisse
  l'ancien rapport intact au lieu d'un fichier tronqué (#109).
- Le rapport navigateur s'ouvre sur `argus.localhost`, pour se distinguer des
  autres outils ouverts sur la machine (#110).

### Ajouté

- `argus diff` et la console avertissent quand les deux rapports viennent de
  machines, de profils ou de versions d'Argus différents. La comparaison en JSON
  gagne le champ `warnings` (#114).
- Les racines de confiance qu'un compte Windows ajoute pour lui seul sont lues, et
  le compte est nommé. N'importe quel programme peut en poser une sans droits
  d'administration, et Argus ne voyait que celles de la machine (#115).
- Sous Linux, une racine glissée dans le paquet de la distribution ou déposée
  dans le dossier qu'OpenSSL consulte est signalée comme ajoutée (#115).
- Les certificats sont listés avec leur empreinte SHA-256 complète. `argus diff`
  sait encore les comparer à un rapport de la 1.4 (#115).

- Les entrées de démarrage Windows 32 bits, celles de `RunOnce` pour le compte et
  celles d'une stratégie sont lues. Une valeur dont le nom la cache à l'éditeur du
  registre est signalée (#105).

### Corrigé

- Refuser l'arrêt d'une analyse administrateur figeait l'écran, puis jetait le
  résultat. L'analyse va maintenant au bout, son résultat est gardé et l'écran le
  dit (#111).
- L'analyse planifiée ne reçoit plus les droits d'administration quand Argus est
  installé hors de Program Files (#111).
- Le bouton d'arrêt d'une analyse ne répondait pas à chaque clic, et un motif en
  cours de saisie pouvait disparaître. L'écran n'est plus redessiné à chaque
  étape (#111).
- À la fin de l'installation, la console s'ouvrait invisible et en
  administrateur, et empêchait ensuite de l'ouvrir normalement. Elle s'ouvre
  désormais avec les droits de l'utilisateur (#111).
- Un démarrage qui passe par PowerShell, `rundll32`, `sh` ou un autre programme du
  système était jugé sur la signature de celui-ci, donc blanchi. C'est maintenant
  le fichier réellement exécuté qui est jugé, et il est nommé. Une commande
  encodée, un téléchargement ou du code écrit dans la commande restent suspects,
  sous Windows comme sous macOS (#105).
- Un programme de Windows copié hors de son dossier, par exemple `cmd.exe` renommé,
  n'est plus rassurant parce que signé par Microsoft (#105).
- Sous macOS, seule compte la signature d'un éditeur reconnu par Apple. Une
  signature ad hoc, que porte tout programme compilé sur un Mac récent, passait
  pour valable (#105).
- Quand PowerShell ne répondait pas, toutes les entrées de démarrage devenaient
  suspectes. Le contrôle est maintenant dit non évalué (#105).
- Sous Linux, une racine ajoutée par l'administrateur passait pour livrée par la
  distribution, parce que le système la recopie dans son paquet (#115).
- Sous macOS, une confiance accordée à un certificat absent des trousseaux n'était
  pas vue, et des certificats sans confiance étaient comptés comme racines. Les
  réglages du compte sont lus aussi (#115).
- La langue du compte n'est plus transmise aux outils sous Linux et macOS. La
  réponse de `ufw`, traduite sur un système en français, n'était pas reconnue
  (#104).
- La lecture de la version du système a un délai maximal. Un outil bloqué
  empêchait l'analyse de commencer (#111).
- `argus diff` ne regardait pas tous les inventaires. Un second binaire altéré,
  une seconde extension de navigateur à permissions étendues ou une première
  extension noyau tierce n'apparaissaient pas. Tous sont comparés, y compris quand
  l'inventaire vient d'apparaître, et un test refuse un inventaire non classé
  (#114).
- Un redémarrage ou une mise à jour d'extension ne produit plus de faux
  changements. Un même identifiant répété dans un rapport est comparé en entier
  (#114).

### Modifié

- Sous Windows, l'analyse est environ trois fois plus rapide, 10 secondes contre
  35 sur le poste d'essai. Une seule session PowerShell répond à tous les
  contrôles, et les lectures les plus lentes interrogent Windows sans charger de
  module. L'ancienne forme reste le repli (#128).
- La première analyse d'une machine neuve pouvait dépasser le délai accordé à
  PowerShell, et des contrôles étaient dits non évalués. Les modules utiles sont
  chargés d'avance, et le délai est allongé (#128).
- Sans droits d'administration, l'état de BitLocker est dit non évalué sans
  attendre le refus de Windows. Une analyse lancée par le compte système est
  reconnue comme élevée (#128).
## [1.4.1] - 2026-12-28

Version de sécurité. Sous Windows, la mise à jour est conseillée sans attendre.

### Sécurité

- Sous Windows, un programme sans droits pouvait faire exécuter ses commandes par
  une analyse lancée en administrateur ou par la tâche planifiée. Un chemin de
  fichier choisi par lui était écrit dans un script PowerShell pendant la
  vérification des signatures. Les chemins sont désormais transmis comme des
  données. Le défaut est présent dans la 1.4.0, et le même code figure dans la
  1.3.0.
- Les noms cités dans un rapport ne peuvent plus agir sur l'affichage. Un fichier
  nommé avec des séquences de terminal, créé sans droits dans `/tmp`, effaçait
  l'écran de l'administrateur et pouvait masquer un constat. Ces caractères sont
  écrits en clair, y compris dans un rapport relu par `argus diff`, et le
  Markdown échappe balises et liens (#153).

### Ajouté

- `docs/modele-de-menace.md` dit ce qu'Argus protège, contre qui, ce qui reste à
  traiter et ce qu'il ne garantit pas (#112).

### Modifié

- Chaque code de sortie a un seul sens. Une erreur d'usage sort en 1, options mal
  formées comprises, et un échec d'exécution sort en 6. Une faute de frappe
  sortait en 2, comme une note sous le seuil. Un script qui attendait 1 pour un
  échec de lecture ou d'écriture doit être adapté (#113).
- Un argument inattendu est refusé. Dans `argus scan rapports --fail-under 80`,
  le seuil était ignoré sans un mot (#113).
- `argus --help` et `argus --version` répondent comme `help` et `version` (#113).

### Corrigé

- `argus scan` sortait en 0 quand un rapport demandé n'avait pas pu être écrit.
  Il sort en 6 (#113).
- La console annonçait une référence d'intégrité prise même quand la commande
  avait échoué. Elle lit désormais le code rendu par Argus, et distingue un seuil
  franchi d'une panne (#113).

## [1.4.0] - 2026-12-28

### Sécurité

- La console de bureau et l'installeur Windows passent à Wails 2.17.1. Leurs
  dépendances, golang.org/x/crypto, x/net, x/sys, x/text et echo, quittent les
  versions touchées par des vulnérabilités connues, et govulncheck ne signale
  plus rien dans les trois modules du dépôt (#129).
- Les trois modules exigent Go 1.27.5. Les versions 1.27 précédentes portent des
  failles de net/http et d'encoding/json, GO-2026-6859, GO-2026-7052 et
  GO-2026-7038, que govulncheck dit atteintes par le serveur local qui affiche
  le rapport et par la lecture des rapports (#129).
- Les actions de la vérification continue sont épinglées par empreinte de
  commit, comme celles de la publication. Une étiquette déplacée vers un autre
  code ne change plus ce qui s'exécute (#102).
- Chaque demande de fusion passe govulncheck, staticcheck et gosec sur les trois
  modules, le principal étant analysé pour Linux, macOS et Windows. L'analyse
  repasse chaque semaine. Un signalement bloque, et les exceptions sont écrites avec leur raison dans `.github/gosec.json`
  (#130).

### Ajouté

- Un contrôle que l'analyse n'a pas pu mener est dit non évalué, avec sa raison,
  au lieu d'être compté parmi les réussites. Chaque note affiche sa couverture,
  et le verdict ne parle que de ce qui a pu être vérifié (#106).
- `--max-unevaluated <n>` fait sortir l'analyse en 5 quand trop de contrôles n'ont
  pas pu être évalués. `--brief` gagne la clé `unevaluated` (#106).
- Les bases de données et les services d'administration ouverts au réseau sont
  signalés sur les trois systèmes, PostgreSQL, MySQL, SQL Server, MongoDB, Redis,
  Elasticsearch, Memcached, Docker, SMB, RDP et VNC. La liste dépendait du
  système, et Windows n'en voyait aucune base. Une machine concernée perd des
  points qu'elle ne perdait pas (#146).

### Corrigé

- `argus diff --json` pouvait annoncer la comparaison écrite alors que la
  fermeture du fichier avait échoué, sur un disque plein par exemple. L'erreur
  est signalée, avec le code de sortie 1 (#130).
- `argus diff` annonçait comme résolu un écart que l'analyse suivante n'avait pas
  pu relire, faute de droits par exemple. Il signale désormais le contrôle devenu
  aveugle. La première comparaison avec un rapport plus ancien peut en montrer
  quelques-uns (#106).
- Un fichier de la référence illisible, un parcours de disque interrompu et des
  processus non lus sont déclarés, avec leur nombre (#106).
- Sous Linux, le parcours s'arrête à 400 000 fichiers, et `/var`, `/tmp` et
  `/dev/shm` venaient en dernier. Sur une machine bien remplie, ils n'étaient
  jamais examinés. Ils passent désormais en premier (#106).
- Sous macOS sans droits d'administration, Argus ne voyait que les ports ouverts
  par l'utilisateur, et un SSH joignable du réseau n'apparaissait nulle part. Il
  lit maintenant tous les ports, et l'état de Remote Login (#106).
- Un dossier partagé de machine virtuelle était annoncé saturé à plusieurs
  millions de pour cent sous macOS. Sous Linux, les volumes chiffrés ou LVM,
  sous `/dev/mapper`, étaient écartés de l'occupation des disques.
- Un profil Firefox sans extension n'est plus annoncé illisible.
- Sur un Windows qui n'est pas en anglais, le pare-feu était déclaré actif et
  les tâches planifiées saines sans avoir été lus, et un disque protégé par
  BitLocker passait pour non chiffré. Argus lit désormais des valeurs typées,
  indépendantes de la langue, et une réponse qu'il ne reconnaît pas devient une
  erreur de contrôle au lieu d'une réussite (#104).
- Une tâche planifiée est jugée sur ce qu'elle exécute. Les DLL de Windows
  lancées par rundll32 ne sont plus suspectes, un programme signé en emplacement
  modifiable est listé à part, et un interpréteur signé ne vaut plus caution
  (#104, #105).
- Les ports en écoute sous Windows couvrent aussi IPv6, et un port ouvert sur une
  seule adresse du réseau n'est plus dit local. La première comparaison avec un
  rapport plus ancien montrera ces lignes comme apparues (#104, #119).
- Un service à risque ouvert sur une seule adresse du réseau est signalé comme
  celui qui écoute partout. Sous Linux, cette adresse passait pour la boucle
  locale, et la première comparaison avec un rapport plus ancien montrera ces
  lignes comme apparues (#146).
- Le rapport dans le navigateur rangeait tous les ports sous « Boucle locale
  seulement », y compris ceux que le réseau peut joindre (#140).

### Modifié

- Argus est compilé avec Go 1.27.5, la version maintenue. macOS 13 Ventura
  devient le minimum (#129).
- Un binaire compilé à la main dit de quel code il vient. `argus version` et
  les rapports portent la version que Go tire de Git, l'étiquette ou le commit,
  suivie de `+dirty` si la copie de travail était modifiée, au lieu de `dev`.
  Un dossier d'audit cite ainsi une version vérifiable (#52).
- Les installeurs Windows et macOS, la console et la page de manuel affichent
  Terry PASSAVE comme éditeur. L'identifiant du paquet macOS change en
  conséquence, et le désinstalleur retire aussi les versions précédentes.
- La vérification continue peut se lancer à la main, pour le cas où GitHub ne
  la déclenche pas sur une demande de fusion.

## [1.3.0] - 2026-09-23

### Ajouté

- L'outil s'exprime entièrement en français: l'aide, l'en-tête, le verdict, les
  intitulés de catégories, les soixante-cinq contrôles des trois systèmes et la
  comparaison de deux analyses. Les niveaux de gravité restent en anglais, ils
  sont le vocabulaire des CVE et des référentiels que l'on consulte ensuite.
- Un fichier système modifié est désormais confronté à sa signature. Un binaire
  qui change en gardant une signature d'éditeur valide vient d'une mise à jour;
  le même binaire modifié et non signé n'en vient pas. Trois constats en
  découlent, parce qu'ils appellent trois réactions: traiter la machine comme
  compromise, reprendre la référence, ou aller vérifier soi-même.
- Une console de bureau pour Windows, pour qui n'a pas envie d'apprendre des
  commandes. Elle montre le bulletin, les constats et où les régler, ce qui a
  changé depuis la dernière analyse, l'historique des notes dans le temps, les
  constats assumés et leurs échéances, la référence d'intégrité et les
  paramètres. C'est ce que la ligne de commande ne pouvait pas faire: elle
  produit des rapports, elle ne les accumule jamais.
- Un installeur Windows. Il pose la ligne de commande seule ou avec la console,
  propose une analyse périodique, et sait ensuite vérifier, réparer et
  désinstaller. Sa charge est embarquée, non téléchargée: on ne va pas chercher
  des binaires sur Internet pendant qu'on répare une machine dont on doute.
- Paquet Debian et paquet macOS, avec page de manuel et désinstalleur.
- `argus diff --json` publie la comparaison dans un format lisible par un autre
  programme, un tableau de bord ou un SIEM.
- Un journal des modifications, dont ceci est la première entrée écrite avant
  publication plutôt qu'après.
- Le contrôle des paquets annonce sa durée avant de commencer, pour qu'un contrôle long ne se confonde plus avec un contrôle bloqué.
- Deux tests tiennent la table des catégories à jour : l'un échoue si une catégorie employée par un contrôle n'y figure pas, l'autre si une entrée ne correspond à aucune catégorie réelle.

### Modifié

- Les fichiers de configuration ne sont plus jugés sur leur signature. Une
  référence d'intégrité surveille des binaires et des fichiers de configuration
  côte à côte, et `hosts` ou `sudoers` n'en portent jamais: les juger ainsi
  levait une alerte critique sur toute machine dont ces fichiers ont été édités
  un jour.
- La ponctuation décorative de la sortie cède la place au tiret et à la flèche
  écrite. Elles se lisent partout, se retapent au clavier, et se copient dans un
  ticket sans se transformer.
- La vérification continue tient en un seul workflow: Linux sur chaque demande
  de fusion, les trois systèmes sur la branche principale. Deux workflows
  lançaient jusqu'ici le même travail.
- La vérification des paquets ne déclare plus que tout correspond quand une partie n'a pas été lue : dpkg et rpm signalent sur la sortie d'erreur ce qu'ils n'ont pas pu vérifier tout en se terminant normalement.
- Les scripts d'exécution ne prennent plus la référence d'intégrité à la place de l'opérateur : ils signalent son absence et laissent la décision, prendre une référence revenant à déclarer la machine saine.

### Corrigé

- Les traits, puces et blocs du rapport s'affichaient en caractères de
  remplacement: cent six caractères étaient abîmés dans les sources elles-mêmes,
  écrits en UTF-8 puis relus comme une page de code héritée.
- La console Windows bascule en UTF-8 au démarrage, sans quoi les accents
  devenaient illisibles.
- Le tamponnage de version visait un chemin de module obsolète. Go n'échoue pas
  sur une cible inexistante, il l'ignore: la prochaine version aurait publié des
  binaires se déclarant `dev`. Une étape le vérifie désormais avant publication.
- Trois zones du programme n'avaient jamais été traduites, faute d'avoir jamais été exécutées : la vérification des paquets, les motifs de dérogation des profils, et la voie de repli du pare-feu macOS.
- La table des catégories ignorait kernel et process, et contenait packages et updates, qui ne correspondent à aucun contrôle.
- Le contrôle du pare-feu macOS donnait la réponse brute de socketfilterfw pour description ; elle est désormais présentée comme la preuve qu'elle est.

## [1.2.1] - 2026-08-26

### Corrigé

- Un profil de couverture de tests avait été committé par mégarde.

## [1.2.0] - 2026-07-29

### Ajouté

- Audit des permissions d'extensions de navigateur. Une extension s'exécute
  après le déchiffrement TLS et après l'authentification : ni le pare-feu ni la
  supervision réseau ne voient ce qu'elle lit. Le contrôle lit les manifestes
  présents sur le disque plutôt que d'interroger une boutique, car le manifeste
  est ce que le navigateur appliquera au prochain chargement de page.
- Inventaire des certificats racine de confiance, avec distinction entre les
  ancres livrées par l'éditeur du système et celles ajoutées sur la machine.
  Une racine apparue depuis l'analyse précédente est le signal sur lequel agir.
- Détection des produits d'interception TLS parmi les racines de confiance.
- Contrôles macOS des anomalies de processus.

### Modifié

- Une même exposition n'est plus comptée deux fois. Un service et le port qui
  prouve qu'il est joignable produisent chacun leur constat, mais une seule
  déduction de score : le constat de service explique pourquoi le port est
  ouvert, le perdre laisserait le rapport énoncer un symptôme sans sa cause.

### Corrigé

- Sur Windows, les racines installées localement étaient mal distinguées de
  celles du programme de confiance de Microsoft.

## [1.1.0] - 2026-07-29

### Ajouté

- Profils de machine : poste de travail, serveur d'audit, conteneur. Le profil
  décide des exemptions applicables, ce qui évite de reprocher à un conteneur ce
  qui n'a de sens que sur un poste.
- Couverture macOS élargie : comptes, accès distant, intégrité du système,
  extensions système.

### Corrigé

- L'état des services pilotés par launchd était mal lu. La formulation de
  `launchctl` a changé entre versions de macOS, et n'en lire qu'une signalait
  chaque service comme éteint : c'est ainsi que le partage d'écran était passé
  inaperçu alors qu'il écoutait sur le port 5900.
- Les fichiers plist binaires n'étaient pas décodés, ce qui laissait passer sans
  examen exactement les fichiers qu'un attaquant est le plus susceptible
  d'écrire.
- La vérification de signature sur macOS ne rapportait aucun éditeur, la chaîne
  de certificats n'apparaissant qu'à un niveau de verbosité supérieur.
- Un plantage survenait sur certains niveaux de gravité.

## [1.0.0] - 2026-07-24

### Ajouté

- Analyse de la posture de sécurité d'un poste, sur Windows, Linux et macOS,
  restituée en deux notes distinctes : le durcissement et l'intégrité.
  L'intégrité prime, car un indice d'altération signifie que l'attaque a déjà eu
  lieu, ce qui compte davantage que n'importe quel manque de durcissement.
- Référence d'intégrité par empreintes SHA-256 des fichiers critiques, et
  comparaison à chaque analyse.
- Exceptions assumées : un constat examiné peut être accepté avec un motif, une
  date et un auteur. Il reste compté à part et n'est jamais confondu avec un
  contrôle réussi, car un renoncement n'est pas une correction.
- Comparaison de deux rapports par `argus diff`.
- Rapports JSON et Markdown, et interface web locale par `argus serve`.
- Codes de sortie exploitables par une tâche planifiée, avec seuils
  `--fail-under` et `--fail-under-integrity`.
