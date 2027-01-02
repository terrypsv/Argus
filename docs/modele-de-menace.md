# Modèle de menace d'Argus

Version du 28 décembre 2026, écrite sur le code de la 1.4.1. Auteur, Terry PASSAVE.

Argus lit l'état d'une machine peut-être déjà compromise, souvent avec les droits
d'administration. Ce document dit ce qu'il faut protéger, contre qui, et ce
qu'Argus ne garantit pas. Une menace non traitée renvoie à son issue.

## Ce qu'il faut protéger

| Actif | Pourquoi |
|---|---|
| Le verdict | Un faux « tout va bien » est pire que pas d'analyse. |
| La machine analysée | Un défaut d'Argus lancé en administrateur donne ces droits à un attaquant. |
| La référence d'intégrité, les dérogations, les réglages | Les modifier change le verdict sans toucher à Argus. |
| Les rapports | Ils listent ports, comptes, logiciels et faiblesses. |
| Les binaires d'Argus | Les remplacer donne le verdict et les droits d'un coup. |

## Contre qui

| Attaquant | Ce qu'il peut faire | Position d'Argus |
|---|---|---|
| **Programme ou compte local sans droits** | Écrire dans son profil et les dossiers partagés, choisir des noms de fichiers et de processus, voir les processus des autres sous Linux. | Il ne doit ni obtenir de droits par Argus, ni fausser le verdict. C'est l'attaquant principal. |
| **Attaquant déjà root ou administrateur** | Modifier le système, Argus, sa référence et ses rapports. | Argus peut le repérer s'il est négligent, jamais le garantir. Voir les limites. |
| **Lecteur d'un rapport** | Lire l'inventaire des faiblesses, ou transmettre un rapport fabriqué. | Le rapport est une donnée sensible, et un rapport relu n'est pas digne de confiance. |
| **Réseau local** | Joindre les ports de la machine. | Argus n'ouvre aucun port vers le réseau et n'émet aucune requête. |
| **Fournisseur compromis** | Livrer une dépendance ou une action de CI piégée. | Versions et empreintes fixées, analyse à chaque demande de fusion. |

## Frontières de confiance

### Élévation par sudo ou UAC

L'analyse peut tourner avec tous les droits alors que ses fichiers d'état et de
sortie appartiennent à un compte ordinaire.

| Menace | État |
|---|---|
| Référence, dérogation ou profil modifiés par un programme sans droits, puis lus par une analyse élevée | À traiter, #109 |
| Rapport écrit à travers un lien posé à l'avance | Traité par #109, test `fichier_test.go` |
| Commande préparée dans un dossier temporaire puis exécutée en administrateur | Traité par #111, `argus.exe` est lancé directement et sa progression passe par un tube, test `elevation_windows_test.go` |
| Copie d'Argus prise hors du dossier d'installation, puis élevée | Traité par #111, test `TestVerifierDans` |

### Tâche planifiée

Elle tourne sous le compte de l'utilisateur, au niveau le plus élevé dont il
dispose, sans demande d'autorisation. Ce qui la détourne est donc plus grave que
pour une analyse lancée à la main, car personne ne valide.

| Menace | État |
|---|---|
| Réglages ou dérogations modifiés entre deux analyses | À traiter, #109 |
| Exécutable remplaçable, si l'installation est faite hors de Program Files | L'installeur le signale, et la console refuse de lui donner les droits, #111 |
| Analyse en échec prise pour une analyse propre | Traité par #113, test `codes_test.go` |

### Sous-processus

Argus lance des outils du système et croit leur réponse. Sous Windows, une partie
passe par PowerShell. Un texte lu sur la machine n'y entre qu'encodé, jamais écrit
dans le script.

| Menace | État |
|---|---|
| Chemin choisi par un attaquant et exécuté comme du script | Traité en 1.4.1, tests `ps_liste_test.go` et `signature_windows_test.go` |
| Outil homonyme placé plus tôt dans le PATH, bibliothèque préchargée, profileur .NET ou module PowerShell du compte | Traité par #111, tests du paquet `internal/outil` |
| Réponse traduite, tronquée ou refusée, lue comme une réussite | Traité pour l'essentiel, états non évalués et tests `etats_test.go`, reste #104 |
| Outil bloqué | Délai maximal sur chaque outil |
| Outil lui-même remplacé par un attaquant administrateur | Limite assumée |

### Fichiers et noms lus sur la machine

| Menace | État |
|---|---|
| Nom de fichier qui agit sur le terminal ou le Markdown et masque un constat | Traité par #153, tests `texte_test.go` et `markdown_hostile_test.go` |
| Contenu qui fait échouer un analyseur | Une panique devient un contrôle en erreur, pas un arrêt. Fuzzing à étendre, #116 |
| Dossier énorme placé pour épuiser le parcours | Limite de fichiers, dossiers partagés parcourus en premier, parcours partiel déclaré |
| Élément malveillant caché derrière un interpréteur signé | En partie traité, #105 |
| Nouvel élément couvert par une ancienne dérogation | À traiter, #108 |

### Rapport dans le navigateur

Le serveur écoute sur la boucle locale, sur un port choisi par le système, et
s'arrête quand la page se ferme. L'adresse porte un jeton aléatoire de 256 bits,
échangé à la première page contre un cookie que les scripts ne lisent pas. La page
ne charge rien de l'extérieur et n'exécute que son propre script.

| Menace | État |
|---|---|
| Autre compte local qui lit le jeton dans la ligne de commande du navigateur | Traité par #110, le jeton ne sert qu'une fois, test `acces_test.go`. Un programme plus rapide que le navigateur peut encore le prendre, mais le rapport refuse alors de s'ouvrir, ce qui se voit |
| Page web qui vise le serveur local par un nom de domaine à elle | Traité par #110, en-tête Host vérifié et cookie `SameSite=Strict` |
| Navigateur lancé en root | Traité par #110, le navigateur n'est plus ouvert avec ces droits |

### Console de bureau

La page de la console appelle du code Go par les liaisons Wails. Un script injecté
dans cette page pourrait accepter un constat ou reprendre la référence.

| Menace | État |
|---|---|
| Texte d'un constat ou d'une dérogation exécuté comme du script | Traité par #110, échappement d'office et politique de sécurité stricte, essais `affichage.test.mjs` |
| Chemin arbitraire passé à une méthode exposée | Traité par #110, test `arguments_test.go` |
| Référence annoncée prise alors qu'elle a échoué | Traité par #113 |

### Installeur et publication

| Menace | État |
|---|---|
| Binaire modifié pendant le téléchargement | Empreintes SHA-256 publiées. Elles sont au même endroit que les binaires, donc sans valeur si la publication est compromise. Signature et provenance, #131 et #126 |
| Fichier installé modifié ensuite | Le manifeste de l'installeur le repère, un administrateur peut aussi changer le manifeste |
| Dépendance vulnérable | govulncheck, staticcheck et gosec, à chaque demande de fusion |
| Fusion dont les contrôles ont échoué | À traiter, #93 |

## Argus aux mains d'un attaquant

Un attaquant présent sur une machine peut y lancer Argus pour connaître ses
faiblesses. Cela lui fait gagner du temps, pas des droits. Argus ne lit que ce que
le compte qui le lance peut déjà lire, il n'exploite rien, ne modifie aucun
réglage du système et n'envoie rien.

Le vrai risque est un rapport déjà écrit. Produit en administrateur puis laissé
lisible, il donne à un compte ordinaire ce qu'il n'aurait pas pu relever lui-même.
Depuis #109, un rapport n'est donc lisible que par son
propriétaire.

## Les rapports sont des données sensibles

À traiter comme un rapport de test d'intrusion.

- Les garder dans un dossier réservé à celui qui audite, hors des partages et des
  dossiers synchronisés.
- Ne pas les joindre à un ticket ni à une issue publique. Un extrait relu suffit,
  sans nom de machine, de compte ni chemin personnel.
- Copier hors de la machine le rapport qui sert de point de comparaison. Un
  attaquant administrateur peut réécrire ceux qui y restent.
- Les supprimer quand la comparaison n'en a plus besoin.
- Ne pas se fier à un rapport reçu d'un tiers. Il n'est pas signé, et rien ne
  prouve qu'il vient d'une vraie analyse.

## Limites assumées

- **Noyau ou micrologiciel compromis.** Argus demande au système ce qu'il voit. Un
  rootkit noyau répond ce qu'il veut. Seule une analyse depuis un support de
  confiance, machine arrêtée, peut en juger.
- **Attaquant administrateur averti.** Il peut remplacer Argus, sa référence et les
  outils du système. Une réécriture de la référence sera plus visible avec #107,
  jamais impossible.
- **Référence prise trop tard.** Une référence prise sur une machine déjà compromise
  déclare cet état normal. Sous Linux, `--verify-packages` compare aux empreintes
  de la distribution, sans cette faiblesse.
- **Photographie.** Ce qui apparaît et disparaît entre deux analyses n'est pas vu.
  Argus ne remplace ni un antivirus ni une surveillance en continu.
- **Dérogation abusive.** Celui qui a le droit d'accepter un constat peut accepter
  n'importe lequel. Le rapport garde le motif et la gravité, il n'empêche rien.

## Tenir ce document à jour

Une demande de fusion le met à jour si elle ajoute une interface, une commande,
un mode d'exécution, un fichier d'état, un outil lancé avec des droits élevés ou un
échange réseau. Quand une issue citée est fermée, sa ligne passe à « Traité » et
cite le test qui le prouve.