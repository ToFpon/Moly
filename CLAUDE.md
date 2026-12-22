# Moly — notes de travail

Analyse antivirus (ClamAV) en GTK4 / libadwaita, en Python, dans la famille d'Odysseus, Ithaca, Nausicaa, Calypso,
Télémaque, Sirène, Argos, Éos, Phémios, Euryclée et Mentor (même ossature : i18n, réglages, fonctionnalités, vrais
dialogues, tests, paquet ; reprise d'Éos). Idée de l'utilisateur allemand qui fait beaucoup de retours à Tof :
ClamTK n'est plus maintenu, ClamUI est trop chargé — une interface moderne, réduite à l'essentiel (mettre à jour la
base, analyser fichiers / dossiers, analyse programmée, les réglages de ClamTK). Nom : le moly, l'herbe qu'Hermès
donne à Ulysse pour le protéger du poison de Circé (fleur blanche, racine noire) — le premier antidote.

## Règles

- Répondre à Tof en français, tutoiement, avis francs. Messages de commit en français.
- Dossiers des dépôts chez Tof (la casse compte) : ~/argos, ~/Calypso, ~/Ithaca, ~/Nausicaa, ~/Odysseus, ~/Sirene,
  ~/Telemaque, ~/Eos, ~/Phemios, ~/tuya-dash, ~/mentor, ~/Moly (cloné par `git clone https://github.com/ToFpon/Moly
  ~/Moly`). Toujours donner les commandes complètes, `git pull` compris.
- Cible : Zorin OS 18.1 (Ubuntu 24.04, GNOME 46, X11, GTK 4.14, libadwaita 1.5, Python 3.12, ClamAV 1.5). Pas d'API
  plus récente (pas d'Adw.Dialog, Adw.AlertDialog, Adw.ButtonRow, Adw.Spinner…). Paquets apt seulement.
- Travail directement sur main. Publier seulement sur « on publie ».
- Le `python3` du bac à sable n'a pas `gi` : utiliser `python3.12`.
- Tout texte visible passe par `tr()` / `ntr()`. Après modification : `python3 tools/update-pot.py`, compléter
  `data/locale/en.po` et `de.po`, puis `msgfmt -c --statistics` et `msgcmp`.
- Dialogues : de vraies fenêtres (`common.AlertDialog`, `common.DialogWindow`, `Adw.PreferencesWindow`,
  `Adw.AboutWindow`). Thème du système : `data/base.css` ne fait que de la mise en page (couleurs du thème :
  @success_color, @warning_color, @error_color).
- Fonctionnalités dans `moly/features.py` (schedule — coupée —, notify, db_warning), consultées au moment de l'usage.
- Toute fonction passée à `idle_add` / `timeout_add` renvoie False (sauf répétition voulue).
- Noms de fichiers : titres de lignes en TEXTE BRUT (`window.row_title`, `set_use_markup(False)` avant le titre).
- JAMAIS de vrai logiciel malveillant ici : les tests utilisent le faux virus EICAR et une base de test.

## Architecture

- `backend/clam.py` (sans GTK) : `clamscan` / `freshclam` du système ; état de la base = en-tête de 512 octets des
  `.cvd` / `.cld` (« ClamAV-VDB:date:version:signatures:…:heure », lu sans programme, le .cld le plus récent gagne)
  dans `DatabaseDirectory` de freshclam.conf (sinon /var/lib/clamav ; `MOLY_DB_DIR` pour les tests) ; service
  `clamav-freshclam` lu par `systemctl show` (lecture seule). La base appartient au système : « Mettre à jour
  maintenant » = `pkexec systemctl restart clamav-freshclam` (il télécharge au démarrage ; freshclam lancé à côté
  du service échoue sur son verrou), sinon `pkexec freshclam` ; `MOLY_UPDATE_CMD` pour les tests.
  Mises à jour automatiques (idée de l'utilisateur allemand) : `auto_updates` = service ACTIVÉ (`is-enabled`) ET en
  marche ; `set_auto_updates` = `pkexec systemctl enable|disable --now clamav-freshclam` (service du SYSTÈME, pour
  tous les utilisateurs ; `MOLY_AUTO_CMD` pour les tests) ; fréquence = « Checks » de freshclam.conf
  (`checks_per_day`, `MOLY_FRESHCLAM_CONF`), en LECTURE SEULE : Debian / Ubuntu réécrivent ce fichier (debconf) à
  chaque mise à jour de ClamAV — on donne `sudo dpkg-reconfigure clamav-freshclam`. Pas de mises à jour
  « programmées » à nous : le service vérifie déjà 24 fois par jour.
- `backend/scan.py` : `Scan` = clamscan dans son groupe de processus (Arrêter = SIGTERM au groupe), sortie lue ligne à
  ligne (« chemin: X FOUND / OK / Excluded / Symbolic link / Empty file », « WARNING: chemin: … » = erreur), stderr
  lu à part, LC_ALL=C, noms en surrogateescape. Réglages de ClamTK → options : `--detect-pua`, `--heuristic-alerts`,
  cachés exclus par `--exclude` / `--exclude-dir` « /\.[^/]*$ », gros fichiers `--max-filesize` /
  `--max-scansize` 20M ou 2047M (clamscan ne lit pas au-delà de 2 Go - 1), `-r` (sans lui, premier niveau
  seulement). Avancement : fichiers comptés à part (`count_files`, mêmes règles ; « Excluded » ne compte pas),
  « Chargement des signatures… » avant la première ligne (10 à 20 s avec la vraie base). Code 2 avec des fichiers
  lus = fait (erreurs de droits) ; sinon échec avec la ligne ERROR de clamscan. `MOLY_CLAM_DB` = `--database=`.
- `backend/quarantine.py` : ~/.local/share/moly/quarantine/<horodatage-hasard>/file (droits 0000) + info.json
  (chemin d'origine, menace, date, taille, droits). Renommage, sinon copie + fsync puis suppression de
  l'original ; remise par lien dur (jamais par-dessus un fichier : « nom (2) »), droits d'origine rendus.
- `backend/history.py` : 100 dernières analyses (history.json). Fichiers non lus : nombre + les 200 premiers (`error_list`, retour de
  l'utilisateur allemand : rouverte depuis « Dernière analyse », la liste était VIDE — seul le nombre était gardé) ;
  au-delà, « … et N autres » ; analyse d'avant (sans liste) : pas de flèche, « liste non gardée » (`fichiers_non_lus`). `backend/schedule.py` : minuteur systemd de
  l'UTILISATEUR (`moly-scan.timer` OnCalendar + Persistent=true, `moly-scan.service` = `moly --scheduled`, Nice /
  IOSchedulingClass idle), posé / retiré par `app.sync_schedule` (réglages schedule_* et fonctionnalité, 400 ms
  après le dernier changement) ; `MOLY_SYSTEMCTL` pour les tests.
- `app.py` : instance unique, HANDLES_COMMAND_LINE (`moly CHEMIN…` = analyse, `--scheduled` = analyse sans fenêtre
  des dossiers choisis — [] = dossier personnel —, `hold()` pendant l'analyse ; fenêtre ouverte : l'analyse s'y
  montre), `finish_scan` (quarantaine automatique si réglée, historique, notification Gio : menace = priorité
  haute, sinon seulement fenêtre pas au premier plan).
- `ui/window.py` : Adw.NavigationView — accueil (état : icône bouclier / avertissement / erreur aux couleurs du
  thème, date de la base, signatures, service ; « Mettre à jour maintenant » SEULEMENT quand la base pose problème
  (absente, vieille), sinon ligne « Mises à jour de la base » → Préférences → Mises à jour ; Analyser : fichiers Ctrl+O, dossier
  Ctrl+Maj+O, dossier personnel, téléchargements ; dépôt de fichiers sur la fenêtre ; dernière analyse ; analyse
  programmée), analyse (progression, fichier en cours, menaces au fil de l'eau, Arrêter ; `can_pop` faux pendant),
  résultat (en-tête maison : un Adw.StatusPage dans une boîte perdait son titre ; une ligne par menace :
  Quarantaine / Supprimer définitivement ; « Tout mettre en quarantaine » ; fichiers non lus), quarantaine
  (Remettre — question, fausse alerte —, Supprimer), historique. `ui/preferences.py` : Général, Mises à jour (base, « Mettre à jour
  maintenant », interrupteur des mises à jour automatiques — montre l'état RÉEL du service après coup —, fréquence),
  Analyse (les
  réglages de ClamTK), Programmée (activer = fonctionnalité `schedule`, fréquence, jour, heure, minute, action en
  cas de menace, dossiers), Fonctionnalités.

## Tests

```sh
python3.12 -m unittest discover -s tests            # moteur : vrai clamscan sur une base de test (EICAR)
xvfb-run -a python3.12 tests/ui_smoke.py             # doit finir par « Aucune erreur. »
LANGUAGE=en … ; LANGUAGE=de …
python3 -m pyflakes moly tests tools
```

`tests/samples.py` : EICAR, base `.ndb` (corps du fichier, à n'importe quel décalage : un EICAR au bout d'un fichier
de 21 Mo est trouvé, ou pas selon le réglage « gros fichiers »), faux en-têtes .cvd, arbre d'essai (caché, profond,
gros, propres). `tests/demo.py` : session jetable (XDG, base de test, faux systemctl, mise à jour factice).
Bac à sable : `apt install clamav clamav-daemon` ; freshclam ne joint pas database.clamav.net d'ici (pas grave).
Captures : `LANGUAGE=fr xvfb-run -a -s "-screen 0 1400x1000x24" python3.12 tools/screenshot.py SORTIE.png
[--dark] [--size=LxH] [--page=home|results|quarantine|history] [--prefs=PAGE]`.

## Chasse de décembre 2026 (tests `test_hunt`, `chasse_decembre` d'ui_smoke : ils échouent sur la 0.2.2)

- FAUX « Aucune menace trouvée » : dossier CACHÉ choisi exprès avec « Fichiers cachés » coupé (clamscan l'écartait lui-même)
  → exclusions ancrées SOUS chaque dossier demandé (`arguments(opts, targets)`, `_regex`) ; dossier sans droits
  (« Can't open directory. ») et message inconnu sur un vrai fichier → « Fichiers non lus » ; fichier de plus de 2 Go
  (clamscan répond « OK » sans le lire) → « toobig » ; rien lu du tout → « Rien n'a été analysé ».
- Retour à la ligne dans un nom : clamscan coupe la ligne, et un dossier piégé (« x\n/home/moi/lettre.odt ») faisait
  mettre en quarantaine un AUTRE fichier → `resolve_line` recolle avec les lignes d'avant si ce fichier existe.
- Quarantaine : fiche écrite AVANT de déplacer (disque plein : fichier parti sans fiche, introuvable) ; dossier de la
  quarantaine écarté des analyses ; droits refusés à la remise (clé FAT) : pas une erreur.
- Analyse demandée pendant une autre (« Analyser avec Moly », programmée) : mise en attente (`_next`), lancée quand les
  menaces de la première ne sont plus à l'écran ; avant, perdue sans un mot.
- Fenêtre fermée pendant l'analyse programmée : elle continue (`app.adopt_scan`). Session fermée : clamscan arrêté
  (`do_shutdown`). « Arrêter » au moment du lancement : pris en compte.
- Rouvert depuis l'historique, un fichier modifié depuis n'a plus de bouton « Supprimer ».

## Publication (comme Éos)

Paquet, commande et module : `moly` (nom libre chez Debian sid et Ubuntu noble, vérifié le 07/12/2026). PPA
`ppa:nourpon/moly` (créé par Tof) : `tools/ppa.sh` chez Tof (noble puis
resolute, garde-fou « à » en fin de ligne du changelog, puis le site par `tools/site.sh`, dossier Moly des pages perso
Free). Nouvelle version : version dans `moly/__init__.py`, `debian/moly.1`, `<release>` de la fiche AppStream, entrée
de `debian/changelog` (« X~noble1 », date RÉELLE — `date -R`), commit « Version X » sur main :
`.github/workflows/release-deb.yml` publie le .deb. Depends : clamav (+ python3-gi, GTK, libadwaita) ; Recommends :
clamav-freshclam, pkexec. Site : `site/index.html` (anglais, tons « moly » : vert profond, fleur blanche, cœur doré ;
Odysseus bleu, Ithaca violet, Nausicaa orange, Calypso turquoise, Télémaque vert, Sirène corail, Argos doré, Éos
aurore, Phémios bronze) ; version dans la pastille et l'accroche ; aucune ligne de plus de 512 caractères. Captures :
`site/img/` en anglais, sombre sauf light.png (dark, light, results `--page=results`, quarantine, settings
`--prefs=scan --size=700x560`, schedule `--prefs=schedule --schedule --size=700x700`) ; README `docs/captures/` en
français (accueil, sombre, resultat, quarantaine, reglages, programmee). Préférences : 860 px de large, puis élargies à l'ouverture
tant que libadwaita met les onglets EN BAS, petits (`PreferencesWindow._fit_tabs`, 90 % de l'écran au plus ; retour de
l'utilisateur allemand avec le 5e onglet « Mises à jour » et sa police agrandie : à 700 px, ils descendaient). Paquet vérifié ici : dpkg-buildpackage, lintian sans remarque, appstreamcli
validate (note pédante), desktop-file-validate.

## Feuille de route

1. FAIT et publié en 0.1.0 (validé par Tof, à essayer par l'utilisateur allemand) : moteur, fenêtre, préférences, programmation,
   traductions en / de (158 textes), paquet, site, README.
2. FAIT et publié en 0.2.0 (validé par Tof : « nickel »), puis 0.2.1 (onglets des Préférences gardés en haut), puis 0.2.2 (onglet « Updates » en allemand, suggestion de l'utilisateur allemand) : fichiers non lus gardés dans l'historique, onglet Mises à jour ; « Analyser avec Moly » dans
   le clic droit d'Odysseus (côté Odysseus). Idées : clamdscan --fdpass si clamav-daemon tourne
   (pas de 15 s de chargement à chaque analyse).
