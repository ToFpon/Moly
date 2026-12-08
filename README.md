# Moly

A simple virus scanner for GNOME, in GTK4 / libadwaita, using ClamAV: scan files and folders, see the state of the
virus database, put threats in quarantine — and nothing more.

![Moly](docs/captures/sombre.png)

- **Scan** files, a folder, your home folder or your downloads — or drop them on the window. Threats show up as
  they are found; a scan can be stopped at any time.
- **The state of the database** at a glance: date of the last update, number of signatures, whether automatic
  updates are running (the `clamav-freshclam` service of the system), and **Update now**.
- **Quarantine**: a threat is set aside without any permission (it can neither be opened nor run), and can be put
  back where it was in case of a false positive — never over another file. Or delete it for good.
- **Scheduled scan** (off by default), every day or every week, without opening the window: a timer of your own
  session, no administrator rights. Notification at the end, threats put in quarantine automatically if you wish.
  Caught up at startup if the computer was off at the planned time.
- **The scan settings of ClamTK**: potentially unwanted applications, heuristic scanning, hidden files and folders,
  files larger than 20 MB, subfolders.
- History of past scans.

Moly is a front end: the scanning itself is done by [ClamAV](https://www.clamav.net) (`clamscan`), and the database
is the system's, updated by `freshclam`.

Website: https://tofmicro.pages-perso.free.fr/Moly/

## Install

> [!IMPORTANT]
> **Moly needs ClamAV, the antivirus engine**: `clamav` (the scanner) and `clamav-freshclam` (keeps the virus
> database up to date). The commands below install them together with Moly. Right after installing, ClamAV
> downloads its virus database: give it a few minutes before your first scan.

Ubuntu 24.04 / 26.04, Zorin OS 18, Linux Mint 22:

```sh
sudo add-apt-repository ppa:nourpon/moly
sudo apt update && sudo apt install clamav clamav-freshclam moly
```

Other Debian-based distributions (Debian 13…): the .deb of the GitHub Releases, then
`sudo apt install clamav clamav-freshclam ./moly_*_all.deb`.

From the sources: `sudo apt install clamav clamav-freshclam`, then `bin/moly` (needs python3-gi, GTK 4.14,
libadwaita 1.5).

The first database download can take a few minutes after installing ClamAV. On a first scan, ClamAV loads its
signatures (10 to 20 seconds) before reading any file.

## Credits

The idea comes from a user who missed [ClamTK](https://github.com/dave-theunsub/clamtk) (no longer maintained); its
scan settings are kept. The name: moly is the herb Hermes gives Odysseus to protect him from Circe's poison.

## License

GPL-3.0-or-later.

---

# Moly (français)

Une analyse antivirus simple pour GNOME, en GTK4 / libadwaita, avec ClamAV : analyser fichiers et dossiers, voir
l'état de la base des signatures, mettre les menaces en quarantaine — et rien de plus.

![Moly](docs/captures/accueil.png)

- **Analyser** des fichiers, un dossier, le dossier personnel ou les téléchargements — ou les déposer sur la
  fenêtre. Les menaces apparaissent au fur et à mesure ; « Arrêter » à tout moment.

![Résultat](docs/captures/resultat.png)

- **L'état de la base** d'un coup d'œil : date de la dernière mise à jour, nombre de signatures, mise à jour
  automatique (le service `clamav-freshclam` du système), et **Mettre à jour maintenant**.
- **Quarantaine** : une menace est mise à l'écart sans aucun droit (elle ne peut ni s'ouvrir ni s'exécuter), et se
  remet à sa place en cas de fausse alerte — jamais par-dessus un autre fichier. Ou la supprimer définitivement.

![Quarantaine](docs/captures/quarantaine.png)

- **Analyse programmée** (coupée au départ), chaque jour ou chaque semaine, sans ouvrir la fenêtre : un minuteur de
  votre session, sans droits d'administrateur. Notification à la fin, menaces mises en quarantaine toutes seules si
  vous le voulez. Rattrapée au démarrage si le PC était éteint à l'heure prévue.

![Analyse programmée](docs/captures/programmee.png)

- **Les réglages d'analyse de ClamTK** : programmes potentiellement indésirables, analyse heuristique, fichiers et
  dossiers cachés, fichiers de plus de 20 Mo, sous-dossiers.

![Réglages](docs/captures/reglages.png)

- Historique des analyses.

Moly est une interface : l'analyse elle-même est faite par [ClamAV](https://www.clamav.net) (`clamscan`), et la
base est celle du système, mise à jour par `freshclam`.

## Installation

> [!IMPORTANT]
> **Moly a besoin de ClamAV, le moteur antivirus** : `clamav` (l'analyse) et `clamav-freshclam` (tient la base
> des virus à jour). Les commandes ci-dessous les installent avec Moly. Juste après l'installation, ClamAV
> télécharge sa base des virus : laissez-lui quelques minutes avant la première analyse.

Ubuntu 24.04 / 26.04, Zorin OS 18, Linux Mint 22 :

```sh
sudo add-apt-repository ppa:nourpon/moly
sudo apt update && sudo apt install clamav clamav-freshclam moly
```

Autres distributions basées sur Debian (Debian 13…) : le .deb des Releases de GitHub, puis
`sudo apt install clamav clamav-freshclam ./moly_*_all.deb`.

Depuis les sources : `sudo apt install clamav clamav-freshclam`, puis `bin/moly` (python3-gi, GTK 4.14,
libadwaita 1.5).

Le premier téléchargement de la base peut prendre quelques minutes après l'installation de ClamAV. À chaque
analyse, ClamAV charge d'abord ses signatures (10 à 20 secondes) avant de lire le premier fichier.

## Remerciements

L'idée vient d'un utilisateur à qui [ClamTK](https://github.com/dave-theunsub/clamtk) (plus maintenu) manquait ; ses
réglages d'analyse sont repris. Le nom : le moly est l'herbe qu'Hermès donne à Ulysse pour le protéger du poison de
Circé.

## Licence

GPL-3.0 ou ultérieure.
