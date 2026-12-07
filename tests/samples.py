"""Fichiers d'essai : le faux virus EICAR (reconnu par tous les antivirus, inoffensif) et une base de signatures
de test (Moly.Test.EICAR, trouvé n'importe où dans un fichier), pour ne dépendre ni d'Internet ni de la vraie
base de 200 Mo."""

import os

EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
SIGNATURE = "Moly.Test.EICAR"


def make_db(directory: str) -> str:
    """Base « .ndb » (corps du fichier, à n'importe quel décalage) : clamscan --database=…"""
    path = os.path.join(directory, "moly-test.ndb")
    with open(path, "w") as fh:
        fh.write(f"{SIGNATURE}:0:*:{EICAR.hex()}\n")
    return path


def make_cvd_header(path: str, name: str, version: int, sigs: int, built: int):
    """Faux .cvd : seul l'en-tête de 512 octets compte pour clam.db_info."""
    head = f"ClamAV-VDB:07 Dec 2026 07-24 +0000:{version}:{sigs}:90:md5:dsig:builder:{built}".encode()
    with open(path, "wb") as fh:
        fh.write(head.ljust(512, b" ") + b"\0" * 64)


def tree(base: str) -> dict:
    """Arbre d'essai : virus visibles, cachés, profonds, gros, et fichiers propres."""
    os.makedirs(os.path.join(base, "sous", "profond"), exist_ok=True)
    os.makedirs(os.path.join(base, ".cache"), exist_ok=True)
    files = {
        "virus": os.path.join(base, "facture.pdf.exe"),
        "deep": os.path.join(base, "sous", "profond", "pièce jointe.doc"),
        "hidden": os.path.join(base, ".cache", "x"),
        "hidden_file": os.path.join(base, ".config.sh"),
        "big": os.path.join(base, "gros.iso"),
        "clean": os.path.join(base, "propre.txt"),
        "clean2": os.path.join(base, "sous", "notes.txt"),
    }
    for k in ("virus", "deep", "hidden", "hidden_file"):
        with open(files[k], "wb") as fh:
            fh.write(EICAR)
    with open(files["big"], "wb") as fh:
        fh.write(b"\0" * (21 * 1024 * 1024))
        fh.write(EICAR)
    for k in ("clean", "clean2"):
        with open(files[k], "w") as fh:
            fh.write("rien à signaler\n")
    return files
