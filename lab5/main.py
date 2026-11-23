"""
Laboratorul 5 - Infrastructura cu Chei Publice (PKI) si Semnatura Digitala

Scriptul foloseste utilitarul OpenSSL pentru a:
  1. genera cheia privata a CA (RSA 4096) si certificatul auto-semnat (3650 zile);
  2. emite chei private (RSA >= 2048) si certificate (365 zile) pentru utilizatori;
  3. revoca certificatele utilizatorilor si genera lista de revocare (CRL);
  4. semna un fisier cu cheia privata a unui utilizator (RSA + SHA-256);
  5. verifica semnatura unui fisier (lant de certificare + CRL + semnatura).

Utilizare:
  python main.py                      -> meniu interactiv
  python main.py init-ca
  python main.py issue <user> [--bits 2048]
  python main.py revoke <user>
  python main.py sign <user> <fisier>
  python main.py verify <user> <fisier> [--sig <fisier.sig>]
  python main.py list
"""

import argparse
import os
import re
import shutil
import subprocess
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PKI_DIR = os.path.join(BASE_DIR, "pki")
CONFIG = os.path.join(BASE_DIR, "openssl.cnf")

OPENSSL = os.environ.get("OPENSSL") or shutil.which("openssl") or "openssl"

CA_KEY = os.path.join("private", "ca.key.pem")
CA_CERT = os.path.join("certs", "ca.cert.pem")
CA_CRL = os.path.join("crl", "ca.crl.pem")

CA_KEY_BITS = 4096
CA_DAYS = 3650
USER_MIN_BITS = 2048
USER_DAYS = 365
CA_SUBJECT = "/C=MD/ST=Chisinau/L=Chisinau/O=UTM/OU=Criptografie/CN=UTM Internal Root CA"


class PKIError(Exception):
    pass


# ---------------------------------------------------------------- utilitare

def run(args, check=True, quiet=False):
    """Ruleaza o comanda OpenSSL in directorul PKI si returneaza rezultatul."""
    cmd = [OPENSSL] + args
    if not quiet:
        print("  $ openssl " + " ".join(args))
    res = subprocess.run(cmd, cwd=PKI_DIR, capture_output=True, text=True)
    if check and res.returncode != 0:
        raise PKIError(res.stderr.strip() or res.stdout.strip())
    return res


def user_paths(user):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", user):
        raise PKIError("Numele utilizatorului poate contine doar litere, cifre, '_', '-', '.'")
    return {
        "key": os.path.join("users", user, f"{user}.key.pem"),
        "csr": os.path.join("users", user, f"{user}.csr.pem"),
        "cert": os.path.join("users", user, f"{user}.cert.pem"),
        "dir": os.path.join(PKI_DIR, "users", user),
    }


def abs_pki(rel):
    return os.path.join(PKI_DIR, rel)


def require_ca():
    if not os.path.exists(abs_pki(CA_CERT)):
        raise PKIError("CA nu este initializat. Rulati mai intai: python main.py init-ca")


def env_with_config():
    os.environ["OPENSSL_CONF"] = CONFIG


# --------------------------------------------------------------- operatii CA

def init_ca(force=False):
    """Genereaza cheia privata a CA (RSA 4096) si certificatul auto-semnat (10 ani)."""
    if os.path.exists(abs_pki(CA_CERT)) and not force:
        raise PKIError("CA exista deja (folositi --force pentru a-l reinitializa).")
    if force and os.path.isdir(PKI_DIR):
        shutil.rmtree(PKI_DIR)

    for d in ("certs", "crl", "newcerts", "private", "users", "signatures"):
        os.makedirs(os.path.join(PKI_DIR, d), exist_ok=True)
    open(abs_pki("index.txt"), "w").close()
    with open(abs_pki("index.txt.attr"), "w") as f:
        f.write("unique_subject = no\n")
    with open(abs_pki("serial"), "w") as f:
        f.write("1000\n")
    with open(abs_pki("crlnumber"), "w") as f:
        f.write("1000\n")

    print(f"[1] Generare cheie privata CA (RSA {CA_KEY_BITS} biti)")
    run(["genpkey", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{CA_KEY_BITS}",
         "-out", CA_KEY])

    print(f"[2] Generare certificat auto-semnat CA (valabil {CA_DAYS} zile)")
    run(["req", "-config", CONFIG, "-new", "-x509", "-sha256",
         "-key", CA_KEY, "-days", str(CA_DAYS),
         "-subj", CA_SUBJECT, "-extensions", "v3_ca", "-out", CA_CERT])

    print("[3] Generare lista de revocare initiala (CRL)")
    gen_crl()

    print("\nCA initializat cu succes:")
    print(f"  cheie privata : {abs_pki(CA_KEY)}")
    print(f"  certificat    : {abs_pki(CA_CERT)}")
    show_cert(CA_CERT)


def gen_crl():
    run(["ca", "-config", CONFIG, "-gencrl", "-out", CA_CRL])


def show_cert(rel_cert):
    res = run(["x509", "-in", rel_cert, "-noout", "-subject", "-issuer",
               "-serial", "-dates"], quiet=True)
    for line in res.stdout.strip().splitlines():
        print("    " + line)
    res = run(["x509", "-in", rel_cert, "-noout", "-text"], quiet=True)
    m = re.search(r"Public-Key: \((\d+) bit\)", res.stdout)
    if m:
        print(f"    dimensiune cheie = {m.group(1)} biti")


# --------------------------------------------------------- operatii utilizator

def issue_user(user, bits=USER_MIN_BITS):
    """Emite cheia privata (RSA) si certificatul (365 zile) unui utilizator."""
    require_ca()
    if bits < USER_MIN_BITS:
        raise PKIError(f"Dimensiunea minima a cheii utilizatorului este {USER_MIN_BITS} biti.")
    p = user_paths(user)
    if os.path.exists(abs_pki(p["cert"])) and cert_status(user) == "V":
        raise PKIError(f"Utilizatorul '{user}' are deja un certificat valid.")
    os.makedirs(p["dir"], exist_ok=True)

    print(f"[1] Generare cheie privata pentru '{user}' (RSA {bits} biti)")
    run(["genpkey", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{bits}",
         "-out", p["key"]])

    print("[2] Generare cerere de certificat (CSR)")
    subj = f"/C=MD/O=UTM/OU=Criptografie/CN={user}"
    run(["req", "-config", CONFIG, "-new", "-sha256", "-key", p["key"],
         "-subj", subj, "-out", p["csr"]])

    print(f"[3] Semnarea CSR de catre CA (certificat valabil {USER_DAYS} zile)")
    run(["ca", "-config", CONFIG, "-batch", "-notext", "-md", "sha256",
         "-extensions", "usr_cert", "-days", str(USER_DAYS),
         "-in", p["csr"], "-out", p["cert"]])

    print("[4] Verificarea certificatului emis fata de CA")
    res = run(["verify", "-CAfile", CA_CERT, p["cert"]])
    print("    " + res.stdout.strip())

    print(f"\nUtilizator '{user}' emis cu succes:")
    print(f"  cheie privata : {abs_pki(p['key'])}")
    print(f"  certificat    : {abs_pki(p['cert'])}")
    show_cert(p["cert"])


def revoke_user(user):
    """Revoca certificatul utilizatorului si actualizeaza CRL-ul."""
    require_ca()
    p = user_paths(user)
    if not os.path.exists(abs_pki(p["cert"])):
        raise PKIError(f"Utilizatorul '{user}' nu are certificat.")
    if cert_status(user) == "R":
        raise PKIError(f"Certificatul utilizatorului '{user}' este deja revocat.")

    print(f"[1] Revocarea certificatului utilizatorului '{user}'")
    run(["ca", "-config", CONFIG, "-revoke", p["cert"], "-crl_reason", "keyCompromise"])
    print("[2] Regenerarea listei de revocare (CRL)")
    gen_crl()
    res = run(["crl", "-in", CA_CRL, "-noout", "-text"], quiet=True)
    print("\n" + "\n".join("    " + l for l in res.stdout.splitlines()
                           if "Serial" in l or "Revocation" in l or "Update" in l))
    print(f"\nCertificatul lui '{user}' a fost revocat. Cheia sa privata nu mai poate fi folosita pentru semnare.")


def cert_serial(user):
    res = run(["x509", "-in", user_paths(user)["cert"], "-noout", "-serial"], quiet=True)
    return res.stdout.strip().split("=")[1].upper()


def cert_status(user):
    """Returneaza starea din baza de date a CA: V (valid), R (revocat), E (expirat)."""
    serial = cert_serial(user)
    with open(abs_pki("index.txt")) as f:
        for line in f:
            cols = line.rstrip("\n").split("\t")
            if len(cols) >= 4 and cols[3].upper() == serial:
                return cols[0]
    return "?"


def check_cert(user):
    """Verifica certificatul fata de CA si CRL. Returneaza (ok, mesaj)."""
    p = user_paths(user)
    res = run(["verify", "-crl_check", "-CAfile", CA_CERT, "-CRLfile", CA_CRL, p["cert"]],
              check=False)
    out = (res.stdout + res.stderr).strip()
    return res.returncode == 0, out


def sign_file(user, path, sig_path=None):
    """Semneaza un fisier cu cheia privata a utilizatorului (RSA + SHA-256)."""
    require_ca()
    p = user_paths(user)
    if not os.path.exists(abs_pki(p["key"])):
        raise PKIError(f"Utilizatorul '{user}' nu are cheie privata emisa.")
    path = os.path.abspath(path)
    if not os.path.isfile(path):
        raise PKIError(f"Fisierul '{path}' nu exista.")

    print(f"[1] Verificarea certificatului lui '{user}' (lant CA + CRL)")
    ok, msg = check_cert(user)
    print("    " + msg.replace("\n", "\n    "))
    if not ok:
        raise PKIError(f"Certificatul lui '{user}' nu este valid (revocat/expirat). Semnarea este refuzata.")

    if sig_path is None:
        sig_path = os.path.join(PKI_DIR, "signatures",
                                f"{os.path.basename(path)}.{user}.sig")
    sig_path = os.path.abspath(sig_path)

    print("[2] Semnarea fisierului (hash SHA-256, semnatura RSA)")
    run(["dgst", "-sha256", "-sign", p["key"], "-out", sig_path, path])
    print(f"\nSemnatura a fost creata: {sig_path}")
    return sig_path


def verify_file(user, path, sig_path=None):
    """Verifica semnatura unui fisier folosind certificatul utilizatorului."""
    require_ca()
    p = user_paths(user)
    path = os.path.abspath(path)
    if sig_path is None:
        sig_path = os.path.join(PKI_DIR, "signatures",
                                f"{os.path.basename(path)}.{user}.sig")
    sig_path = os.path.abspath(sig_path)
    for f in (abs_pki(p["cert"]), path, sig_path):
        if not os.path.isfile(f):
            raise PKIError(f"Fisierul '{f}' nu exista.")

    print(f"[1] Verificarea certificatului lui '{user}' (lant CA + CRL)")
    cert_ok, msg = check_cert(user)
    print("    " + msg.replace("\n", "\n    "))

    print("[2] Extragerea cheii publice din certificat")
    pub = os.path.join("users", user, f"{user}.pub.pem")
    run(["x509", "-in", p["cert"], "-pubkey", "-noout", "-out", pub])

    print("[3] Verificarea semnaturii")
    res = run(["dgst", "-sha256", "-verify", pub, "-signature", sig_path, path], check=False)
    sig_ok = res.returncode == 0
    print("    " + (res.stdout + res.stderr).strip())

    print()
    if sig_ok and cert_ok:
        print(f"REZULTAT: Semnatura VALIDA - fisierul a fost semnat de '{user}' si nu a fost modificat.")
    elif sig_ok and not cert_ok:
        print(f"REZULTAT: Semnatura corecta matematic, DAR certificatul lui '{user}' este revocat/invalid -> NU se accepta.")
    else:
        print("REZULTAT: Semnatura INVALIDA - fisierul a fost modificat sau nu a fost semnat de acest utilizator.")
    return sig_ok and cert_ok


def list_users():
    require_ca()
    stari = {"V": "valid", "R": "revocat", "E": "expirat"}
    print(f"{'Serial':<8} {'Stare':<9} {'Expira (UTC)':<15} Subiect")
    with open(abs_pki("index.txt")) as f:
        for line in f:
            cols = line.rstrip("\n").split("\t")
            if len(cols) < 6:
                continue
            print(f"{cols[3]:<8} {stari.get(cols[0], cols[0]):<9} {cols[1]:<15} {cols[5]}")


# -------------------------------------------------------------------- meniu

def menu():
    actions = {
        "1": ("Initializare CA (cheie RSA 4096 + certificat auto-semnat 10 ani)", None),
        "2": ("Emitere cheie si certificat pentru utilizator", None),
        "3": ("Revocare certificat utilizator", None),
        "4": ("Semnare fisier", None),
        "5": ("Verificare semnatura", None),
        "6": ("Lista certificate emise", None),
        "0": ("Iesire", None),
    }
    while True:
        print("\n===== PKI intern - OpenSSL =====")
        for k, (txt, _) in actions.items():
            print(f"  {k}. {txt}")
        opt = input("Optiune: ").strip()
        try:
            if opt == "1":
                force = os.path.exists(abs_pki(CA_CERT)) and \
                    input("CA exista. Reinitializare (se sterg toate datele)? [d/N]: ").lower() == "d"
                init_ca(force=force)
            elif opt == "2":
                user = input("Nume utilizator: ").strip()
                bits = input(f"Dimensiune cheie [{USER_MIN_BITS}]: ").strip()
                issue_user(user, int(bits) if bits else USER_MIN_BITS)
            elif opt == "3":
                revoke_user(input("Nume utilizator: ").strip())
            elif opt == "4":
                user = input("Nume utilizator: ").strip()
                sign_file(user, input("Cale fisier: ").strip().strip('"'))
            elif opt == "5":
                user = input("Nume utilizator (semnatar): ").strip()
                path = input("Cale fisier: ").strip().strip('"')
                sig = input("Cale semnatura [implicit]: ").strip().strip('"') or None
                verify_file(user, path, sig)
            elif opt == "6":
                list_users()
            elif opt == "0":
                break
            else:
                print("Optiune invalida.")
        except (PKIError, ValueError) as e:
            print(f"EROARE: {e}")


def main():
    env_with_config()
    if len(sys.argv) == 1:
        menu()
        return

    ap = argparse.ArgumentParser(description="PKI intern cu OpenSSL")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("init-ca"); s.add_argument("--force", action="store_true")
    s = sub.add_parser("issue"); s.add_argument("user"); s.add_argument("--bits", type=int, default=USER_MIN_BITS)
    s = sub.add_parser("revoke"); s.add_argument("user")
    s = sub.add_parser("sign"); s.add_argument("user"); s.add_argument("file"); s.add_argument("--sig")
    s = sub.add_parser("verify"); s.add_argument("user"); s.add_argument("file"); s.add_argument("--sig")
    sub.add_parser("list")
    a = ap.parse_args()

    try:
        if a.cmd == "init-ca":
            init_ca(a.force)
        elif a.cmd == "issue":
            issue_user(a.user, a.bits)
        elif a.cmd == "revoke":
            revoke_user(a.user)
        elif a.cmd == "sign":
            sign_file(a.user, a.file, a.sig)
        elif a.cmd == "verify":
            sys.exit(0 if verify_file(a.user, a.file, a.sig) else 1)
        elif a.cmd == "list":
            list_users()
    except PKIError as e:
        print(f"EROARE: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
