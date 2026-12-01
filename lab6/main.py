"""
Laboratorul 6 - Functii hash si semnaturi digitale

Studentul nr. k = 9 din lista grupei:
  Sarcina 2: semnatura RSA,     i = (9 mod 24) + 1 = 10 -> SHA-384, n >= 3072 biti
  Sarcina 3: semnatura ElGamal, i = (9 mod 24) + 1 = 10 -> SHA-256, p dat (2048 biti), g = 2

Mesajul m este textul decriptat in laboratorul 2 (fisierul message.txt).
Valoarea hash este folosita in reprezentarea ZECIMALA, conform notei din sarcina.

Programul repeta exact pasii din scripturile Wolfram (folderul wolfram/), afiseaza
toate valorile intermediare si le salveaza in rezultate.txt.

Utilizare:
  python main.py            -> ambele sarcini (RSA + ElGamal)
  python main.py rsa        -> doar sarcina 2
  python main.py elgamal    -> doar sarcina 3
"""

import hashlib
import math
import os
import secrets
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MESSAGE_FILE = os.path.join(BASE_DIR, "message.txt")
RESULTS_FILE = os.path.join(BASE_DIR, "rezultate.txt")

K = 9                                   # numarul de ordine in lista grupei
RSA_HASHES = ["MD4", "MD5", "MD2", "MD6-128", "MD6-256", "MD6-512", "SHA-1",
              "SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA3-224", "SHA3-256",
              "SHA3-384", "SHA3-512", "RipeMD-128", "RipeMD-160", "RipeMD-256",
              "RipeMD-320", "Whirlpool", "NTLM", "Haval192,3", "Haval224,4", "Haval256,4"]
ELGAMAL_HASHES = ["NTLM", "MD4", "MD5", "MD2", "MD6-128", "MD6-256", "MD6-512",
                  "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512", "SHA3-224",
                  "SHA3-256", "SHA3-384", "SHA3-512", "RipeMD-128", "RipeMD-160",
                  "RipeMD-256", "RipeMD-320", "Whirlpool", "Haval192,3", "Haval224,4",
                  "Haval256,4"]
PY_HASH = {"SHA-384": "sha384", "SHA-256": "sha256"}

RSA_MIN_BITS = 3072
RSA_E = 65537

# Parametrii dati pentru ElGamal (p are 2048 biti, g = 2)
ELGAMAL_P = int(
    "32317006071311007300153513477825163362488057133489075174588434139269806834136210002792056362640164685458556357935330816928"
    "82902308057347262527355474246124574102620252791657297286270630032526342821314576693141422365422094111134862999165747826803"
    "42305530863490506355577122191878903327295696961297438562417412362372251973464026918557977679768230146253979330580152268587"
    "30761197532436467475855460715043896844940366130497697812854295958659597567051283852132784468522925504568272879113720098931"
    "87395914337417583782600027803497319855206060753323412260325468408812003110590748428100399496695611969695624862903233807283"
    "9127039")
ELGAMAL_G = 2

_out_lines = []


def out(text=""):
    """Afiseaza textul si il pastreaza pentru fisierul rezultate.txt."""
    print(text)
    _out_lines.append(text)


# ------------------------------------------------------------ functii ajutatoare

def read_message():
    with open(MESSAGE_FILE, encoding="utf-8") as f:
        return f.read().rstrip("\r\n")


def hash_decimal(message, name):
    """Calculeaza hash-ul mesajului (UTF-8) si il intoarce ca numar zecimal."""
    digest = hashlib.new(PY_HASH[name], message.encode("utf-8")).hexdigest()
    return int(digest, 16), digest


def is_probable_prime(n, rounds=40):
    """Testul Miller-Rabin (acelasi tip de test folosit de PrimeQ in Wolfram)."""
    if n < 2:
        return False
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % small == 0:
            return n == small
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(lo, hi):
    """Echivalentul lui RandomPrime[{lo, hi}] din Wolfram."""
    while True:
        candidate = lo + secrets.randbelow(hi - lo + 1)
        candidate |= 1
        if candidate <= hi and is_probable_prime(candidate):
            return candidate


def random_integer(lo, hi):
    """Echivalentul lui RandomInteger[{lo, hi}] din Wolfram."""
    return lo + secrets.randbelow(hi - lo + 1)


def show(name, value):
    out(f"{name} =")
    out(f"  {value}")


def tampered(message):
    """Mesajul cu o singura litera modificata (pentru testul de integritate)."""
    return message.replace("Alberti", "Albertz", 1)


# ------------------------------------------------------------ Sarcina 2: RSA

def task_rsa(message):
    i = (K % 24) + 1
    hash_name = RSA_HASHES[i - 1]
    out("=" * 78)
    out("SARCINA 2. Semnatura digitala RSA")
    out("=" * 78)
    out(f"i = (k mod 24) + 1 = ({K} mod 24) + 1 = {i}  ->  functia hash: {hash_name}")

    out("\n[1] Calculul valorii hash a mesajului m")
    h, h_hex = hash_decimal(message, hash_name)
    out(f"{hash_name}(m) hex = {h_hex}")
    show(f"h = {hash_name}(m) zecimal", h)

    out("\n[2] Generarea cheilor RSA")
    # doua numere prime de cate 1537 biti -> n are cel putin 3073 >= 3072 biti
    lo, hi = 2 ** 1536, 2 ** 1537 - 1
    p = random_prime(lo, hi)
    q = random_prime(lo, hi)
    while q == p:
        q = random_prime(lo, hi)
    n = p * q
    phi = (p - 1) * (q - 1)
    e = RSA_E
    assert math.gcd(e, phi) == 1, "e nu este coprim cu phi(n); se regenereaza p, q"
    d = pow(e, -1, phi)
    show("p", p)
    show("q", q)
    show("n = p * q", n)
    out(f"lungimea lui n = {n.bit_length()} biti (cerinta: >= {RSA_MIN_BITS})")
    show("phi(n) = (p - 1)(q - 1)", phi)
    out(f"e = {e},  gcd(e, phi(n)) = {math.gcd(e, phi)}")
    show("d = e^(-1) mod phi(n)", d)
    out(f"control: (e * d) mod phi(n) = {(e * d) % phi}")
    out(f"cheia publica  = (n, e)\ncheia privata  = (n, d)")
    assert h < n

    out("\n[3] Semnarea: s = h^d mod n")
    s = pow(h, d, n)
    show("s", s)

    out("\n[4] Verificarea: h' = s^e mod n, se compara cu h")
    h_check = pow(s, e, n)
    show("h' = s^e mod n", h_check)
    ok = h_check == h
    out(f"h' == h  ->  {ok}  =>  semnatura {'VALIDA' if ok else 'INVALIDA'}")

    out("\n[5] Test de integritate: mesaj modificat ('Alberti' -> 'Albertz')")
    h_bad, _ = hash_decimal(tampered(message), hash_name)
    show(f"h* = {hash_name}(m*)", h_bad)
    out(f"s^e mod n == h*  ->  {h_check == h_bad}  =>  semnatura respinsa pentru m*")
    return ok


# ------------------------------------------------------------ Sarcina 3: ElGamal

def task_elgamal(message):
    i = (K % 24) + 1
    hash_name = ELGAMAL_HASHES[i - 1]
    p, g = ELGAMAL_P, ELGAMAL_G
    out("=" * 78)
    out("SARCINA 3. Semnatura digitala ElGamal")
    out("=" * 78)
    out(f"i = (k mod 24) + 1 = ({K} mod 24) + 1 = {i}  ->  functia hash: {hash_name}")

    out("\n[1] Parametrii publici ai sistemului")
    show("p", p)
    out(f"lungimea lui p = {p.bit_length()} biti, p prim: {is_probable_prime(p)}")
    out(f"g = {g}")

    out("\n[2] Calculul valorii hash a mesajului m")
    h, h_hex = hash_decimal(message, hash_name)
    out(f"{hash_name}(m) hex = {h_hex}")
    show(f"h = {hash_name}(m) zecimal", h)

    out("\n[3] Generarea cheilor")
    x = random_integer(2, p - 2)
    y = pow(g, x, p)
    show("cheia privata x (1 < x < p-1)", x)
    show("cheia publica y = g^x mod p", y)

    out("\n[4] Semnarea")
    k = random_integer(2, p - 2)
    while math.gcd(k, p - 1) != 1:
        k = random_integer(2, p - 2)
    show("k aleator, gcd(k, p-1) = 1", k)
    r = pow(g, k, p)
    show("r = g^k mod p", r)
    k_inv = pow(k, -1, p - 1)
    show("k^(-1) mod (p-1)", k_inv)
    s = ((h - x * r) * k_inv) % (p - 1)
    show("s = (h - x*r) * k^(-1) mod (p-1)", s)
    out("semnatura = (r, s)")

    out("\n[5] Verificarea: 0 < r < p si g^h mod p == (y^r * r^s) mod p")
    left = pow(g, h, p)
    right = (pow(y, r, p) * pow(r, s, p)) % p
    show("v1 = g^h mod p", left)
    show("v2 = y^r * r^s mod p", right)
    ok = 0 < r < p and left == right
    out(f"v1 == v2  ->  {left == right}  =>  semnatura {'VALIDA' if ok else 'INVALIDA'}")

    out("\n[6] Test de integritate: mesaj modificat ('Alberti' -> 'Albertz')")
    h_bad, _ = hash_decimal(tampered(message), hash_name)
    left_bad = pow(g, h_bad, p)
    out(f"g^h* mod p == v2  ->  {left_bad == right}  =>  semnatura respinsa pentru m*")
    return ok


def main():
    what = sys.argv[1].lower() if len(sys.argv) > 1 else "all"
    if what not in ("all", "rsa", "elgamal"):
        print("Utilizare: python main.py [rsa|elgamal]")
        sys.exit(1)

    message = read_message()
    out(f"Mesajul m (lab. 2), {len(message)} caractere:")
    out(message)
    out()

    if what in ("all", "rsa"):
        task_rsa(message)
        out()
    if what in ("all", "elgamal"):
        task_elgamal(message)

    with open(RESULTS_FILE, "w", encoding="utf-8") as f:
        f.write("\n".join(_out_lines) + "\n")
    print(f"\nRezultatele au fost salvate in {RESULTS_FILE}")


if __name__ == "__main__":
    main()
