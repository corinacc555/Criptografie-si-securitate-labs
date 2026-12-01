(* ================================================================
   Laboratorul 6 - Sarcina 3: Semnatura digitala ElGamal
   Student nr. k = 9  ->  i = (9 mod 24) + 1 = 10  ->  SHA-256
   p (2048 biti) si generatorul g = 2 sunt dati in sarcina
   Se ruleaza in Wolfram Mathematica / Wolfram Cloud (Shift+Enter)
   ================================================================ *)

(* Pasul 0. Mesajul m obtinut in laboratorul 2 *)
m = "Each new setting of Alberti's disk brought into play a new cipher alphabet, in which both the plaintext and the ciphertext equivalents are changed in regard to one another. There are as many of these alphabets as there are positions of his disk, and this multiplicity means that Alberti here devised the first polyalphabetic cipher. This achievement-critical in the history of cryptology-Alberti then crowned by another remarkable invention: enciphered code. It was for this that he had put numbers in the outer ring. In a table he permuted the numbers 1 to 4 in two-, three-, and four-digit groups, from 11 to 4444, and used these as 336 codegroups for a small code. \"In this table, according to agreement, we shall enter in the various lines at the numbers whatever complete phrases we please, for example, corresponding to 12, 'We have made ready the ships which we promised and supplied them with troops and grain.' \" These code values did not change, any more than the mixed alphabet of the disk did. But the digits resulting from an encoding were then enciphered with the disk just as if they were plaintext letters. In Alberti's words, \"These numbers I then insert in my message according to the formula of the cipher, representing them by the letters that denote these numbers.\" These numbers thus changed their ciphertext equivalents as the disk turned. Hence 341, perhaps meaning \"Pope,\" might become cim at one position and chn at another. This constitutes an excellent form of enciphered code, and just how precocious Alberti was may be seen by the fact that the major powers of the earth did not begin to encipher their code messages until 400 years later,";
StringLength[m]

(* Pasul 1. Parametrii publici: numarul prim p si generatorul g *)
p = 32317006071311007300153513477825163362488057133489075174588434139269806834136210002792056362640164685458556357935330816928829023080573472625273554742461245741026202527916572972862706300325263428213145766931414223654220941111348629991657478268034230553086349050635557712219187890332729569696129743856241741236237225197346402691855797767976823014625397933058015226858730761197532436467475855460715043896844940366130497697812854295958659597567051283852132784468522925504568272879113720098931873959143374175837826000278034973198552060607533234122603254684088120031105907484281003994966956119696956248629032338072839127039;
g = 2;
PrimeQ[p]                            (* True -> p este prim *)
BitLength[p]                         (* 2048 *)

(* Pasul 2. Valoarea hash SHA-256 a mesajului, in hex si in zecimal *)
hHex = Hash[m, "SHA256", "HexString"]
h = FromDigits[hHex, 16]

(* Pasul 3. Generarea cheilor:
   cheia privata x aleatoare, 1 < x < p-1; cheia publica y = g^x mod p *)
x = RandomInteger[{2, p - 2}]
y = PowerMod[g, x, p]

(* Pasul 4. Numarul aleator k, 1 < k < p-1, cu GCD[k, p-1] = 1 *)
k = RandomInteger[{2, p - 2}];
While[GCD[k, p - 1] != 1, k = RandomInteger[{2, p - 2}]];
k
GCD[k, p - 1]                        (* trebuie sa fie 1 *)

(* Pasul 5. Semnarea:
   r = g^k mod p
   s = (h - x*r) * k^(-1) mod (p-1)
   semnatura este perechea (r, s) *)
r = PowerMod[g, k, p]
kInv = PowerMod[k, -1, p - 1]
s = Mod[(h - x*r)*kInv, p - 1]

(* Pasul 6. Verificarea: 0 < r < p si g^h = y^r * r^s (mod p) *)
0 < r < p
v1 = PowerMod[g, h, p]
v2 = Mod[PowerMod[y, r, p]*PowerMod[r, s, p], p]
v1 == v2                             (* True -> semnatura este valida *)

(* Pasul 7. Test de integritate: se modifica o litera in mesaj *)
mFals = StringReplace[m, "Alberti" -> "Albertz", 1];
hFals = FromDigits[Hash[mFals, "SHA256", "HexString"], 16];
PowerMod[g, hFals, p] == v2          (* False -> semnatura nu corespunde *)
