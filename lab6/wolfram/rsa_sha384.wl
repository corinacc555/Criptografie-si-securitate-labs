(* ================================================================
   Laboratorul 6 - Sarcina 2: Semnatura digitala RSA
   Student nr. k = 9  ->  i = (9 mod 24) + 1 = 10  ->  SHA-384
   Cerinta: n trebuie sa aiba cel putin 3072 biti
   Se ruleaza in Wolfram Mathematica / Wolfram Cloud (Shift+Enter)
   ================================================================ *)

(* Pasul 0. Mesajul m obtinut in laboratorul 2 *)
m = "Each new setting of Alberti's disk brought into play a new cipher alphabet, in which both the plaintext and the ciphertext equivalents are changed in regard to one another. There are as many of these alphabets as there are positions of his disk, and this multiplicity means that Alberti here devised the first polyalphabetic cipher. This achievement-critical in the history of cryptology-Alberti then crowned by another remarkable invention: enciphered code. It was for this that he had put numbers in the outer ring. In a table he permuted the numbers 1 to 4 in two-, three-, and four-digit groups, from 11 to 4444, and used these as 336 codegroups for a small code. \"In this table, according to agreement, we shall enter in the various lines at the numbers whatever complete phrases we please, for example, corresponding to 12, 'We have made ready the ships which we promised and supplied them with troops and grain.' \" These code values did not change, any more than the mixed alphabet of the disk did. But the digits resulting from an encoding were then enciphered with the disk just as if they were plaintext letters. In Alberti's words, \"These numbers I then insert in my message according to the formula of the cipher, representing them by the letters that denote these numbers.\" These numbers thus changed their ciphertext equivalents as the disk turned. Hence 341, perhaps meaning \"Pope,\" might become cim at one position and chn at another. This constitutes an excellent form of enciphered code, and just how precocious Alberti was may be seen by the fact that the major powers of the earth did not begin to encipher their code messages until 400 years later,";
StringLength[m]

(* Pasul 1. Valoarea hash SHA-384 a mesajului, in hex si in zecimal *)
hHex = Hash[m, "SHA384", "HexString"]
h = FromDigits[hHex, 16]

(* Pasul 2. Generarea a doua numere prime mari p si q (cate 1537 biti),
   astfel incat n = p*q sa aiba cel putin 3072 biti *)
p = RandomPrime[{2^1536, 2^1537 - 1}]
q = RandomPrime[{2^1536, 2^1537 - 1}]
n = p*q
BitLength[n]                         (* trebuie sa fie >= 3072 *)

(* Pasul 3. Functia Euler phi(n) = (p-1)(q-1) *)
phi = (p - 1)*(q - 1)

(* Pasul 4. Exponentul public e, coprim cu phi(n) *)
e = 65537;
GCD[e, phi]                          (* trebuie sa fie 1 *)

(* Pasul 5. Exponentul privat d = e^(-1) mod phi(n) *)
d = PowerMod[e, -1, phi]
Mod[e*d, phi]                        (* control: trebuie sa fie 1 *)
(* Cheia publica: (n, e); cheia privata: (n, d) *)

(* Pasul 6. Semnarea: s = h^d mod n *)
h < n                                (* hash-ul trebuie sa fie mai mic decat n *)
s = PowerMod[h, d, n]

(* Pasul 7. Verificarea: h' = s^e mod n si se compara cu h *)
hVerif = PowerMod[s, e, n]
hVerif == h                          (* True -> semnatura este valida *)

(* Pasul 8. Test de integritate: se modifica o litera in mesaj *)
mFals = StringReplace[m, "Alberti" -> "Albertz", 1];
hFals = FromDigits[Hash[mFals, "SHA384", "HexString"], 16]
PowerMod[s, e, n] == hFals           (* False -> semnatura nu corespunde *)
