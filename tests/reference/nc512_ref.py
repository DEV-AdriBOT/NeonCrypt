#!/usr/bin/env python3
"""Independent reference implementation of NC-512/v0.1, written from
specifications/NC-512.md only (it shares no code with the Rust crate).
Usage: nc512_ref.py ROUNDS KEY_HEX PLAINTEXT_HEX  -> prints ciphertext hex."""
import sys
M = (1 << 64) - 1
ROT = [[13,44,29,57],[37,19,53,23],[11,41,31,59],[47,17,5,35],
       [21,61,9,43],[27,51,15,39],[3,33,55,25],[49,7,45,63]]
PERM = [1,2,4,7,5,6,3,0]
KS_ROT = [[24,53,17,41],[37,11,59,29]]

def rotl(x, r): return ((x << r) | (x >> (64 - r))) & M

def const(n):
    z = ((n + 1) * 0x9E3779B97F4A7C15) & M
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & M
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M
    return z ^ (z >> 31)

def mixlayer(s, rots):
    s = list(s)
    for j in range(4):
        a, b = s[2*j], s[2*j+1]
        a = (a + b) & M
        b = rotl(b, rots[j]) ^ a
        s[2*j], s[2*j+1] = a, b
    return s

def perm(s): return [s[PERM[i]] for i in range(8)]
def words(b): return [int.from_bytes(b[8*i:8*i+8], 'little') for i in range(8)]

def subkeys(key, count):
    t = words(key); out = []
    for i in range(count):
        t = [t[j] ^ const(8*i + j) for j in range(8)]
        for l in range(2):
            t = perm(mixlayer(t, KS_ROT[l]))
        out.append(list(t))
    return out

def encrypt(key, rounds, block):
    sk = subkeys(key, rounds + 1)
    s = [(a + b) & M for a, b in zip(words(block), sk[0])]
    for r in range(rounds):
        s = perm(mixlayer(s, ROT[r % 8]))
        s = [(a + b) & M for a, b in zip(s, sk[r+1])]
    return b''.join(w.to_bytes(8, 'little') for w in s)

if __name__ == '__main__':
    r, k, p = int(sys.argv[1]), bytes.fromhex(sys.argv[2]), bytes.fromhex(sys.argv[3])
    print(encrypt(k, r, p).hex())
