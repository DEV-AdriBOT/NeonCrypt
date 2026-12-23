#!/usr/bin/env python3
"""Exhaustive search used to choose NC-512's word permutation (see specifications/NC-512.md section 4.3).
For every fixed-point-free permutation of 8 words, count the rounds of MIX-pairs + permutation until
every input word can influence every output word. Prints the minimum, how many permutations reach it,
and how many of those are single 8-cycles."""
import itertools
pairs=[(0,1),(2,3),(4,5),(6,7)]
def rounds_full(P):
    # dep[i] = set of input words influencing word i
    dep=[1<<i for i in range(8)]
    for r in range(1,20):
        for a,b in pairs:
            m=dep[a]|dep[b]; dep[a]=m; dep[b]=m
        dep=[dep[P[i]] for i in range(8)]
        if all(d==255 for d in dep): return r
    return 99
best={}
for P in itertools.permutations(range(8)):
    if any(P[i]==i for i in range(8)): continue
    r=rounds_full(P)
    best.setdefault(r,[]).append(P)
m=min(best); print(m,len(best[m]))
# prefer single 8-cycle
def cyc(P):
    x=0;n=0
    while True:
        x=P[x];n+=1
        if x==0:break
    return n
c=[P for P in best[m] if cyc(P)==8]
print(len(c), c[:5])
print(rounds_full((2,1,4,7,6,5,0,3)))
