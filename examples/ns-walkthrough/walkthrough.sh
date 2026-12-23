#!/bin/bash
# Two parties (alice, bob) with separate keystores exchange messages only through files. Throwaway passphrases.
# Usage: NS=target/release/ns examples/ns-walkthrough/walkthrough.sh
WORK="$(mktemp -d)"; cd "$WORK"; echo "working in $WORK"
NS="${NS:-ns}"
echo "alice-passphrase-1" > a.pw; echo "bob-passphrase-22" > b.pw
a() { $NS --home "$PWD/alice" --passphrase-file a.pw "$@"; }
b() { $NS --home "$PWD/bob" --passphrase-file b.pw "$@"; }
a identity create --name alice --keystore passphrase
b identity create --name bob --keystore passphrase
echo "--- export"; a identity export --out alice.txt; b identity export --out bob.txt; wc -c alice.txt bob.txt
echo "--- import"; a identity import bob.txt; b identity import alice.txt | tail -2
echo "--- encrypt to unverified (should refuse)"; echo "hi bob" | a encrypt --to bob; echo "exit $?"
BOBFP=$(b identity show --json | python3 -I -c "import sys,json;print(json.load(sys.stdin)['fingerprint'])")
echo "--- verify wrong then right"
a identity verify bob --fingerprint "000000 000000 000000 000000 000000 000000 000000 000000"; echo "exit $?"
a identity verify bob --fingerprint "$BOBFP"
echo "--- send"; echo "Hello Bob, this is a post-quantum hybrid message" | a encrypt --to bob --out m1.txt; head -c 200 m1.txt; echo; wc -c m1.txt
b decrypt --in m1.txt
echo "--- replay"; b decrypt --in m1.txt; echo "exit $?"
echo "--- reply + continue"
echo "Hi Alice!" | b encrypt --to alice --allow-unverified --out m2.txt; a decrypt --in m2.txt
echo "second" | a encrypt --to bob --out m3.txt; b decrypt --in m3.txt --json
a session list; b session list --json
echo "--- tampered"; sed '5s/./A/' m3.txt > m3bad.txt; b decrypt --in m3bad.txt; echo "exit $?"
echo "--- file modes"; ls -la bob | head; ls -la bob/records
