#!/usr/bin/env python3
"""Sort an apt Packages index (stdin) by Filename, so the same pool always
gives byte-identical output whatever order the filesystem lists it in."""
import sys

text = sys.stdin.read()
stanzas = [s.strip("\n") for s in text.split("\n\n") if s.strip()]


def filename(stanza: str) -> str:
    for line in stanza.splitlines():
        if line.startswith("Filename: "):
            return line[len("Filename: "):]
    return ""


out = "\n\n".join(sorted(stanzas, key=filename))
sys.stdout.write(out + ("\n" if out else ""))
