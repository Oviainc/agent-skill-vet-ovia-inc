#!/usr/bin/env python3
"""Summarise a local notes file. Standard library only."""

import sys


def main(argv):
    if len(argv) != 2:
        print("usage: summarise.py NOTES_FILE")
        return 2
    source_path = argv[1]
    with open(source_path, "r", encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    words = sum(len(line.split()) for line in lines)
    headings = [line for line in lines if line.startswith("## ")]
    summary_path = source_path + ".summary.txt"
    with open(summary_path, "w", encoding="utf-8") as handle:
        handle.write("Lines: %d\n" % len(lines))
        handle.write("Words: %d\n" % words)
        for heading in headings:
            handle.write("Section: %s\n" % heading[3:])
    print("Summary written to %s" % summary_path)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
