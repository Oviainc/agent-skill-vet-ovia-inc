# Local Notes Summariser

Summarises a plain text notes file into a short summary file
beside the notes. The skill runs entirely on the local machine
and makes no network calls of any kind. The only file read is
the notes file named on the command line, and the only file
written is the summary beside the notes file.

## Use

```bash
python3 scripts/summarise.py path/to/notes.txt
```

The summary lands at path/to/notes.txt.summary.txt with a line
count, a word count, and the heading of each section.
