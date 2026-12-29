# Smart File Sorter

Sorts the *direct* regular files of a folder into category folders (Images, Documents, Spreadsheets, Audio, Video, Archives, Code, Other) by case-insensitive extension. Python 3.11+, standard library only.

## Usage

```
python smart_sorter.py preview ROOT              # dry run (also the default: python smart_sorter.py ROOT)
python smart_sorter.py apply ROOT --confirm ID   # ID is the plan id printed by preview
python smart_sorter.py undo ROOT [--batch ID]    # latest batch with moves left, by default
python smart_sorter.py gui                       # small Tkinter window
```

Preview never changes anything. The GUI discards its preview when the folder field changes, and asks for confirmation before both Apply and Undo.

## Safety rules

- Only files directly in ROOT. Subfolders, hidden files (dot-names / Windows hidden attribute), symlinks and junctions/reparse points are skipped. Files whose names are unsafe on Windows (colon/alternate data stream, device names such as `CON`/`NUL`, trailing dot or space, wildcard or control characters) are never touched.
- ROOT and every ancestor directory must be real directories: no symlink, junction or other reparse point, no device/`\\?\` paths, no drive root. Category folders and the `.smart_sorter` folder must also be real directories.
- The plan id is a SHA-256 over the ROOT path and, for each file, its name, destination, file identity (device + inode/file index), size, mtime and content SHA-256. `apply` recomputes it and refuses on any difference (changed content, a different root, new or removed files).
- Nothing is overwritten. Name clashes (case-insensitive, including with files already in category folders) get ` (1)`, ` (2)`… suffixes.
- Moves are hard link + unlink only. There is **no copy/delete fallback**: if the filesystem cannot make a hard link, that file is reported as failed and left where it is (and if the journal cannot be written, nothing moves at all).
- Write-ahead journal: before the first file moves, `ROOT/.smart_sorter/<batch>.json` is written with every planned move (source, destination, identity, size, mtime, SHA-256), fsynced, read back and validated. It is created through an exclusive, unpredictably named temporary file and published with a hard link, so an existing journal is never replaced. Any journal error aborts the operation (fail closed).
- `undo` validates the whole journal first (structure, checksum, root, single-level safe names, known categories) and then decides per file from the **actual state**, so an interrupted apply or undo can be re-run:
  - only the original exists and matches the record: it never moved, nothing to do;
  - only the moved file exists and matches the recorded identity, size, mtime and SHA-256: it is restored (a different file that merely has the same content is refused);
  - both exist, neither exists, or anything does not match: refused and left untouched, with the reason reported.
- Category folders (including ones the tool created) are never deleted.

## Limits — please read

- Local filesystems only, with source and destination on the same volume, and hard-link support (e.g. NTFS, ext4, APFS). FAT/exFAT, UNC/network paths are refused on Windows; other network mounts and some cloud-synced folders are unsupported and may fail closed. Folders that Windows marks as reparse points (some cloud-sync folders) are refused.
- Concurrent modification of the folder by other programs while the tool runs is not supported. The checks reduce risk but are not atomic.
- Do not run it on system, program or other folders you do not fully understand.
- The checksum and validation catch accidents and hand-edited journals. This is not a security boundary: no promise is made against a malicious actor changing files, links or junctions concurrently.
- Undo needs the journal in `ROOT/.smart_sorter`; keep that folder. Journals from earlier versions of this tool (version 1) are not readable. The journal mitigates interruptions, but cannot guarantee recovery after sudden device or filesystem failure; keep independent backups.

## Tests

```
python -m unittest -v
```

Tests use only temporary synthetic files. Junction/symlink tests skip themselves if the OS refuses to create links.
