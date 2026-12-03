# Encrypted data archive

This repository contains the files needed to restore an authenticated encrypted
data archive. It requires [uv](https://docs.astral.sh/uv/) on Windows.

## Restore

Open a terminal in the directory containing this repository, create a UTF-8
`password.txt` in that current directory with the password on its first line,
then run:

```powershell
extract.cmd ..\restored-data
```

The password file can instead be stored elsewhere:

```powershell
extract.cmd ..\restored-data --password-file <path>
```

The destination must not already exist and must be outside this publication
repository. Restoration fails without creating the destination if the password
is wrong or any published data was modified.

## Repository contents

- `extract.cmd` - Windows entry point.
- `extract.py` - isolated PEP 723 Python restoration script.
- `archive_format.py` - authenticated container implementation.
- `extract.py.lock` - locked Python dependencies.
- `manifest.json` - authenticated archive and chunk metadata.
- `chunks/` - encrypted archive chunks encoded as 76-column Base64 text.
- `.gitattributes` - prevents Git from changing authenticated chunk line endings.

The extractor also accepts chunks checked out with consistent Windows CRLF line
endings and normalizes them to canonical LF before validation.

`password.txt` is intentionally excluded and must never be committed.
