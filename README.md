# NTUST Moodle Course Material Sync

A lightweight batch synchronization tool for downloading course materials from NTUST's Moodle platform (`moodle2.ntust.edu.tw`).

## Features & Portability

- **Automatic Desktop Detection**: Automatically detects the current user's Desktop path (even across different Windows usernames or OneDrive Desktop redirection) and stores files in `Desktop\Moodle_download`.
- **Organized by Short Course Name & Date/Section**: Automatically strips verbose NTUST semester/department/course-code prefixes and English duplicates (e.g., saving into `微積分(上)\10.26 - 11.01\`) so folders stay clean and readable.
- **Per-PC Sync Tracking**: Records fingerprints of downloaded resource URLs in `.downloaded.json` inside the target download folder, preventing conflicts or skipped files when used across multiple computers.
- **One-Click Initialization**: Double-clicking `run.bat` on a new machine automatically sets up `.venv`, installs dependencies, generates `.env` from `.env.example` if missing, and prompts for your `MoodleSession`.

## Project Structure

- `run.bat`: Windows one-click launcher (double-click to sync).
- `sync.py`: Main synchronization script.
- `.env`: Local settings. Git ignores this file and the protected Windows cookie cache. Keep both private.
- `.env.example`: Environment variable template.
- `requirements.txt`: Python package dependencies.

## Quick Start

### Option 1: Double-Click (Recommended)

Double-click `run.bat` to initialize the environment and start syncing. Course files will be saved to `Desktop\Moodle_download`.

### Option 2: Command Line

```powershell
# Dry-run mode (no cookie, configuration, course or state writes; first run may install dependencies)
.\run.bat --dry-run

# Normal sync
.\run.bat

# Force re-download all resources
.\run.bat --force
```

Normal sync skips previously downloaded resources, including records written by older versions. If the history is damaged, the tool checks all resources again. Use `--force` to start with an empty history and download every resource, including those previously recorded. A rebuild saves only successful downloads in the active history. If nothing downloads, the existing history stays in place.

Before replacing an existing history during recovery or `--force`, the tool keeps the previous file as `.downloaded.json.<random>.bak` in the same folder. Keep these backups private. They can include older URLs and file names. If the backup cannot be made, downloaded files remain available and the old history is not overwritten. Dry runs do not create backups.

## Using on Another Computer

```powershell
git clone https://github.com/CH-liao/ntust-moodle-sync.git
cd ntust-moodle-sync
```

Then double-click `run.bat` and paste your `MoodleSession` cookie when prompted.

## Security Notes

- New Windows environments use hash-checked dependencies with Python 3.11.5 or newer. To update an existing environment with a compatible interpreter, run `.\.venv\Scripts\python.exe -m pip install -r requirements.lock`. Older Python versions use the compatibility list and cannot install Soup Sieve 4 with its security fixes.

- Treat `MoodleSession` like an active login credential—never share screenshots of it or hardcode it into source files.
- When `MoodleSession` expires, log in to `moodle2.ntust.edu.tw` in your browser, press `F12` -> `Application` -> `Cookies`, copy the new `MoodleSession`, and paste it at the hidden prompt. If a saved Windows session is rejected at startup, the tool offers one retry. The existing cache is refreshed only after the new session passes the dashboard check. Press Enter to cancel. For legacy plaintext setups, clear only the old `MOODLE_SESSION` value in `.env` to switch to the hidden prompt.
- New interactive cookies are protected by Windows DPAPI for the current user in `.env.session.dpapi`. If protection is unavailable, on other operating systems, or during a dry run, newly entered cookies stay in memory for that run only. Existing `.env` cookie values are still read and are not automatically rewritten. An explicit `MOODLE_SESSION` environment variable can also be used when the file has no real cookie.
- Use `DOWNLOAD_DIR` to choose a private location if your Desktop is shared or synced. The local history includes course and file names. Existing URL keys remain readable. New entries store a fingerprint instead of the full URL.
- Downloads and redirects are limited to HTTPS on `moodle2.ntust.edu.tw`. The default per-file limit is 512 MiB. Set `MAX_FILE_SIZE_MB` to a positive integer to adjust it.
