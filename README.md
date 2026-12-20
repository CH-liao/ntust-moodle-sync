# NTUST Moodle Course Material Sync

A lightweight batch synchronization tool for downloading course materials from NTUST's Moodle platform (`moodle2.ntust.edu.tw`).

## Features & Portability

- **Automatic Desktop Detection**: Automatically detects the current user's Desktop path (even across different Windows usernames or OneDrive Desktop redirection) and stores files in `Desktop\Moodle_download`.
- **Organized by Short Course Name & Date/Section**: Automatically strips verbose NTUST semester/department/course-code prefixes and English duplicates (e.g., saving into `微積分(上)\10.26 - 11.01\`) so folders stay clean and readable.
- **Per-PC Sync Tracking**: Records downloaded resource URLs in `.downloaded.json` inside the target download folder, preventing conflicts or skipped files when used across multiple computers.
- **One-Click Initialization**: Double-clicking `run.bat` on a new machine automatically sets up `.venv`, installs dependencies, generates `.env` from `.env.example` if missing, and prompts for your `MoodleSession`.

## Project Structure

- `run.bat`: Windows one-click launcher (double-click to sync).
- `sync.py`: Main synchronization script.
- `.env`: Local environment file storing your `MOODLE_SESSION` (**ignored by `.gitignore` and never pushed to GitHub**).
- `.env.example`: Environment variable template.
- `requirements.txt`: Python package dependencies.

## Quick Start

### Option 1: Double-Click (Recommended)

Double-click `run.bat` to initialize the environment and start syncing. Course files will be saved to `Desktop\Moodle_download`.

### Option 2: Command Line

```powershell
# Dry-run mode (check what would be downloaded without writing files)
.\run.bat --dry-run

# Normal sync
.\run.bat

# Force re-download all resources
.\run.bat --force
```

## Using on Another Computer

```powershell
git clone https://github.com/CH-liao/ntust-moodle-sync.git
cd ntust-moodle-sync
```

Then double-click `run.bat` and paste your `MoodleSession` cookie when prompted.

## Security Notes

- Treat `MoodleSession` like an active login credential—never share screenshots of it or hardcode it into source files.
- When `MoodleSession` expires, log in to `moodle2.ntust.edu.tw` in your browser, press `F12` -> `Application` -> `Cookies`, copy the new `MoodleSession`, and update `.env`.
