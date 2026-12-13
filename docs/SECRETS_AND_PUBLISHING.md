# Secrets and safe subscription publishing

## Google Drive source API key

The scraper reads `GOOGLE_DRIVE_API_KEY` from the environment. Never put API keys in source files, URLs committed to Git, logs, or generated subscription files.

For GitHub Actions:

1. Open **Settings → Secrets and variables → Actions** in this repository.
2. Add a repository secret named `GOOGLE_DRIVE_API_KEY`.
3. Paste a newly issued Google API key with the minimum required Google Drive API access.
4. Save it. The hourly workflow passes this secret to the scraper automatically.

For local Termux runs, set the same variable in the shell environment before running the engine. Do not put the value in a tracked file.

**Important:** API keys previously committed to this public repository must be considered exposed. Revoke/delete those old keys in Google Cloud and issue a replacement. Removing a key from the latest source does not erase it from Git history.

## Publication safety

Before generating feeds, the workflow snapshots the current counts in the core feeds (gold, mix, BS, fast, Telegram SOS, factory, and YouTube). After generation it blocks the commit if any feed with a meaningful previous population has fallen below 35% of its previous size.

A blocked run does not push generated files or create a release. The last committed subscriptions therefore remain available. Review the workflow log before manually overriding a blocked publication.

Scheduled and manually triggered runs share one concurrency group, so two publication jobs cannot race and overwrite each other.
