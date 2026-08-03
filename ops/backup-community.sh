#!/bin/bash
# Community site backup — members, entitlements, link requests, uploads.
#
# WHY THIS IS NOT A FILE COPY
#
# The site's database is SQLite in WAL mode and the site writes to it while
# people are using it. Copying the file with cp or tar can capture a torn
# state: the main database at one moment and the write-ahead log at another.
# That produces a backup that looks fine, compresses fine, and only reveals
# itself as corrupt when you try to restore it — which is the worst possible
# time to find out. SQLite's online backup API takes a consistent snapshot of a
# live database, so that is what this uses.
#
# Runs nightly at 03:40, after the Alex dump at 03:17.
#
# GAP, stated plainly: this writes to /DATA on the Pi. It protects against a
# bad migration, a wrong DELETE, or a lost Docker volume. It does NOT protect
# against the Pi itself dying. Copy /DATA/backups somewhere else as well.

set -euo pipefail

OUT=/DATA/backups/community
STAMP=$(date +%F)
SITE=community-site-1

# /DATA/backups is root-owned, so the directory has to be made with sudo and
# then handed over — otherwise every run fails at the first line and the only
# symptom is a backup that silently never happens.
sudo -n mkdir -p "$OUT"
sudo -n chown pirateben:pirateben "$OUT"

# 1. Consistent database snapshot, taken inside the container.
sudo -n docker exec "$SITE" python -c "
import sqlite3
src = sqlite3.connect('file:/data/community.db?mode=ro', uri=True)
dst = sqlite3.connect('/tmp/community-backup.db')
src.backup(dst)          # online backup API — safe against concurrent writes
dst.close(); src.close()
"

sudo -n docker cp "$SITE:/tmp/community-backup.db" "$OUT/community-$STAMP.db"
sudo -n docker exec "$SITE" python -c "
import os
try: os.unlink('/tmp/community-backup.db')
except FileNotFoundError: pass
"
gzip -f "$OUT/community-$STAMP.db"

# 2. Uploads. User-supplied files exist nowhere else once they are here.
if [ -d /DATA/AppData/community/uploads ]; then
  sudo -n tar czf "$OUT/uploads-$STAMP.tar.gz" \
      -C /DATA/AppData/community uploads 2>/dev/null || true
fi

sudo -n chown -R pirateben:pirateben "$OUT"

# 3. Retention. `find -delete` rather than a wildcard removal, so a bad
#    variable can never widen what this touches.
find "$OUT" -maxdepth 1 -name 'community-*.db.gz' -mtime +14 -delete
find "$OUT" -maxdepth 1 -name 'uploads-*.tar.gz'  -mtime +14 -delete

echo "$(date -Is) ok db=$(du -h "$OUT/community-$STAMP.db.gz" | cut -f1)" >> "$OUT/backup.log"
