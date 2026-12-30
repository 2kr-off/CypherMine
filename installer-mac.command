#!/bin/sh
SRC="$(cd "$(dirname "$0")" && pwd)/../application/cyphermine.py"
DEST="$HOME/Library/Application Support/CypherMine"
PY="$(command -v python3)"
if ! "$PY" -c "import tkinter" 2>/dev/null; then
  echo "Installez Python depuis python.org, puis relancez cet installateur."
  open "https://www.python.org/downloads/"
  exit 1
fi
mkdir -p "$DEST" && cp "$SRC" "$DEST/cyphermine.py" || exit 1
printf '#!/bin/sh\nexec "%s" "%s"\n' "$PY" "$DEST/cyphermine.py" > "$HOME/Desktop/CypherMine.command"
chmod +x "$HOME/Desktop/CypherMine.command"
echo "Installe. CypherMine est sur le Bureau."
