#!/bin/sh
if [ -z "$1" ]; then
    echo '{"error": "No file path provided"}'
    exit 1
fi

FILE_PATH="$1"

if [ ! -f "$FILE_PATH" ]; then
    echo '{"error": "File not found"}'
    exit 1
fi

# Run yara and capture matches
YARA_OUTPUT=$(yara -w /rules.yar "$FILE_PATH" 2>&1)
EXIT_CODE=$?

# Parse results
MATCHES=""
VERDICT="CLEAN"
RISK_SCORE=0

if [ $EXIT_CODE -eq 0 ] && [ ! -z "$YARA_OUTPUT" ]; then
    # Parse lines of matches
    # yara format: rule_name file_path
    MATCHES=$(echo "$YARA_OUTPUT" | cut -d' ' -f1 | awk 'BEGIN { ORS="\", \"" } { print }' | sed 's/\", \"$//')
    MATCHES="[\"$MATCHES\"]"
    
    # Calculate simple score
    COUNT=$(echo "$YARA_OUTPUT" | wc -l)
    RISK_SCORE=$((COUNT * 30))
    if [ $RISK_SCORE -gt 100 ]; then
        RISK_SCORE=100
    fi
    
    if [ $RISK_SCORE -ge 50 ]; then
        VERDICT="MALICIOUS"
    else
        VERDICT="SUSPICIOUS"
    fi
else
    MATCHES="[]"
fi

cat <<EOF
{
  "file_name": "$(basename "$FILE_PATH")",
  "matched_rules": $MATCHES,
  "risk_score": $RISK_SCORE,
  "verdict": "$VERDICT"
}
EOF
