FROM alpine:3.19

# Install YARA and dependencies
RUN apk add --no-cache yara jq

WORKDIR /app

COPY rules.yar /rules.yar
COPY scan.sh /app/scan.sh
RUN chmod +x /app/scan.sh

ENTRYPOINT ["/app/scan.sh"]
