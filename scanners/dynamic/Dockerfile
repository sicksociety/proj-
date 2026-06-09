FROM alpine:3.19

# Install python3 and strace
RUN apk add --no-cache python3 strace bash

WORKDIR /app

COPY scan.py .

# Create a low-privileged sandbox user
RUN addgroup -S sandbox && adduser -S sandbox -G sandbox

ENTRYPOINT ["python3", "scan.py"]
