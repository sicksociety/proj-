#!/bin/bash
set -e

echo "Building scanner-static:latest..."
docker build -t scanner-static:latest ./scanners/static

echo "Building scanner-dynamic:latest..."
docker build -t scanner-dynamic:latest ./scanners/dynamic

echo "Building scanner-yara:latest..."
docker build -t scanner-yara:latest ./scanners/yara

echo "All scanner containers built successfully!"
