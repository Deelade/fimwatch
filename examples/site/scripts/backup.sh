#!/bin/sh
# Nightly backup helper used by the fimwatch example site.
set -eu
src="/srv/northwind"
dst="/var/backups/northwind"
mkdir -p "$dst"
cp -a "$src" "$dst/site-$(date +%F)"
