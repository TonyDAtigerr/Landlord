#!/usr/bin/env bash
# Offline wrapper for the real landlord.py: recon.sh finds this one first on
# PATH. It turns off the AWS / Azure range downloads; DNS lookups stay real, so
# the tests only use localhost and IP addresses.
exec python3 "$RECON_ROOT/landlord.py" "$@" --no-aws --azure-cloud none
