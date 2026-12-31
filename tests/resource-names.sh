#!/bin/sh
# Which addresses the answers of the DNS allow, see resource-names.uc next to this file.
exec ucode -L "${TPM_NAMES_LIB:-/usr/share/ucode}" "$(dirname "$0")/resource-names.uc"
