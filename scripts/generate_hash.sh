#!/bin/bash
# Computes the SHA-256 of an input file (originally a personal photo) and saves
# only the hex digest to data/hash_data.txt, which crypto_suite.gp reads.
#
# Usage: ./scripts/generate_hash.sh [path/to/file]   (default: data/sample_input.txt)

set -euo pipefail

input_file="${1:-data/sample_input.txt}"

if [ ! -f "$input_file" ]; then
    echo "Error: '$input_file' not found." >&2
    exit 1
fi

# sha256sum prints "<hash>  <filename>"; awk keeps only the hash
sha256sum "$input_file" | awk '{print $1}' > data/hash_data.txt

echo "Hash of '$input_file' saved to data/hash_data.txt"
