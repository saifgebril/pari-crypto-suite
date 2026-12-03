"""DES avalanche-effect test.

Encrypts one 8-byte block with DES, then flips each of the 64 plaintext bits
one at a time and measures how many ciphertext bits change. A strong block
cipher should change about 50% of the output bits for any single-bit change.
"""

import argparse
import sys

from Crypto.Cipher import DES


def flip_bit(data: bytes, bit_position: int) -> bytes:
    """Return a copy of data with one bit flipped."""
    data_list = list(data)
    byte_index = bit_position // 8
    bit_index = bit_position % 8
    data_list[byte_index] ^= (1 << bit_index)
    return bytes(data_list)


def changed_bits(data1: bytes, data2: bytes) -> int:
    """Count the bits that differ between two equal-length byte strings."""
    return sum(bin(b1 ^ b2).count("1") for b1, b2 in zip(data1, data2))


def read_block(value, prompt: str, name: str) -> bytes:
    """Use the command-line value if given, otherwise ask; must be 8 bytes."""
    block = (value if value is not None else input(prompt)).encode()

    if len(block) != 8:
        sys.exit(f"Error: {name} must be exactly 8 characters.")

    return block


def main() -> None:
    parser = argparse.ArgumentParser(description="DES avalanche-effect test")
    parser.add_argument("--plaintext", help="8-character plaintext block")
    parser.add_argument("--key", help="8-character DES key")
    args = parser.parse_args()

    plaintext = read_block(args.plaintext, "Enter plaintext (8 characters): ", "Plaintext")
    key = read_block(args.key, "Enter key (8 characters): ", "Key")

    # ECB is fine here: we encrypt exactly one block to study the cipher itself
    cipher = DES.new(key, DES.MODE_ECB)
    ciphertext = cipher.encrypt(plaintext)
    print("\nOriginal Ciphertext (hex):", ciphertext.hex())

    print("\n--- Avalanche Effect Test (Flipping each bit in plaintext) ---")
    total_percent = 0.0

    for bit_position in range(64):
        new_ciphertext = cipher.encrypt(flip_bit(plaintext, bit_position))

        bits_changed = changed_bits(ciphertext, new_ciphertext)
        percent_changed = (bits_changed / 64) * 100
        total_percent += percent_changed

        print(f"Bit {bit_position:02d} flipped -> {bits_changed}/64 bits changed ({percent_changed:.2f}%)")

    average_percent = total_percent / 64
    print("\n--------------------------------------")
    print(f"Average Avalanche Value: {average_percent:.2f}%")
    print("Ideal Value: Around 50%")
    print("--------------------------------------")


if __name__ == "__main__":
    main()
