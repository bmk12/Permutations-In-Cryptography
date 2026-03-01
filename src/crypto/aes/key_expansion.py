import sys
import os

# Handle relative imports
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../..')))

from crypto.aes.aes_tables import SBOX, RCON

class KeyExpansion:
    """
    Expands a short key into a series of round keys for AES.
    
    AES-128 Algorithm:
    Input: 16 bytes (4 words)
    Output: 176 bytes (44 words)
    
    The first 4 words are the key itself. 
    Subsequent words are generated as:
    w[i] = w[i-4] ^ g(w[i-1])  (if i % 4 == 0)
    w[i] = w[i-4] ^ w[i-1]      (otherwise)
    
    Where g():
    1. RotWord (Cyclic shift)
    2. SubWord (S-Box lookup)
    3. XOR with Rcon[i/4]
    """

    @staticmethod
    def expand(key: bytes) -> list:
        """
        Expands a 16-byte key into a list of 44 32-bit words.
        
        Args:
            key (bytes): The 16-byte cipher key.
            
        Returns:
            list: List of 44 integers (32-bit words).
        """
        if len(key) != 16:
            raise ValueError("AES-128 requires a 16-byte key.")
            
        # Convert bytes to 32-bit words (Big Endian)
        # e.g., b'\x00\x01\x02\x03' -> 0x00010203
        w = []
        for i in range(0, 16, 4):
            word = (key[i] << 24) | (key[i+1] << 16) | (key[i+2] << 8) | key[i+3]
            w.append(word)
            
        # Generate remaining 40 words
        for i in range(4, 44):
            temp = w[i-1]
            
            if i % 4 == 0:
                # Apply g(w[i-1])
                temp = KeyExpansion._sub_word(KeyExpansion._rot_word(temp))
                temp ^= RCON[i // 4]
            
            # FIX: Use append instead of direct assignment
            w.append(w[i-4] ^ temp)
            
        return w

    @staticmethod
    def _rot_word(word: int) -> int:
        """Rotates the 32-bit word left by 1 byte (cyclic)."""
        # word is 4 bytes: [b0, b1, b2, b3]
        # result: [b1, b2, b3, b0]
        return ((word << 8) & 0xFFFFFFFF) | (word >> 24)

    @staticmethod
    def _sub_word(word: int) -> int:
        """Applies S-Box to each byte of the 32-bit word."""
        res = 0
        for i in range(4):
            # Extract byte, shift to LSB, lookup, shift back
            byte_val = (word >> (24 - i * 8)) & 0xFF
            res |= (SBOX[byte_val] << (24 - i * 8))
        return res