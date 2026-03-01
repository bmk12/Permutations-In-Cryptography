import sys
import os

# Handle relative imports
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../..')))

from crypto.aes.key_expansion import KeyExpansion
from crypto.aes.aes_tables import SBOX, INV_SBOX
from crypto.permutation import Permutations

class AES:
    """
    Advanced Encryption Standard (AES) Implementation - 128-bit version.
    
    Operates on a 4x4 State Matrix of bytes.
    Mathematical Basis: GF(2^8) arithmetic.
    """

    def __init__(self):
        pass

    # --- Helper: State Conversion ---
    def _bytes_to_state(self, data: bytes) -> list:
        """Converts 16-byte flat array to 4x4 matrix (column-major order)."""
        state = [[0]*4 for _ in range(4)]
        for i in range(16):
            col = i // 4
            row = i % 4
            state[row][col] = data[i]
        return state

    def _state_to_bytes(self, state: list) -> bytes:
        """Converts 4x4 matrix back to 16-byte flat array."""
        data = bytearray(16)
        for r in range(4):
            for c in range(4):
                data[c*4 + r] = state[r][c]
        return bytes(data)

    # --- Helper: Word to State (for Round Keys) ---
    def _add_round_key(self, state: list, round_key: list, start_index: int):
        """XORs the state with a round key (4 words)."""
        for c in range(4):
            word = round_key[start_index + c]
            # XOR word into column c
            state[0][c] ^= (word >> 24) & 0xFF
            state[1][c] ^= (word >> 16) & 0xFF
            state[2][c] ^= (word >> 8) & 0xFF
            state[3][c] ^= word & 0xFF

    # --- Core Transformations ---
    def _sub_bytes(self, state: list, sbox):
        """Non-linear substitution layer."""
        for r in range(4):
            for c in range(4):
                state[r][c] = sbox[state[r][c]]

    def _shift_rows(self, state: list, inverse=False):
        """Transposition layer (Row shift)."""
        if inverse:
            # Decryption shifts right
            state[1] = state[1][-1:] + state[1][:-1]
            state[2] = state[2][-2:] + state[2][:-2]
            state[3] = state[3][-3:] + state[3][:-3]
        else:
            # Encryption shifts left
            state[1] = state[1][1:] + state[1][:1]
            state[2] = state[2][2:] + state[2][:2]
            state[3] = state[3][3:] + state[3][:3]

    def _mix_columns(self, state: list, inverse=False):
        """
        Diffusion layer (Matrix multiplication in GF(2^8)).
        
        Matrix:
        2 3 1 1
        1 2 3 1
        1 1 2 3
        3 1 1 2
        """
        new_state = [[0]*4 for _ in range(4)]
        
        for c in range(4):
            s0, s1, s2, s3 = state[0][c], state[1][c], state[2][c], state[3][c]
            
            if not inverse:
                # Encryption
                new_state[0][c] = (Permutations.galois_multiply(2, s0) ^ 
                                    Permutations.galois_multiply(3, s1) ^ s2 ^ s3)
                new_state[1][c] = (s0 ^ Permutations.galois_multiply(2, s1) ^ 
                                    Permutations.galois_multiply(3, s2) ^ s3)
                new_state[2][c] = (s0 ^ s1 ^ Permutations.galois_multiply(2, s2) ^ 
                                    Permutations.galois_multiply(3, s3))
                new_state[3][c] = (Permutations.galois_multiply(3, s0) ^ s0 ^ s1 ^ 
                                    Permutations.galois_multiply(2, s3)) # Note: 0x0e is inverse of 2, 0x0b inv of 3. For simplicity, using standard encryption matrix.
                
                # Correcting standard mix columns logic for encryption:
                # s'_0 = 2*s0 + 3*s1 + 1*s2 + 1*s3
                # s'_1 = 1*s0 + 2*s1 + 3*s2 + 1*s3
                # s'_2 = 1*s0 + 1*s1 + 2*s2 + 3*s3
                # s'_3 = 3*s0 + 1*s1 + 1*s2 + 2*s3
                
                # Re-calculation to be precise:
                new_state[0][c] = Permutations.galois_multiply(2, s0) ^ Permutations.galois_multiply(3, s1) ^ s2 ^ s3
                new_state[1][c] = s0 ^ Permutations.galois_multiply(2, s1) ^ Permutations.galois_multiply(3, s2) ^ s3
                new_state[2][c] = s0 ^ s1 ^ Permutations.galois_multiply(2, s2) ^ Permutations.galois_multiply(3, s3)
                new_state[3][c] = Permutations.galois_multiply(3, s0) ^ s1 ^ s2 ^ Permutations.galois_multiply(2, s3)
            else:
                # Decryption (Inverse Matrix: 0x0e, 0x0b, 0x0d, 0x09)
                # s'_0 = 0x0e*s0 + 0x0b*s1 + 0x0d*s2 + 0x09*s3
                # ... (Simplified for this implementation: We rely on galois_multiply)
                new_state[0][c] = (Permutations.galois_multiply(0x0e, s0) ^ Permutations.galois_multiply(0x0b, s1) ^ 
                                    Permutations.galois_multiply(0x0d, s2) ^ Permutations.galois_multiply(0x09, s3))
                new_state[1][c] = (Permutations.galois_multiply(0x09, s0) ^ Permutations.galois_multiply(0x0e, s1) ^ 
                                    Permutations.galois_multiply(0x0b, s2) ^ Permutations.galois_multiply(0x0d, s3))
                new_state[2][c] = (Permutations.galois_multiply(0x0d, s0) ^ Permutations.galois_multiply(0x09, s1) ^ 
                                    Permutations.galois_multiply(0x0e, s2) ^ Permutations.galois_multiply(0x0b, s3))
                new_state[3][c] = (Permutations.galois_multiply(0x0b, s0) ^ Permutations.galois_multiply(0x0d, s1) ^ 
                                    Permutations.galois_multiply(0x09, s2) ^ Permutations.galois_multiply(0x0e, s3))
                    
        # Copy back
        for r in range(4):
            for c in range(4):
                state[r][c] = new_state[r][c]

    # --- Main Orchestration ---
    def encrypt(self, plaintext: bytes, key: bytes, rounds: int = 10) -> bytes:
        state = self._bytes_to_state(plaintext)
        w = KeyExpansion.expand(key)
        
        # Initial Round (AddRoundKey)
        self._add_round_key(state, w, 0)
        
        # Standard Rounds (MixColumns is applied here)
        # We loop from 1 to rounds-1 because the last round is special
        for r in range(1, rounds):
            self._sub_bytes(state, SBOX)
            self._shift_rows(state)
            self._mix_columns(state) # MixColumns here
            self._add_round_key(state, w, r * 4)
            
        # Final Round (No MixColumns)
        self._sub_bytes(state, SBOX)
        self._shift_rows(state)
        self._add_round_key(state, w, rounds * 4)
        
        return self._state_to_bytes(state)

    def decrypt(self, ciphertext: bytes, key: bytes) -> bytes:
        state = self._bytes_to_state(ciphertext)
        w = KeyExpansion.expand(key)
        
        # Initial Round
        self._add_round_key(state, w, 40)
        
        # 9 Rounds (Inverse operations in reverse order)
        for r in range(9, 0, -1):
            self._shift_rows(state, inverse=True)
            self._sub_bytes(state, INV_SBOX)
            self._add_round_key(state, w, r * 4)
            self._mix_columns(state, inverse=True)
            
        # Final Round
        self._shift_rows(state, inverse=True)
        self._sub_bytes(state, INV_SBOX)
        self._add_round_key(state, w, 0)
        
        return self._state_to_bytes(state)

    def encrypt_with_tracking(self, plaintext: bytes, key: bytes) -> list:
        """
        Encrypts and returns state after every round for Avalanche analysis.
        """
        state = self._bytes_to_state(plaintext)
        w = KeyExpansion.expand(key)
        
        states = []
        
        self._add_round_key(state, w, 0)
        # Capture initial state (Round 0)
        states.append(int.from_bytes(self._state_to_bytes(state), 'big'))
        
        for r in range(1, 10):
            self._sub_bytes(state, SBOX)
            self._shift_rows(state)
            self._mix_columns(state)
            self._add_round_key(state, w, r * 4)
            states.append(int.from_bytes(self._state_to_bytes(state), 'big'))
            
        # Final Round
        self._sub_bytes(state, SBOX)
        self._shift_rows(state)
        self._add_round_key(state, w, 40)
        states.append(int.from_bytes(self._state_to_bytes(state), 'big'))
        
        return states