import sys
import os

# Handle relative imports
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../..')))

from crypto.des.des_tables import IP, IP_INV
from crypto.des.key_schedule import KeySchedule
from crypto.des.feistel import FeistelFunction
from crypto.permutation import Permutations

class DES:
    """
    Data Encryption Standard (DES) Implementation.
    
    This class implements the full Feistel network structure for DES,
    including encryption, decryption, and analysis tracking.
    """

    def __init__(self):
        # The KeySchedule and FeistelFunction are stateless, so we can use them directly.
        pass

    def encrypt(self, plaintext_block: int, key: int, rounds: int = 16) -> int:
        """
        Encrypts a 64-bit block using a 64-bit key.
        
        Args:
            plaintext_block (int): 64-bit integer.
            key (int): 64-bit integer.
            
        Returns:
            int: 64-bit ciphertext integer.
        """
        subkeys = KeySchedule.generate(key)
        
        # 1. Initial Permutation
        block = Permutations.bitwise_permute(plaintext_block, IP, 64)
        
        # Split into L (left) and R (right) halves (32 bits each)
        L = (block >> 32) & 0xFFFFFFFF
        R = block & 0xFFFFFFFF
        
        # 2. 16 Rounds of Feistel Network
        for i in range(rounds):
            # Standard Feistel operation:
            # L_next = R
            # R_next = L XOR f(R, K_i)
            
            f_output = FeistelFunction.compute(R, subkeys[i])
            
            # We must update L and R simultaneously to use the old values
            new_L = R
            new_R = L ^ f_output
            
            L = new_L
            R = new_R
            
        # 3. Final Swap (R becomes L, L becomes R)
        combined = (R << 32) | L
        
        # 4. Inverse Initial Permutation
        ciphertext = Permutations.bitwise_permute(combined, IP_INV, 64)
        
        return ciphertext

    def decrypt(self, ciphertext_block: int, key: int) -> int:
        """
        Decrypts a 64-bit block using a 64-bit key.
        
        Decryption is identical to encryption, but the subkeys are applied in reverse order.
        
        Args:
            ciphertext_block (int): 64-bit integer.
            key (int): 64-bit integer.
            
        Returns:
            int: 64-bit plaintext integer.
        """
        subkeys = KeySchedule.generate(key)
        
        # 1. Initial Permutation
        block = Permutations.bitwise_permute(ciphertext_block, IP, 64)
        
        L = (block >> 32) & 0xFFFFFFFF
        R = block & 0xFFFFFFFF
        
        # 2. 16 Rounds (Subkeys in reverse order: 15 down to 0)
        for i in range(16):
            # Use subkeys[15 - i] to reverse the key order
            f_output = FeistelFunction.compute(R, subkeys[15 - i])
            
            new_L = R
            new_R = L ^ f_output
            
            L = new_L
            R = new_R
            
        # 3. Final Swap
        combined = (R << 32) | L
        
        # 4. Inverse Initial Permutation
        plaintext = Permutations.bitwise_permute(combined, IP_INV, 64)
        
        return plaintext

    def encrypt_with_tracking(self, plaintext_block: int, key: int) -> list:
        """
        Encrypts a block and tracks the internal state after every round.
        
        This method is specifically designed for the Avalanche Effect analysis
        required for the project report.
        
        Args:
            plaintext_block (int): 64-bit integer.
            key (int): 64-bit integer.
            
        Returns:
            list: A list of 16 integers, representing the 64-bit state after each round.
        """
        subkeys = KeySchedule.generate(key)
        block = Permutations.bitwise_permute(plaintext_block, IP, 64)
        
        L = (block >> 32) & 0xFFFFFFFF
        R = block & 0xFFFFFFFF
        
        round_states = []
        
        for i in range(16):
            f_output = FeistelFunction.compute(R, subkeys[i])
            
            new_L = R
            new_R = L ^ f_output
            
            L = new_L
            R = new_R
            
            # Record the combined state (L | R) BEFORE the final swap
            # Note: This is the state *after* round i+1
            combined_state = (L << 32) | R
            round_states.append(combined_state)
            
        return round_states

    @staticmethod
    def hex_to_int(hex_str: str) -> int:
        """Helper to convert hex string to int."""
        return int(hex_str, 16)

    @staticmethod
    def int_to_hex(val: int) -> str:
        """Helper to convert int to 16-char hex string."""
        return format(val, '016x')