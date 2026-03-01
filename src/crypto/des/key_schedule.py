import sys
import os

# Handle relative imports for the project structure
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../..')))

from crypto.des.des_tables import PC1, PC2, SHIFTS
from crypto.permutation import Permutations

class KeySchedule:
    """
    Generates the 16 subkeys for the DES algorithm from a 64-bit master key.
    
    Process:
    1. Apply PC-1 (Permuted Choice 1) to 64-bit key -> 56-bit key.
    2. Split into Left (C) and Right (D) halves (28 bits each).
    3. For each of the 16 rounds:
       a. Left shift C and D by the amount specified in SHIFTS table.
       b. Combine C and D.
       c. Apply PC-2 (Permuted Choice 2) -> 48-bit round subkey.
    """

    @staticmethod
    def generate(master_key: int) -> list:
        """
        Generates a list of 16 subkeys (integers).
        
        Args:
            master_key (int): 64-bit encryption key.
            
        Returns:
            list: A list of 16 integers, each representing a 48-bit subkey.
        """
        # Step 1: Permuted Choice 1 (64 -> 56 bits)
        # We use 56 as the block_size because PC1 discards the 8 parity bits.
        k_plus = Permutations.bitwise_permute(master_key, PC1, 56)
        
        # Step 2: Split into C (left 28) and D (right 28)
        # Mask with 0x0FFFFFFF (28 bits of 1s)
        C = (k_plus >> 28) & 0x0FFFFFFF
        D = k_plus & 0x0FFFFFFF
        
        subkeys = []
        
        # Step 3: Generate 16 subkeys
        for i in range(16):
            # 3a. Left Shift
            shift_amount = SHIFTS[i]
            C = Permutations.left_rotate_int(C, shift_amount, 28)
            D = Permutations.left_rotate_int(D, shift_amount, 28)
            
            # 3b. Combine C and D (56 bits)
            combined_cd = (C << 28) | D
            
            # 3c. Permuted Choice 2 (56 -> 48 bits)
            subkey = Permutations.bitwise_permute(combined_cd, PC2, 48)
            
            subkeys.append(subkey)
            
        return subkeys

    # Helper for testing/debugging
    @staticmethod
    def print_subkeys(subkeys):
        print(f"{'Round':<6} | {'Subkey (Hex)':<20}")
        print("-" * 30)
        for i, key in enumerate(subkeys):
            print(f"{i+1:<6} | {hex(key):<20}")