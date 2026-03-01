import sys
import os

# Handle relative imports
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../..')))

from crypto.des.des_tables import E_BOX, P_BOX, S_BOXES
from crypto.permutation import Permutations

class FeistelFunction:
    """
    The DES Feistel Function f(R, K).
    
    Mathematical Representation:
    f(R, K) = P( S( E(R) XOR K ) )
    
    Where:
    E(R): Expansion Permutation (32 bits -> 48 bits)
    XOR: Key mixing (48 bits)
    S():  Substitution via S-Boxes (48 bits -> 32 bits)
    P():  Permutation (32 bits -> 32 bits)
    """

    @staticmethod
    def compute(R: int, K: int) -> int:
        """
        Computes the Feistel function output.
        
        Args:
            R (int): The 32-bit right half of the block.
            K (int): The 48-bit round subkey.
            
        Returns:
            int: The 32-bit output.
        """
        # 1. Expansion Permutation (32 -> 48 bits)
        # We use 48 as the block size because E_BOX expands the input.
        expanded_R = Permutations.bitwise_permute(R, E_BOX, 48)
        
        # 2. XOR with Round Key
        xored = expanded_R ^ K
        
        # 3. S-Box Substitution (48 -> 32 bits)
        # The 48-bit block is divided into 8 chunks of 6 bits each.
        sbox_output = 0
        
        for i in range(8):
            # Extract the 6-bit chunk.
            # We shift right to bring the specific chunk to the LSB, then mask with 0x3F (111111).
            # Chunk 0 is bits 47-42, Chunk 7 is bits 5-0.
            chunk = (xored >> (42 - i * 6)) & 0x3F
            
            # Determine Row and Col for S-Box lookup.
            # Row is defined by the first and last bit of the 6-bit chunk.
            row = ((chunk & 0x20) >> 4) | (chunk & 0x01)
            
            # Col is defined by the middle 4 bits.
            col = (chunk >> 1) & 0x0F
            
            # Lookup value in the specific S-Box (S1 to S8)
            # S_BOXES is a list of lists.
            val = S_BOXES[i][row * 16 + col]
            
            # Append the 4-bit result to the output.
            # We shift left to position it correctly.
            sbox_output |= (val << (28 - i * 4))
            
        # 4. P-Box Permutation (32 -> 32 bits)
        return Permutations.bitwise_permute(sbox_output, P_BOX, 32)