import numpy as np
from typing import List, Union

class Permutations:
    """
    Mathematical Engine for Cryptographic Permutations.
    
    This class provides static methods representing the fundamental mathematical
    operations used in block ciphers (DES, AES, Hill Cipher). It abstracts
    low-level bit manipulation and algebraic field operations.
    """

    @staticmethod
    def bitwise_permute(block: int, table: List[int], block_size: int) -> int:
        """
        Applies a bitwise permutation to an integer block based on a lookup table.
        
        Mathematical Definition:
        Given block B of size N, and a permutation table T of size N, the output 
        bit at position i is B[T[i]-1].
        
        Used in: DES (Initial Permutation, P-Box, Expansion), AES (conceptually).
        
        Args:
            block (int): The input data as an integer.
            table (List[int]): List of indices (typically 1-based in crypto specs).
            block_size (int): The total size of the block in bits (e.g., 64 for DES).
            
        Returns:
            int: The permuted integer.
        """
        result = 0
        for i in range(len(table)):
            # Crypto tables are usually 1-based. Convert to 0-based.
            bit_pos = table[i] - 1
            
            # Extract the bit from the original block
            bit = (block >> bit_pos) & 1
            
            # Set the bit in the result at position i
            result |= (bit << (len(table) - 1 - i))
            
        return result

    @staticmethod
    def left_rotate_int(n: int, d: int, bits: int) -> int:
        """
        Rotates an integer n left by d bits within a fixed bit-width.
        
        Mathematical Definition:
        R(n, d) = (n << d) | (n >> (bits - d))
        
        Used in: DES Key Schedule (shifting C and D registers).
        
        Args:
            n (int): Integer to rotate.
            d (int): Number of positions to rotate.
            bits (int): Bit-width of the integer (e.g., 28 for DES halves).
            
        Returns:
            int: Rotated integer.
        """
        # Mask to ensure we stay within the defined bit-width
        n &= (1 << bits) - 1
        return ((n << d) | (n >> (bits - d))) & ((1 << bits) - 1)

    @staticmethod
    def matrix_mod_mult(matrix_a: np.ndarray, matrix_b: np.ndarray, modulus: int) -> np.ndarray:
        """
        Performs matrix multiplication modulo m.
        
        Mathematical Definition:
        C[i][j] = (Sum(A[i][k] * B[k][j] for k in range(n))) % modulus
        
        Used in: Hill Cipher.
        
        Args:
            matrix_a (np.ndarray): Left matrix.
            matrix_b (np.ndarray): Right matrix.
            modulus (int): The modulus (e.g., 26 for English alphabet).
            
        Returns:
            np.ndarray: Resulting matrix.
        """
        return np.dot(matrix_a, matrix_b) % modulus

    @staticmethod
    def galois_multiply(a: int, b: int, polynomial: int = 0x11b) -> int:
        """
        Multiplies two bytes in the Galois Field GF(2^8).
        
        Mathematical Definition:
        Multiplication is performed modulo an irreducible polynomial.
        For AES, the polynomial is x^8 + x^4 + x^3 + x + 1 (0x11b).
        This is equivalent to polynomial multiplication where addition is XOR.
        
        Used in: AES MixColumns.
        
        Args:
            a (int): First byte (0-255).
            b (int): Second byte (0-255).
            polynomial (int): The irreducible polynomial (default AES).
            
        Returns:
            int: The product in GF(2^8).
        """
        result = 0
        while a > 0 and b > 0:
            # If LSB of b is set, XOR current result with a
            if b & 1:
                result ^= a
            # Shift a left (multiply by x)
            a <<= 1
            # If a overflows 8 bits, reduce modulo polynomial
            if a & 0x100:
                a ^= polynomial
            # Shift b right (divide by x)
            b >>= 1
        return result & 0xFF

    @staticmethod
    def substitute_byte(byte_val: int, sbox: List[int]) -> int:
        """
        Performs a non-linear byte substitution using an S-Box.
        
        Mathematical Definition:
        S(x) = y, where x is input byte index and y is the value at that index.
        
        Used in: DES (via bit grouping), AES SubBytes.
        
        Args:
            byte_val (int): Input byte (0-255).
            sbox (List[int]): A list of 256 integers representing the substitution mapping.
            
        Returns:
            int: Substituted byte.
        """
        return sbox[byte_val]

    @staticmethod
    def hamming_distance(a: int, b: int) -> int:
        """
        Calculates the Hamming Distance (number of differing bits) between two integers.
        
        Mathematical Definition:
        d(a, b) = popcount(a XOR b)
        
        Used in: Avalanche Effect Analysis to measure diffusion.
        
        Args:
            a (int): First integer.
            b (int): Second integer.
            
        Returns:
            int: Count of differing bits.
        """
        return bin(a ^ b).count('1')