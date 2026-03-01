import sys
import os
import random
import numpy as np

# Handle relative imports
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../..')))

from src.crypto.des.des import DES

class DatasetBuilder:
    """
    Generates datasets for Cryptanalysis.
    
    Goal: Train a model to predict the 1st bit of the Plaintext
    given only the Ciphertext.
    """

    @staticmethod
    def build(num_samples: int, rounds: int, key: int):
        """
        Builds a dataset (X, y).
        
        Args:
            num_samples (int): Number of examples to generate.
            rounds (int): Number of DES rounds (e.g., 2 for weak, 16 for strong).
            key (int): The DES key to use.
            
        Returns:
            X (np.array): Shape (num_samples, 64) - The ciphertext bits.
            y (np.array): Shape (num_samples,) - The target plaintext bit (MSB).
        """
        print(f"[*] Generating {num_samples} samples for {rounds}-Round DES...")
        
        des = DES()
        X = []
        y = []
        
        for _ in range(num_samples):
            # 1. Generate Random Plaintext
            p = random.getrandbits(64)
            
            # 2. Extract Target: The MSB (Most Significant Bit)
            # We shift right 63 times to get the first bit
            target_bit = (p >> 63) & 1
            
            # 3. Encrypt with specific round count
            c = des.encrypt(p, key, rounds=rounds)
            
            # 4. Feature Engineering: Convert Ciphertext Integer to 64-bit array
            # We represent it as a list of 0s and 1s
            ciphertext_bits = [(c >> i) & 1 for i in range(63, -1, -1)]
            
            X.append(ciphertext_bits)
            y.append(target_bit)
            
        return np.array(X), np.array(y)