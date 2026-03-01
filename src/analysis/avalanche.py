import random
import sys
import os

# Handle relative imports
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../..')))

from crypto.permutation import Permutations

class AvalancheAnalysis:
    """
    Analyzes the Avalanche Effect of a cryptographic algorithm.
    
    The Avalanche Effect is a desirable property of cryptographic algorithms,
    where a small change in the input (e.g., flipping one bit) results in a 
    significant change in the output (ideally 50% of the bits change).
    """

    @staticmethod
    def compute_avalanche(cipher, key: int) -> list:
        """
        Computes the Hamming distance between the encryption states of two
        plaintexts that differ by exactly 1 bit over 16 rounds.
        
        Args:
            cipher: An instance of a cipher class (e.g., DES) that has 
                    an 'encrypt_with_tracking' method.
            key (int): The encryption key.
            
        Returns:
            list: A list of 16 integers representing Hamming distances per round.
        """
        # 1. Generate a random 64-bit plaintext
        p1 = random.getrandbits(64)
        
        # 2. Generate a second plaintext that differs by exactly 1 bit (flip LSB)
        p2 = p1 ^ 1
        
        # 3. Get the internal states for both encryptions
        # We use the 'tracking' method to see the state AFTER each round
        states_p1 = cipher.encrypt_with_tracking(p1, key)
        states_p2 = cipher.encrypt_with_tracking(p2, key)
        
        # 4. Calculate Hamming Distance for each round
        round_distances = []
        
        for state1, state2 in zip(states_p1, states_p2):
            dist = Permutations.hamming_distance(state1, state2)
            round_distances.append(dist)
            
        return round_distances

    @staticmethod
    def analyze_avalanche_quality(distances: list, block_size: int) -> dict:
        """
        Provides a summary statistics of the avalanche effect.
        
        Args:
            distances (list): List of hamming distances per round.
            block_size (int): Size of the block in bits (e.g., 64).
            
        Returns:
            dict: Summary metrics.
        """
        ideal_distance = block_size / 2
        final_distance = distances[-1]
        
        # Calculate how close the final state is to the ideal (0% to 100%)
        # Error is absolute difference from ideal
        error = abs(final_distance - ideal_distance)
        # Percentage efficiency (inverse of error relative to ideal)
        efficiency = max(0, 100 - (error / ideal_distance * 100))
        
        return {
            "ideal_distance": ideal_distance,
            "final_distance": final_distance,
            "efficiency_percentage": round(efficiency, 2),
            "rounds_to_stabilize": AvalancheAnalysis._find_stabilization_point(distances, ideal_distance)
        }

    @staticmethod
    def _find_stabilization_point(distances: list, target: float, tolerance: float = 2.0) -> int:
        """
        Helper to find after which round the avalanche effect stabilizes near the ideal.
        """
        for i, d in enumerate(distances):
            if abs(d - target) <= tolerance:
                return i + 1 # Return 1-based round number
        return -1 # Never stabilized