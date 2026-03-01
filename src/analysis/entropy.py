import math
import collections

class EntropyAnalysis:
    """
    Analyzes the statistical randomness of data using Shannon Entropy and frequency distribution.
    """

    @staticmethod
    def calculate_shannon_entropy(data: bytes) -> float:
        """
        Calculates the Shannon Entropy of a byte sequence.
        
        Formula: H = - sum(p(x) * log2(p(x)))
        
        Max Entropy (8 bits) = 8.0 (Perfect Randomness)
        Low Entropy (< 4.0) = Highly Structured (e.g., Text)
        
        Args:
            data (bytes): The input data.
            
        Returns:
            float: The entropy value (0.0 to 8.0).
        """
        if not data:
            return 0.0
            
        # Count frequency of each byte (0-255)
        counts = collections.Counter(data)
        length = len(data)
        
        entropy = 0.0
        for count in counts.values():
            p = count / length
            if p > 0:
                entropy -= p * math.log2(p)
                
        return entropy

    @staticmethod
    def get_byte_frequencies(data: bytes) -> list:
        """
        Returns a list of 256 integers representing the count of each byte value.
        
        Args:
            data (bytes): The input data.
            
        Returns:
            list: List of 256 counts.
        """
        counts = [0] * 256
        for byte in data:
            counts[byte] += 1
        return counts