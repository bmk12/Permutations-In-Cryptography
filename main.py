import sys
import os
import random

# Ensure the project root is in the path
sys.path.append(os.path.abspath(os.path.dirname(__file__)))

from src.crypto.des.des import DES
from src.crypto.aes.aes import AES
from src.analysis.avalanche import AvalancheAnalysis
from src.visualization.plots import PlotEngine
from crypto.permutation import Permutations

def main():
    print("=" * 60)
    print("COMPREHENSIVE CRYPTOGRAPHIC ANALYSIS: AVALANCHE EFFECT")
    print("=" * 60)

    # 1. Initialize Components
    des_cipher = DES()
    aes_cipher = AES()
    
    analyzer = AvalancheAnalysis()
    plotter = PlotEngine()

    # ==============================================================================
    # PART 1: DES ANALYSIS (64-bit Block)
    # ==============================================================================
    print("\n[PART 1] ANALYZING DES...")
    key_des = 0x133457799BBCDFF1 
    print(f"[*] Key: {hex(key_des)}")

    # Compute Avalanche for DES
    des_distances = analyzer.compute_avalanche(des_cipher, key_des)
    des_metrics = analyzer.analyze_avalanche_quality(des_distances, block_size=64)

    print("--- DES Results ---")
    print(f"Final Distance: {des_metrics['final_distance']} / 64 bits")
    print(f"Efficiency:     {des_metrics['efficiency_percentage']}%")
    print(f"Stabilized:      Round {des_metrics['rounds_to_stabilize']}")

    # Generate DES Plot
    plotter.plot_avalanche_effect("DES", des_distances, 64)


    # ==============================================================================
    # PART 2: AES ANALYSIS (128-bit Block)
    # ==============================================================================
    print("\n[PART 2] ANALYZING AES...")
    
    # Generate a random 128-bit key and plaintext
    # AES works with bytes, not ints directly
    key_aes = os.urandom(16)
    
    # Generate P1 (16 bytes)
    p1_int = random.getrandbits(128)
    p1_aes = p1_int.to_bytes(16, 'big')
    
    # Generate P2 (differs by 1 bit)
    # Flip the LSB of the integer, convert back to bytes
    p2_int = p1_int ^ 1
    p2_aes = p2_int.to_bytes(16, 'big')
    
    print(f"[*] Key: {key_aes.hex().upper()}")
    print(f"[*] Plain 1: {p1_aes.hex().upper()}")
    print(f"[*] Plain 2: {p2_aes.hex().upper()} (1 bit flipped)")

    # Get tracking data
    # AES returns 11 states: Initial + 10 Rounds
    states_p1 = aes_cipher.encrypt_with_tracking(p1_aes, key_aes)
    states_p2 = aes_cipher.encrypt_with_tracking(p2_aes, key_aes)
    
    # Calculate Hamming Distances manually (since AES uses bytes)
    aes_distances = []
    for s1, s2 in zip(states_p1, states_p2):
        # Hamming distance between two 128-bit integers
        dist = Permutations.hamming_distance(s1, s2)
        aes_distances.append(dist)
        
    print(f"[*] Round-by-Round Hamming Distances: {aes_distances}")

    # Analyze Quality (AES Block size is 128)
    aes_metrics = analyzer.analyze_avalanche_quality(aes_distances, block_size=128)
    
    print("--- AES Results ---")
    print(f"Final Distance: {aes_metrics['final_distance']} / 128 bits")
    print(f"Efficiency:     {aes_metrics['efficiency_percentage']}%")
    print(f"Stabilized:      Round {aes_metrics['rounds_to_stabilize']}")

    # Generate AES Plot
    plotter.plot_avalanche_effect("AES", aes_distances, 128)


    # ==============================================================================
    # PART 3: COMPARISON SUMMARY
    # ==============================================================================
    print("\n" + "=" * 60)
    print("COMPARISON SUMMARY")
    print("=" * 60)
    print(f"{'Algorithm':<10} | {'Block Size':<10} | {'Final Diffusion':<15} | {'Efficiency':<10}")
    print("-" * 60)
    print(f"{'DES':<10} | {'64-bit':<10} | {des_metrics['final_distance']} bits (50% ideal)   | {des_metrics['efficiency_percentage']}%")
    print(f"{'AES':<10} | {'128-bit':<10} | {aes_metrics['final_distance']} bits (50% ideal)  | {aes_metrics['efficiency_percentage']}%")
    print("\n[+] All plots saved to 'results/plots/'")

if __name__ == "__main__":
    main()