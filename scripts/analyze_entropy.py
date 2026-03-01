import sys
import os

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.crypto.aes.aes import AES
from src.visualization.plots import PlotEngine

def main():
    print("=" * 60)
    print("ENTROPY ANALYSIS: UNIFORMITY TEST")
    print("=" * 60)
    
    # 1. Generate Plaintext with distinct patterns
    # We use repeated text to ensure the distribution is VERY "spiky" (low entropy)
    # so the contrast with the ciphertext is obvious.
    message = (
        "This is a test message for the entropy analysis project. "
        "We are repeating this sentence many times to create a "
        "statistically biased distribution of bytes. "
        "AAAAAA BBBBBB CCCCCC 123456 " * 100
    ).encode('utf-8')
    
    # Ensure message is a multiple of 16 bytes (AES block size)
    if len(message) % 16 != 0:
        # Simple padding (PKCS#7 style)
        pad_len = 16 - (len(message) % 16)
        message += bytes([pad_len] * pad_len)

    # 2. Encrypt
    key = b'ThisIsASecretKey' # 16 bytes
    aes = AES()
    ciphertext = aes.encrypt(message, key)
    
    print(f"[*] Plaintext Length: {len(message)} bytes")
    print(f"[*] Ciphertext Length: {len(ciphertext)} bytes")
    
    # 3. Analyze and Plot
    plotter = PlotEngine()
    plotter.plot_entropy_comparison(message, ciphertext)
    
    print("\n[+] Analysis Complete.")
    print("[*] Note: Ciphertext Entropy should be close to 8.0 (Random).")
    print("[*] Note: Plaintext Entropy should be significantly lower (Structured).")

if __name__ == "__main__":
    main()