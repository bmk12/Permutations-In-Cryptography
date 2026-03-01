import sys
import os
import numpy as np
import joblib 
import matplotlib.pyplot as plt
import seaborn as sns
import random
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score

# Handle relative imports
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../..')))

from src.ml.dataset_builder import DatasetBuilder
from src.ml.models import CryptanalysisModels
from src.visualization.plots import PlotEngine
from src.crypto.des.des import DES
from src.crypto.aes.aes import AES

def run_des_experiment():
    print("\n" + "=" * 70)
    print(" PART 1: DES CRYPTANALYSIS (3 MODELS)")
    print("=" * 70)

    KEY = 0x133457799BBCDFF1
    NUM_SAMPLES = 20000 
    
    print("[*] Generating DES Datasets...")
    X_weak, y_weak = DatasetBuilder.build(NUM_SAMPLES, rounds=1, key=KEY)
    X_train, X_test, y_train, y_test = train_test_split(X_weak, y_weak, test_size=0.2, random_state=42)
    X_strong, y_strong = DatasetBuilder.build(NUM_SAMPLES, rounds=16, key=KEY)

    models_to_test = {
        "Decision Tree": CryptanalysisModels.get_decision_tree(),
        "Random Forest": CryptanalysisModels.get_random_forest(),
        "Neural Network": CryptanalysisModels.get_neural_network()
    }

    results = {}
    for name, model in models_to_test.items():
        print(f"--- Training {name} (DES) ---")
        model.fit(X_train, y_train)
        
        acc_weak = accuracy_score(y_test, model.predict(X_test))
        acc_strong = accuracy_score(y_strong, model.predict(X_strong))
        
        print(f"1-Round  : {acc_weak:.2%}")
        print(f"16-Round : {acc_strong:.2%}")
        
        results[name] = {"Weak": acc_weak, "Strong": acc_strong}
        
    return results

def run_aes_experiment():
    print("\n" + "=" * 70)
    print(" PART 2: AES CRYPTANALYSIS (3 MODELS)")
    print("=" * 70)

    KEY = os.urandom(16) # Random 128-bit key
    NUM_SAMPLES = 20000 
    
    print("[*] Generating AES Datasets...")
    aes = AES()
    
    # 1. Weak Data (1-Round AES)
    print("   - Generating 1-Round AES data...")
    X_weak_aes = []
    y_weak_aes = []
    
    for _ in range(NUM_SAMPLES):
        # FIX: Use random.getrandbits(128) instead of np.random.randint
        # This handles the large 128-bit number correctly
        p_int = random.getrandbits(128)
        p_bytes = p_int.to_bytes(16, 'big')
        target_bit = (p_int >> 127) & 1
        
        c = aes.encrypt(p_bytes, KEY, rounds=1) # 1 Round
        c_int = int.from_bytes(c, 'big')
        
        bits = [(c_int >> i) & 1 for i in range(127, -1, -1)]
        X_weak_aes.append(bits)
        y_weak_aes.append(target_bit)
        
    X_weak_aes = np.array(X_weak_aes)
    y_weak_aes = np.array(y_weak_aes)

    # 2. Strong Data (10-Round AES)
    print("   - Generating 10-Round AES data...")
    X_strong_aes = []
    y_strong_aes = []
    
    for _ in range(NUM_SAMPLES):
        # FIX: Apply the same fix here
        p_int = random.getrandbits(128)
        p_bytes = p_int.to_bytes(16, 'big')
        target_bit = (p_int >> 127) & 1
        
        c = aes.encrypt(p_bytes, KEY, rounds=10) # 10 Rounds
        c_int = int.from_bytes(c, 'big')
        
        bits = [(c_int >> i) & 1 for i in range(127, -1, -1)]
        X_strong_aes.append(bits)
        y_strong_aes.append(target_bit)
        
    X_strong_aes = np.array(X_strong_aes)
    y_strong_aes = np.array(y_strong_aes)

    # Split
    X_train, X_test, y_train, y_test = train_test_split(X_weak_aes, y_weak_aes, test_size=0.2, random_state=42)

    models_to_test = {
        "Decision Tree": CryptanalysisModels.get_decision_tree(),
        "Random Forest": CryptanalysisModels.get_random_forest(),
        "Neural Network": CryptanalysisModels.get_neural_network()
    }

    results = {}
    for name, model in models_to_test.items():
        print(f"--- Training {name} (AES) ---")
        model.fit(X_train, y_train)
        
        acc_weak = accuracy_score(y_test, model.predict(X_test))
        acc_strong = accuracy_score(y_strong_aes, model.predict(X_strong_aes))
        
        print(f"1-Round  : {acc_weak:.2%}")
        print(f"10-Round : {acc_strong:.2%}")
        
        results[name] = {"Weak": acc_weak, "Strong": acc_strong}
        
    return results

def main():
    # Run Experiments
    des_results = run_des_experiment()
    aes_results = run_aes_experiment()
    
    # Plotting
    plotter = PlotEngine()
    plotter.plot_multi_model_comparison(des_results, title="DES Cryptanalysis: Model Comparison")
    plotter.plot_multi_model_comparison(aes_results, title="AES Cryptanalysis: Model Comparison")

    print("\n[+] All experiments complete. Plots saved.")

if __name__ == "__main__":
    main()