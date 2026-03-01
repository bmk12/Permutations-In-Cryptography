import matplotlib.pyplot as plt
import seaborn as sns
import os

class PlotEngine:
    """
    Professional visualization engine for cryptographic metrics.
    """

    def __init__(self, output_dir="../results/plots"):
        self.output_dir = output_dir
        # Ensure output directory exists
        os.makedirs(self.output_dir, exist_ok=True)
        
        # Set professional aesthetic style
        sns.set_theme(style="whitegrid", context="talk")
        plt.rcParams['font.family'] = 'sans-serif'

    def plot_avalanche_effect(self, algorithm_name: str, rounds_data: list, block_size: int):
        """
        Generates and saves a line chart showing the Avalanche Effect.
        """
        fig, ax = plt.subplots(figsize=(10, 6))
        
        rounds = range(1, len(rounds_data) + 1)
        
        # Plot the actual data
        ax.plot(rounds, rounds_data, marker='o', linewidth=2.5, markersize=8, 
                label=f'{algorithm_name} Diffusion', color='#2c3e50')
        
        # Plot the theoretical ideal (50% of block size)
        ideal_distance = block_size / 2
        ax.axhline(y=ideal_distance, color='#e74c3c', linestyle='--', linewidth=2, 
                   label='Ideal Diffusion (50%)')
        
        # Styling
        ax.set_title(f'Avalanche Effect Analysis: {algorithm_name}', fontsize=18, fontweight='bold', pad=20)
        ax.set_xlabel('Encryption Round', fontsize=14)
        ax.set_ylabel('Hamming Distance (Bits Changed)', fontsize=14)
        ax.set_xticks(rounds)
        ax.set_ylim(0, block_size)
        ax.legend(fontsize=12, loc='lower right')
        
        # Annotate key points
        ax.annotate(f'Start: {rounds_data[0]} bits', xy=(1, rounds_data[0]), 
                    xytext=(1, rounds_data[0]+5), arrowprops=dict(facecolor='black', shrink=0.05))
        ax.annotate(f'End: {rounds_data[-1]} bits', xy=(len(rounds_data), rounds_data[-1]), 
                    xytext=(len(rounds_data)-2, rounds_data[-1]-5), 
                    arrowprops=dict(facecolor='black', shrink=0.05))

        plt.tight_layout()

    
        # Save
        filename = f"{algorithm_name.lower()}_avalanche.png"
        filepath = os.path.join(self.output_dir, filename)
        plt.savefig(filepath, dpi=300, bbox_inches='tight')
        plt.show()
        print(f"[+] Plot saved to: {filepath}")
        
        return filepath

    def plot_ml_cryptanalysis_results(self, results_dict):
        """
        Compares ML model accuracy across different ciphers.
        
        :param results_dict: Dictionary {'Cipher Name': accuracy_float}
        """
        plt.figure(figsize=(10, 6))
        
        ciphers = list(results_dict.keys())
        accuracies = list(results_dict.values())
        
        # Color coding: 
        # Red (>60%) means the Model WON (Cipher is Weak).
        # Green (~50%) means the Model LOST (Cipher is Strong).
        colors = ['#e74c3c' if acc > 0.6 else '#27ae60' for acc in accuracies]
        
        bars = plt.bar(ciphers, accuracies, color=colors, edgecolor='black', linewidth=1.2)
        
        # Add percentage labels on top of bars
        for bar in bars:
            height = bar.get_height()
            plt.text(bar.get_x() + bar.get_width()/2., height,
                     f'{height:.2%}',
                     ha='center', va='bottom', fontsize=11, fontweight='bold')
        
        # Styling
        plt.title('Machine Learning Cryptanalysis Success Rate', fontsize=16, fontweight='bold')
        plt.ylabel('Model Prediction Accuracy', fontsize=12)
        plt.xlabel('Target Cipher', fontsize=12)
        plt.ylim(0, 1.1)
        plt.axhline(y=0.5, color='gray', linestyle=':', label='Random Guessing (50%)')
        plt.legend(fontsize=10)
        
        plt.tight_layout()
        
        # Save
        filename = "ml_cryptanalysis_comparison.png"
        filepath = os.path.join(self.output_dir, filename)
        plt.savefig(filepath, dpi=300, bbox_inches='tight')
        plt.show()
        print(f"[+] Plot saved to: {filepath}")


    def plot_multi_model_comparison(self, results, title="Model Comparison"):
        """
        Plots a grouped bar chart comparing different ML models on Weak vs Strong ciphers.
        
        Args:
            results (dict): {
                "Model Name": {"Weak": 0.75, "Strong": 0.50},
                ...
            }
            title (str): The title of the plot.
        """
        import numpy as np # Needed for bar positioning

        model_names = list(results.keys())
        weak_accs = [results[m]["Weak"] for m in model_names]
        strong_accs = [results[m]["Strong"] for m in model_names]
        
        x = np.arange(len(model_names))  # Label locations
        width = 0.35  # Width of the bars

        fig, ax = plt.subplots(figsize=(12, 7))
        
        # Plot Weak Accuracy (Red)
        bars1 = ax.bar(x - width/2, weak_accs, width, label='1-Round (Weak)', color='#e74c3c', edgecolor='black')
        
        # Plot Strong Accuracy (Green)
        bars2 = ax.bar(x + width/2, strong_accs, width, label='Full Rounds (Strong)', color='#27ae60', edgecolor='black')
        
        # Add labels for the bars
        ax.bar_label(bars1, padding=3, fmt='%.2%')
        ax.bar_label(bars2, padding=3, fmt='%.2%')

        # Styling
        ax.set_ylabel('Prediction Accuracy', fontsize=14)
        # FIX: Use the passed title argument
        ax.set_title(title, fontsize=18, fontweight='bold') 
        ax.set_xticks(x)
        ax.set_xticklabels(model_names, fontsize=12)
        ax.legend(fontsize=12)
        ax.set_ylim(0, 1.1)
        ax.axhline(y=0.5, color='gray', linestyle=':', alpha=0.7, label='Random Guessing (50%)')

        plt.tight_layout()
        
        # Save
        filename = title.replace(" ", "_").lower() + ".png"
        filepath = os.path.join(self.output_dir, filename)
        plt.savefig(filepath, dpi=300, bbox_inches='tight')
        plt.show()
        print(f"[+] Plot saved to: {filepath}")


    def plot_entropy_comparison(self, plaintext: bytes, ciphertext: bytes):
        """
        Generates a side-by-side comparison of byte frequency distributions.
        Optimized for sharp, high-contrast visuals.
        """
        from src.analysis.entropy import EntropyAnalysis 
        
        # Calculate Metrics
        p_entropy = EntropyAnalysis.calculate_shannon_entropy(plaintext)
        c_entropy = EntropyAnalysis.calculate_shannon_entropy(ciphertext)
        
        p_freq = EntropyAnalysis.get_byte_frequencies(plaintext)
        c_freq = EntropyAnalysis.get_byte_frequencies(ciphertext)
        
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(16, 6))
        
        # --- Plot 1: Plaintext ---
        # CHANGES: alpha=1.0 (solid), edgecolor='black' (sharp border)
        ax1.bar(range(256), p_freq, color='#3498db', edgecolor='black', linewidth=0.5, alpha=1.0, zorder=2)
        ax1.set_title(f'Plaintext Distribution\n(Entropy: {p_entropy:.4f} bits/byte)', fontsize=14, fontweight='bold')
        ax1.set_xlabel('Byte Value (0-255)', fontsize=12)
        ax1.set_ylabel('Frequency', fontsize=12)
        ax1.set_xlim(0, 255)
        # CHANGES: Make grid lines lighter and put them behind bars
        ax1.grid(True, color='gray', linestyle='--', linewidth=0.5, alpha=0.3, zorder=1)
        ax1.set_facecolor('#f8f9fa') # Very light gray background for contrast
        
        # --- Plot 2: Ciphertext ---
        # CHANGES: alpha=1.0 (solid), edgecolor='black' (sharp border)
        ax2.bar(range(256), c_freq, color='#e74c3c', edgecolor='black', linewidth=0.5, alpha=1.0, zorder=2)
        ax2.set_title(f'Ciphertext Distribution\n(Entropy: {c_entropy:.4f} bits/byte)', fontsize=14, fontweight='bold')
        ax2.set_xlabel('Byte Value (0-255)', fontsize=12)
        ax2.set_ylabel('Frequency', fontsize=12)
        ax2.set_xlim(0, 255)
        ax2.grid(True, color='gray', linestyle='--', linewidth=0.5, alpha=0.3, zorder=1)
        ax2.set_facecolor('#f8f9fa')
        
        plt.suptitle('Statistical Analysis: Uniformity Test', fontsize=18, fontweight='bold')
        plt.tight_layout(rect=[0, 0.03, 1, 0.95])
        
        # Save
        filename = "entropy_comparison.png"
        filepath = os.path.join(self.output_dir, filename)
        plt.savefig(filepath, dpi=300, bbox_inches='tight')
        plt.show()
        print(f"[+] High-Res Entropy plot saved to: {filepath}")