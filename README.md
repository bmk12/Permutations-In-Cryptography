
```markdown
# 🔐 Permutations in Cryptography

[![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Status](https://img.shields.io/badge/Status-Complete-brightgreen.svg)]())

A from-scratch implementation of DES and AES block ciphers with a focus on mathematical permutations and Machine Learning cryptanalysis.

This project is developed for educational and research purposes.

## Overview
*   **Implementation:** Built full DES (Feistel) and AES (Rijndael) engines in Python without external crypto libraries.
*   **Math:** Utilizes Finite Field Arithmetic ($GF(2^8)$), Matrix Multiplication, and Shannon Entropy.
*   **Security Analysis:** Applied Neural Networks, Decision Trees, and Random Forests to test cipher resilience against automated attacks.

## Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/bmk12/Permutations-In-Cryptography.git
   cd Permutations-In-Cryptography
   ```

2. **Create & Activate Virtual Environment:**
   ```bash
   python3 -m venv venv
   source venv/bin/activate  # Windows: venv\Scripts\activate
   ```

3. **Install Dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

## Usage

1.  **Avalanche Effect Analysis (Diffusion):**
    ```bash
    python3 main.py
    ```

2.  **Machine Learning Cryptanalysis:**
    ```bash
    python3 -m src.ml.train
    ```

3.  **Entropy Analysis (Randomness):**
    ```bash
    python3 scripts/analyze_entropy.py
    ```

## Project Structure
*   `src/crypto/`: Core DES and AES logic (Tables, Feistel, State Matrix).
*   `src/analysis/`: Metrics for Avalanche and Entropy.
*   `src/ml/`: Dataset generation and Model training.
*   `results/plots/`: Generated visualizations.

## Tech Stack
*   **Logic:** NumPy
*   **ML:** Scikit-Learn (Random Forest, Decision Tree, MLPClassifier)
*   **Visualization:** Matplotlib, Seaborn

## Author
**Donald Bongo**
```
