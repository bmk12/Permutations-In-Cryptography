from sklearn.ensemble import RandomForestClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.tree import DecisionTreeClassifier # Add this import

class CryptanalysisModels:
    """
    Container for ML models used to attack ciphers.
    """

    @staticmethod
    def get_decision_tree():
        """
        Returns a Decision Tree Classifier.
        Simple, interpretable, but prone to overfitting.
        """
        return DecisionTreeClassifier(
            max_depth=10,
            random_state=42
        )

    @staticmethod
    def get_random_forest():
        """
        Returns a Random Forest Classifier.
        Robust, reduces overfitting via ensemble.
        """
        return RandomForestClassifier(
            n_estimators=100, 
            max_depth=10, 
            random_state=42,
            n_jobs=-1 
        )
    
    @staticmethod
    def get_neural_network():
        """
        Returns a Multi-Layer Perceptron (Neural Network).
        Best at learning complex non-linear boundaries (like XOR).
        """
        return MLPClassifier(
            hidden_layer_sizes=(64, 32),
            activation='relu',
            solver='adam',
            max_iter=500,
            random_state=42
        )