import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler, OneHotEncoder
from sklearn.compose import ColumnTransformer
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
from imblearn.over_sampling import SMOTE
import joblib
import logging
import os

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

BALANCED_FEATURES = [
    'dur', 'proto', 'service', 'state', 'spkts', 'dpkts',
    'sbytes', 'dbytes', 'sttl', 'dttl', 'smean', 'dmean', 'is_sm_ips_ports',
    'ct_srv_dst', 'ct_dst_src_ltm', 'ct_srv_src', 'sloss', 'tcprtt', 'sinpkt'
]

class NIDSModel:
    def __init__(self, model_path="models/balanced_nids_model.pkl"):
        """Initializes the NIDSModel class."""
        self.model_path = model_path
        self.model = None
        self.preprocessor = None # Will store the ColumnTransformer
        self.is_trained = False

    def _create_preprocessor(self, X_train):
        """Creates the ColumnTransformer based on training data."""
        categorical_features = ['proto', 'service', 'state']
        numerical_features = [col for col in X_train.columns if col not in categorical_features]

        # Ensure all expected features are present
        missing_num = [f for f in numerical_features if f not in BALANCED_FEATURES]
        missing_cat = [f for f in categorical_features if f not in BALANCED_FEATURES]
        if missing_num or missing_cat:
            logging.warning(f"Feature mismatch: Missing numerical: {missing_num}, Missing categorical: {missing_cat}")
            # Filter features to only those in BALANCED_FEATURES that exist in X_train
            numerical_features = [f for f in numerical_features if f in BALANCED_FEATURES]
            categorical_features = [f for f in categorical_features if f in BALANCED_FEATURES]


        preprocessor = ColumnTransformer(
            transformers=[
                ('num', StandardScaler(), numerical_features),
                ('cat', OneHotEncoder(handle_unknown='ignore', sparse_output=False), categorical_features)
            ],
            remainder='passthrough' # Keep only specified features if needed, or handle others
        )
        return preprocessor

    def train(self, data_path="data/raw/combined_cic_ids_2017.csv", test_size=0.2):
        """Trains the balanced NIDS model using the CIC-IDS 2017 dataset."""
        logging.info(f"Starting model training using data from: {data_path}")
        if not os.path.exists(data_path):
            logging.error(f"Training data not found at '{data_path}'. Please place the dataset correctly.")
            return False

        try:
            # --- 1. Load Data ---
            logging.info("Loading UNSW-NB15 training data...")
            df = pd.read_csv(data_path)
            df.columns = df.columns.str.strip().str.lower()
            if 'id' in df.columns:
                df = df.drop('id', axis=1)

            # --- 2. Select Features and Labels ---
            # Ensure only the BALANCED_FEATURES are used
            existing_features = [f for f in BALANCED_FEATURES if f in df.columns]
            if len(existing_features) != len(BALANCED_FEATURES):
                 logging.warning(f"Warning: Not all expected features found in dataset. Using: {existing_features}")

            X = df[existing_features]
            y = df['label']

            # --- 3. Split Data ---
            X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=test_size, random_state=42, stratify=y)

            # --- 4. Create and Fit Preprocessor ---
            logging.info("Creating and fitting the preprocessor...")
            self.preprocessor = self._create_preprocessor(X_train)
            X_train_processed = self.preprocessor.fit_transform(X_train)
            X_test_processed = self.preprocessor.transform(X_test) # Use transform for test set

            # --- 5. Balance Training Data ---
            logging.info("Balancing the training dataset with SMOTE...")
            smote = SMOTE(random_state=42) # n_jobs removed for compatibility
            X_train_resampled, y_train_resampled = smote.fit_resample(X_train_processed, y_train)
            logging.info(f"Dataset balanced. New training shape: {X_train_resampled.shape}")

            # --- 6. Train the Model ---
            logging.info("Training the Random Forest model...")
            self.model = RandomForestClassifier(n_estimators=150, random_state=42, n_jobs=-1)
            self.model.fit(X_train_resampled, y_train_resampled)
            logging.info("Model training complete!")

            # --- 7. Evaluate Model ---
            logging.info("Evaluating model on the test set...")
            y_pred = self.model.predict(X_test_processed)
            report = classification_report(y_test, y_pred, target_names=['Normal', 'Attack'], zero_division=0)
            logging.info("Classification Report:\n" + report)
            cm = confusion_matrix(y_test, y_pred)
            logging.info("Confusion Matrix:\n" + str(cm))

            # --- 8. Save Model and Preprocessor ---
            os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
            joblib.dump((self.model, self.preprocessor), self.model_path)
            logging.info(f"Model and preprocessor saved successfully to {self.model_path}")
            self.is_trained = True
            return True

        except Exception as e:
            logging.error(f"Error during model training: {e}", exc_info=True)
            return False

    def load(self):
        """Loads the pre-trained model and preprocessor."""
        if not os.path.exists(self.model_path):
            logging.error(f"Model file not found at {self.model_path}.")
            raise FileNotFoundError(f"Model file not found at {self.model_path}")
        try:
            # Expecting a tuple (model, preprocessor)
            self.model, self.preprocessor = joblib.load(self.model_path)
            self.is_trained = True
            logging.info(f"Model and preprocessor loaded successfully from {self.model_path}")
        except Exception as e:
            logging.error(f"Error loading model from {self.model_path}: {e}", exc_info=True)
            raise

    def predict(self, features_df):
        """Predicts the class (0 or 1) for input features (DataFrame)."""
        if not self.is_trained: self.load()
        if self.preprocessor is None: raise RuntimeError("Preprocessor not loaded.")
        
        # Ensure input DataFrame has the correct columns in the correct order
        features_df = features_df[BALANCED_FEATURES] # Select and order columns
        
        features_processed = self.preprocessor.transform(features_df)
        return self.model.predict(features_processed)[0]

    def predict_proba(self, features_df):
        """Predicts the class probabilities for input features (DataFrame)."""
        if not self.is_trained: self.load()
        if self.preprocessor is None: raise RuntimeError("Preprocessor not loaded.")

        # Ensure input DataFrame has the correct columns in the correct order
        features_df = features_df[BALANCED_FEATURES] # Select and order columns

        features_processed = self.preprocessor.transform(features_df)
        return self.model.predict_proba(features_processed)

# --- Main execution block for direct training ---
if __name__ == "__main__":
    # Define paths relative to this script location if run directly
    script_dir = os.path.dirname(__file__) if '__file__' in locals() else os.getcwd()
    root_dir = os.path.abspath(os.path.join(script_dir, '..')) # Assumes script is in src/
    
    # Use the balanced model name
    model_instance = NIDSModel(model_path=os.path.join(root_dir, "models", "balanced_nids_model.pkl"))
    data_file_path = os.path.join(root_dir, "data", "raw", "UNSW_NB15_training-set.csv")
    
    model_instance.train(data_path=data_file_path)