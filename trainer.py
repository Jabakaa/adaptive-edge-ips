import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix

def train_brain():
    csv_path = '/home/joshua-kabaka/adaptive-ids-ips/ml_dataset.csv'
    model_output_path = '/home/joshua-kabaka/adaptive-ids-ips/engine_c_ddos.joblib'
    
    print("[*] Loading extracted behavioral dataset...")
    df = pd.read_csv(csv_path)
    
    # Separate features from the target label
    X = df.drop(columns=['label'])
    y = df['label']
    
    # Split into 80% training data and 20% testing data
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    
    print(f"[*] Training dataset size: {len(X_train)} windows")
    print(f"[*] Testing dataset size: {len(X_test)} windows")
    
    # Initialize the Random Forest Classifier
    print("[*] Initializing Random Forest Classifier (CICIDS 2017 Style)...")
    clf = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42)
    
    # Train the model
    print("[*] Fitting the model to local network patterns...")
    clf.fit(X_train, y_train)
    
    # Evaluate performance
    y_pred = clf.predict(X_test)
    
    print("\n================ MODEL PERFORMANCE REPORT ================")
    print(classification_report(y_test, y_pred, target_names=['Benign Traffic', 'Malicious Attack']))
    
    print("Confusion Matrix:")
    print(confusion_matrix(y_test, y_pred))
    print("==========================================================\n")
    
    # Overwrite the old dummy engine with the real trained brain
    print(f"[+] Exporting live model brain to: {model_output_path}")
    joblib.dump(clf, model_output_path)
    print("[+] Success! Engine C is now fully intellectualized.")

if __name__ == "__main__":
    train_brain()
