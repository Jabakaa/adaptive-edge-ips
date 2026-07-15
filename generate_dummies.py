import joblib
from sklearn.ensemble import RandomForestClassifier

dummy_model = RandomForestClassifier()
joblib.dump(dummy_model, "/home/joshua-kabaka/adaptive-ids-ips/core_engines/engine_a_arp.joblib")
joblib.dump(dummy_model, "/home/joshua-kabaka/adaptive-ids-ips/core_engines/engine_b_scan.joblib")
joblib.dump(dummy_model, "/home/joshua-kabaka/adaptive-ids-ips/core_engines/engine_c_ddos.joblib")
