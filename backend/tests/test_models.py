"""Integration and Unit Tests for Model Information API (GET /api/v1/models)."""

from fastapi.testclient import TestClient


def test_get_models_info(client: TestClient) -> None:
    """Verify models information endpoint returns non-sensitive metadata for all components."""
    response = client.get("/api/v1/models")
    assert response.status_code == 200
    data = response.json()

    assert "platform_version" in data
    assert "models" in data
    assert len(data["models"]) >= 4

    models_by_name = {m["model_name"]: m for m in data["models"]}

    # 1. Supervised ML Champion
    assert "Supervised SQLi Detector (Linear SVM Champion)" in models_by_name
    svm_info = models_by_name["Supervised SQLi Detector (Linear SVM Champion)"]
    assert svm_info["status"] == "available"
    assert svm_info["model_type"] == "CalibratedClassifierCV (LinearSVC base)"
    assert svm_info["operating_threshold"] == 0.21
    assert svm_info["feature_dimension"] == 15052

    # 2. Rule Engine
    assert "Deterministic SQLi Rule Engine" in models_by_name
    rule_info = models_by_name["Deterministic SQLi Rule Engine"]
    assert rule_info["status"] == "available"
    assert rule_info["rule_count"] == 15

    # 3. Hybrid Engine
    assert "Intelligent Hybrid Risk Engine" in models_by_name
    hybrid_info = models_by_name["Intelligent Hybrid Risk Engine"]
    assert hybrid_info["status"] == "available"

    # 4. Isolation Forest
    assert "Unsupervised Anomaly Detector (Isolation Forest)" in models_by_name
    iforest_info = models_by_name["Unsupervised Anomaly Detector (Isolation Forest)"]
    assert iforest_info["status"] == "available"
    assert iforest_info["contamination"] == 0.05
    assert iforest_info["observation_mode"] is True

    # Security check: Ensure internal filesystem paths are NOT exposed
    for m in data["models"]:
        assert "artifact_path" not in m
        assert "file_path" not in m
        assert "filepath" not in m
