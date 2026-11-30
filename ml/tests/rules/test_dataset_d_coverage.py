"""Regression and coverage tests for out-of-distribution Dataset D attack patterns."""

from ml.src.rules.rule_engine import RuleEngine


def test_dataset_d_quote_breakout_and_like_patterns():
    """Verify detection of sqlmap equaltolike and parenthesis escape attacks from Dataset D."""
    engine = RuleEngine()

    dataset_d_samples = [
        # Boolean blind with parenthesis escape and comment termination
        'INSERT INTO airport (ident, type, name, latitude_deg, longitude_deg) VALUES ("BR-1817) AND 6104 LIKE 4803-- kswl", "small_airport", "Monte Carmelo Heliport", 12.5014, -99.527099609375)',
        # Boolean blind with single quote and parenthesis escape
        'INSERT INTO airport (ident, type, name, latitude_deg, longitude_deg) VALUES ("BR-1817\') AND 1960 LIKE 1409-- uunf", "heliport", "Moosburg auf der Kippe Airfield", 23.71351, -93.828003)',
        # Boolean tautology with LIKE
        'INSERT INTO airport (ident, type, name, latitude_deg, longitude_deg) VALUES ("BR-1817\' AND 2532 LIKE 2532-- jVkf", "small_airport", "Asa Delta Airport", 44.420903, -1.85236)',
        # Subquery breakout with alias and arithmetic conditional extraction
        'INSERT INTO airport (ident, type, name, latitude_deg, longitude_deg) VALUES ("DE-0285) AS GQLa WHERE 1199 LIKE 1199 AND (SELECT 2*(IF((SELECT * FROM (SELECT CONCAT(0x7162787871,(SELECT (ELT(5091 LIKE 5091,1))),0x71716a7171,0x78))s), 8446744073709551610, 8446744073709551610)))-- FgQF", "heliport", "Au Airport", 26.670576, -89.670238)',
        # Nested parenthesis blind probe
        'INSERT INTO airport (ident, type, name, latitude_deg, longitude_deg) VALUES ("BR-1817)) AND 2532 LIKE 2532 AND ((7872 LIKE 7872", "small_airport", "Asa Delta Airport", 35.609402, 30.252743)',
        # MySQL sleep2getlock tamper
        'INSERT INTO airport (ident, type, name, latitude_deg, longitude_deg) VALUES ("1TA5) AND GET_LOCK(\'test_lock\', 5)--", "closed", "Heliport", 40.3831, 18.6133)',
        # MySQL version comment in INSERT
        'INSERT INTO airport (ident, type, name, latitude_deg, longitude_deg) VALUES ("SJV8 /*!50000SELECT 1*/", "small_airport", "Telsen", 54.931, -122.772861)',
    ]

    for sample in dataset_d_samples:
        res = engine.analyze(sample)
        assert res.has_matches is True, f"Failed to detect Dataset D attack pattern: {sample}"
        assert len(res.matches) >= 1
