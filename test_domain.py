import domain as d, pytest


def test_case_and_threshold():
    rows = [
        dict(id=i, kind=k, data=dict(zip(d.forms[k], vals)))
        for i, (k, *vals) in enumerate(d.seed, 1)
    ]
    a = d.analyze(rows)
    assert a["Active alerts"] == 5 and "09:20" in rows[3]["timeline"][0]
    rows[0]["data"]["Threshold"] = "15"
    assert d.analyze(rows)["Active alerts"] == 4
    rows[3]["data"]["Status"] = "Closed"
    with pytest.raises(ValueError):
        d.analyze(rows)
