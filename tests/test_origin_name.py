"""The name of a caller in a finding title."""
import pytest

from app.findings import origin_name


@pytest.mark.parametrize("process,name", [
    ({"comm": "python3", "argv": ["python3", "needle.py", "model"]}, "python3 needle.py"),
    ({"comm": "python3", "argv": ["/usr/bin/python3", "-u", "/srv/jobs/sum.py"]}, "python3 sum.py"),
    ({"comm": "node", "argv": ["node", "bin/app.mjs"]}, "node app.mjs"),
    ({"comm": "python3", "argv": ["python3", "[text]"]}, "python3"),
    ({"comm": "python3", "argv": ["python3", "-c", "secret.py"]}, "python3"),
    ({"comm": "curl", "argv": ["curl", "notes.py"]}, "curl"),
    ({"comm": "python3", "argv": "needle.py"}, "python3"),
    ({"comm": "python3", "argv": [None, 5]}, "python3"),
    ({"comm": "python3", "argv": ["python3", "a.py"], "systemd_unit": "job.service"}, "job.service"),
])
def test_an_interpreter_is_named_with_its_script(process, name):
    assert origin_name({"process": process}) == name
