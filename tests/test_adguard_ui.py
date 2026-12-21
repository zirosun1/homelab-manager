import shutil
import subprocess
import pytest

@pytest.mark.skipif(shutil.which('node') is None, reason='Node.js is not installed')
def test_adguard_frontend_ownership_and_error_states():
    result=subprocess.run(['node','--test','tests/adguard_ui.test.cjs'],capture_output=True,text=True,check=False)
    assert result.returncode==0, result.stdout+'\n'+result.stderr
