import shutil
import subprocess
from pathlib import Path
import pytest

ROOT=Path(__file__).resolve().parents[1]

@pytest.mark.skipif(shutil.which('node') is None,reason='Node.js is required for frontend graph state smoke tests')
def test_frontend_graph_state_and_svg_smoke():
    result=subprocess.run(['node','--test','tests/graph_ui_state.test.cjs'],cwd=ROOT,text=True,capture_output=True,check=True,timeout=20)
    assert 'pass 5' in result.stdout
    assert 'graph-ui-benchmark' in result.stdout
