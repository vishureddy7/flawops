import tempfile

def allocate():
    return tempfile.mktemp()
