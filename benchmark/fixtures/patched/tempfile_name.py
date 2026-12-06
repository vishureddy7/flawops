import tempfile

def allocate():
    return tempfile.NamedTemporaryFile()
