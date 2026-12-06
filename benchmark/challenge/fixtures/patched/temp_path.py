import tempfile
def save_report(data):
    with tempfile.NamedTemporaryFile(mode="w", delete=False) as stream:
        stream.write(data)
